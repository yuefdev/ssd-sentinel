use super::bytes::{has_nontrivial_bytes, read_u16_be};
use super::types::MediaRepairReport;

/// Walks JPEG marker segments using 2-byte big-endian segment lengths so embedded EXIF
/// thumbnails (`FF D9` inside `APP1`) NEVER prematurely truncate the main photo.
/// After `FF DA` (SOS), scans entropy-coded data skipping `FF 00` byte-stuffing and
/// `FF D0..=D7` restart markers until the real `FF D9` EOI (or returns best valid length
/// when truncated after a valid scan).
pub fn find_jpeg_end(data: &[u8]) -> Option<usize> {
    let parsed = parse_jpeg(data);
    if let Some(eoi) = parsed.eoi_end {
        return Some(eoi);
    }
    if parsed.has_sof && parsed.has_sos && parsed.best_valid_end > parsed.first_scan_start {
        return Some(parsed.best_valid_end);
    }
    None
}

// ============================================================================
// 3. JPEG Parser, Repairer, and EXIF Thumbnail Rescuer
// ============================================================================

#[derive(Default)]
struct JpegParseResult {
    width: Option<u32>,
    height: Option<u32>,
    has_sof: bool,
    has_dqt: bool,
    has_dht_or_dac: bool,
    has_sos: bool,
    first_scan_start: usize,
    eoi_end: Option<usize>,
    best_valid_end: usize,
    app_ranges: Vec<(usize, usize)>,
}

fn is_sof_marker(m: u8) -> bool {
    matches!(
        m,
        0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
    )
}

fn is_post_scan_marker(m: u8) -> bool {
    matches!(m, 0xC4 | 0xCC | 0xDA | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE)
}

fn parse_jpeg(data: &[u8]) -> JpegParseResult {
    let mut res = JpegParseResult::default();
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return res;
    }

    let mut pos = 2usize;
    let mut in_scan = false;

    'outer: while pos < data.len() {
        if !in_scan {
            // Expect 0xFF marker prefix (skip optional fill 0xFF bytes per ITU-T T.81).
            if data[pos] != 0xFF {
                break;
            }
            while pos < data.len() && data[pos] == 0xFF {
                pos += 1;
            }
            if pos >= data.len() {
                break;
            }
            let marker = data[pos];
            pos += 1;

            match marker {
                0x00 => break, // Stuffed byte outside entropy stream is invalid.
                0xD8 => continue,
                0xD9 => {
                    if res.has_sos {
                        res.eoi_end = Some(pos);
                        res.best_valid_end = pos;
                    }
                    break;
                }
                0xD0..=0xD7 | 0x01 => continue,
                _ => {
                    let Some(seg_len) = read_u16_be(data, pos).map(usize::from) else {
                        break;
                    };
                    if seg_len < 2 {
                        break;
                    }
                    let Some(seg_end) = pos.checked_add(seg_len) else {
                        break;
                    };
                    if seg_end > data.len() {
                        // Record truncated APP1/APP0 slice so EXIF thumbnail rescue can still inspect it.
                        if matches!(marker, 0xE0..=0xE2) && pos + 2 < data.len() {
                            res.app_ranges.push((pos + 2, data.len()));
                        }
                        break;
                    }
                    let payload = &data[pos + 2..seg_end];

                    if matches!(marker, 0xE0..=0xE2) {
                        res.app_ranges.push((pos + 2, seg_end));
                    } else if is_sof_marker(marker) {
                        if payload.len() >= 6 {
                            let precision = payload[0];
                            let h = u16::from_be_bytes([payload[1], payload[2]]) as u32;
                            let w = u16::from_be_bytes([payload[3], payload[4]]) as u32;
                            let num_comp = payload[5] as usize;
                            if matches!(precision, 8 | 12 | 16)
                                && w > 0
                                && h > 0
                                && (1..=4).contains(&num_comp)
                                && payload.len() >= 6 + 3 * num_comp
                            {
                                res.has_sof = true;
                                res.width = Some(w);
                                res.height = Some(h);
                            }
                        }
                    } else if marker == 0xDB {
                        if payload.len() >= 2 {
                            res.has_dqt = true;
                        }
                    } else if marker == 0xC4 || marker == 0xCC {
                        if payload.len() >= 2 {
                            res.has_dht_or_dac = true;
                        }
                    } else if marker == 0xDA {
                        // SOS header: 1 byte component count + 2*Ns bytes + 3 spectral selection bytes.
                        if !payload.is_empty() {
                            let ns = payload[0] as usize;
                            if (1..=4).contains(&ns) && payload.len() == 1 + 2 * ns + 3 {
                                if !res.has_sos {
                                    res.first_scan_start = seg_end;
                                }
                                res.has_sos = true;
                                pos = seg_end;
                                res.best_valid_end = pos;
                                in_scan = true;
                                continue;
                            }
                        }
                        break;
                    }

                    pos = seg_end;
                }
            }
        } else {
            // Entropy-coded scan segment after SOS.
            let mut zero_run = 0usize;
            let mut first_zero_cut: Option<usize> = None;
            while pos < data.len() {
                let b = data[pos];
                if b == 0x00 {
                    zero_run += 1;
                    if zero_run >= 512 && first_zero_cut.is_none() {
                        // Remember a potential TRIM/zero-filled disk sector boundary, but keep
                        // scanning in case a real `FF D9` EOI appears later in a valid large photo.
                        first_zero_cut = Some(pos + 1 - zero_run);
                    }
                    pos += 1;
                    continue;
                }
                zero_run = 0;

                if b != 0xFF {
                    pos += 1;
                    continue;
                }

                let ff_start = pos;
                while pos < data.len() && data[pos] == 0xFF {
                    pos += 1;
                }
                if pos >= data.len() {
                    // Dangling 0xFF at EOF — keep valid data right before it.
                    res.best_valid_end = first_zero_cut.unwrap_or(ff_start);
                    break 'outer;
                }
                let next = data[pos];
                match next {
                    0x00 => {
                        // Byte-stuffed literal 0xFF in entropy stream.
                        pos += 1;
                    }
                    0xD0..=0xD7 => {
                        // Restart marker RSTm inside entropy stream.
                        pos += 1;
                    }
                    0xD9 => {
                        // Real EOI marker!
                        res.eoi_end = Some(pos + 1);
                        res.best_valid_end = pos + 1;
                        break 'outer;
                    }
                    m if is_post_scan_marker(m) => {
                        // Progressive JPEG next scan/DHT/DRI/APP/COM — verify segment length fits
                        // before switching back to marker mode; otherwise treat as overwritten tail.
                        let seg_ok =
                            if let Some(seg_len) = read_u16_be(data, pos + 1).map(usize::from) {
                                seg_len >= 2 && pos + 1 + seg_len <= data.len()
                            } else {
                                false
                            };
                        if seg_ok {
                            res.best_valid_end = ff_start;
                            pos = ff_start;
                            in_scan = false;
                            continue 'outer;
                        } else {
                            res.best_valid_end = first_zero_cut.unwrap_or(ff_start);
                            break 'outer;
                        }
                    }
                    _ => {
                        // Invalid unstuffed marker in entropy stream (overwritten tail sector).
                        res.best_valid_end = first_zero_cut.unwrap_or(ff_start);
                        break 'outer;
                    }
                }
            }

            if pos >= data.len() {
                res.best_valid_end = first_zero_cut.unwrap_or(data.len());
                break;
            }
        }
    }

    res
}

fn trim_jpeg_truncated_tail(data: &[u8], scan_start: usize, valid_end: usize) -> usize {
    let mut cut = valid_end.min(data.len());
    while cut > scan_start {
        let last = data[cut - 1];
        if last == 0x00 || last == 0xFF {
            cut -= 1;
        } else {
            break;
        }
    }
    cut
}

fn rescue_exif_thumbnail(
    data: &[u8],
    app_ranges: &[(usize, usize)],
) -> Option<(usize, usize, Option<u32>, Option<u32>)> {
    type ThumbCandidate = (u64, usize, usize, Option<u32>, Option<u32>);
    let mut best: Option<ThumbCandidate> = None;

    let scan_region =
        |region_start: usize, region_end: usize, best: &mut Option<ThumbCandidate>| {
            if region_end <= region_start + 32 {
                return;
            }
            let slice = &data[region_start..region_end];
            let mut i = 0usize;
            while i + 3 < slice.len() {
                if slice[i] == 0xFF
                    && slice[i + 1] == 0xD8
                    && slice[i + 2] == 0xFF
                    && matches!(slice[i + 3], 0xDB | 0xE0..=0xEF | 0xC0..=0xC4 | 0xFE)
                {
                    let abs_start = region_start + i;
                    let sub = parse_jpeg(&data[abs_start..region_end]);
                    if sub.has_sof && sub.has_dqt && sub.has_dht_or_dac && sub.has_sos {
                        if let Some(sub_eoi) = sub.eoi_end {
                            let scan_slice =
                                &data[abs_start + sub.first_scan_start..abs_start + sub_eoi - 2];
                            if has_nontrivial_bytes(scan_slice, 2) {
                                let pixels = u64::from(sub.width.unwrap_or(1))
                                    .saturating_mul(u64::from(sub.height.unwrap_or(1)));
                                let score = pixels
                                    .saturating_mul(1_000_000)
                                    .saturating_add(sub_eoi as u64);
                                if best.as_ref().is_none_or(|b| score > b.0) {
                                    *best = Some((
                                        score,
                                        abs_start,
                                        abs_start + sub_eoi,
                                        sub.width,
                                        sub.height,
                                    ));
                                }
                                i += sub_eoi;
                                continue;
                            }
                        }
                    }
                }
                i += 1;
            }
        };

    for &(s, e) in app_ranges {
        scan_region(s, e, &mut best);
    }

    // Fallback: if marker table broke early due to corrupt APP length, scan first 128 KiB past offset 4.
    if best.is_none() && data.len() > 64 {
        let cap = data.len().min(131_072);
        scan_region(4, cap, &mut best);
    }

    best.map(|(_, s, e, w, h)| (s, e, w, h))
}

pub(super) fn process_jpeg(
    data: &[u8],
    build_output: bool,
) -> (Option<Vec<u8>>, MediaRepairReport) {
    let parsed = parse_jpeg(data);

    // 1. Check intact JPEG
    if parsed.has_sof && parsed.has_dqt && parsed.has_dht_or_dac && parsed.has_sos {
        if let Some(eoi_end) = parsed.eoi_end {
            let scan_payload = if eoi_end >= parsed.first_scan_start + 2 {
                &data[parsed.first_scan_start..eoi_end - 2]
            } else {
                &[]
            };
            if has_nontrivial_bytes(scan_payload, 2) {
                let out = if build_output {
                    Some(data[..eoi_end].to_vec())
                } else {
                    None
                };
                return (
                    out,
                    MediaRepairReport::intact(
                        parsed.width,
                        parsed.height,
                        "JPEG yapısı sağlam; doğrudan açılabilir.",
                    ),
                );
            }
        }

        // 2. Truncated or damaged-tail JPEG after valid SOS -> trim cleanly and append FF D9
        let cut = trim_jpeg_truncated_tail(data, parsed.first_scan_start, parsed.best_valid_end);
        if cut > parsed.first_scan_start {
            let scan_payload = &data[parsed.first_scan_start..cut];
            if has_nontrivial_bytes(scan_payload, 2) {
                let out = if build_output {
                    let mut repaired = Vec::with_capacity(cut + 2);
                    repaired.extend_from_slice(&data[..cut]);
                    repaired.push(0xFF);
                    repaired.push(0xD9);
                    Some(repaired)
                } else {
                    None
                };
                return (
                    out,
                    MediaRepairReport::repaired(
                        parsed.width,
                        parsed.height,
                        "Eksik JPEG sonu (EOI) onarıldı; kurtarılan bölüm açılabilir hale getirildi.",
                    ),
                );
            }
        }
    }

    // 3. Main image unusable -> try rescuing an embedded intact EXIF thumbnail
    if let Some((start, end, tw, th)) = rescue_exif_thumbnail(data, &parsed.app_ranges) {
        let out = if build_output {
            Some(data[start..end].to_vec())
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::thumbnail_rescued(
                tw,
                th,
                "Ana görüntü hasarlıydı; gömülü EXIF önizleme fotoğrafı kurtarıldı.",
            ),
        );
    }

    (
        None,
        MediaRepairReport::unrecoverable(
            parsed.width,
            parsed.height,
            "JPEG başlığı veya görüntü verisi ağır hasarlı; açılamaz.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_jpeg_end_rejects_short_or_non_soi_buffers() {
        assert_eq!(find_jpeg_end(&[]), None);
        assert_eq!(find_jpeg_end(&[0xFF, 0xD8, 0xFF]), None);
        assert_eq!(find_jpeg_end(b"NOTJPEG123456"), None);
    }

    #[test]
    fn process_jpeg_handles_missing_scan_as_unrecoverable() {
        let mut buf = vec![0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00];
        buf.extend_from_slice(&[8u8; 64]);
        buf.extend_from_slice(&[0xFF, 0xD9]);
        let (out, rep) = process_jpeg(&buf, true);
        assert!(out.is_none());
        assert_eq!(rep.status, "unrecoverable");
        assert!(!rep.openable);
    }
}
