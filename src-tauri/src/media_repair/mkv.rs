use super::bytes::has_nontrivial_bytes;
use super::types::MediaRepairReport;

// ============================================================================
// 9. MKV / WEBM (EBML) Inspection & Active Truncation Repair
// ============================================================================

fn read_ebml_id(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let first = *data.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 4 || pos + width > data.len() {
        return None;
    }
    let mut id = 0u32;
    for i in 0..width {
        id = (id << 8) | u32::from(data[pos + i]);
    }
    Some((id, width))
}

/// Returns `(Option<size>, vint_width)` where `None` means EBML "unknown size" (all 1-bits).
fn read_ebml_size(data: &[u8], pos: usize) -> Option<(Option<u64>, usize)> {
    let first = *data.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 8 || pos + width > data.len() {
        return None;
    }
    let mask = if width == 8 {
        0u8
    } else {
        (1u8 << (8 - width)) - 1
    };
    let mut val = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;
    for i in 1..width {
        let b = data[pos + i];
        if b != 0xFF {
            all_ones = false;
        }
        val = (val << 8) | u64::from(b);
    }
    if all_ones {
        Some((None, width))
    } else {
        Some((Some(val), width))
    }
}

fn write_ebml_unknown_vint(buf: &mut [u8], pos: usize, width: usize) {
    if width == 0 || width > 8 || pos + width > buf.len() {
        return;
    }
    let lead = if width == 8 {
        0x01u8
    } else {
        (1u8 << (8 - width)) | ((1u8 << (8 - width)) - 1)
    };
    buf[pos] = lead;
    for b in &mut buf[pos + 1..pos + width] {
        *b = 0xFF;
    }
}

const MAX_EBML_DEPTH: usize = 32;

fn parse_mkv_video_dims(tracks_payload: &[u8], depth: usize) -> (Option<u32>, Option<u32>) {
    if depth >= MAX_EBML_DEPTH {
        return (None, None);
    }
    let mut w = None;
    let mut h = None;
    // Scan inside Tracks for Video (0xE0) -> PixelWidth (0xB0) & PixelHeight (0xBA)
    let mut pos = 0usize;
    while pos + 2 < tracks_payload.len() {
        if let Some((id, id_len)) = read_ebml_id(tracks_payload, pos) {
            if let Some((Some(sz), sz_len)) = read_ebml_size(tracks_payload, pos + id_len) {
                let body_start = pos + id_len + sz_len;
                if let Some(body_end) = usize::try_from(sz)
                    .ok()
                    .and_then(|n| body_start.checked_add(n))
                    .filter(|&end| end <= tracks_payload.len())
                {
                    if id == 0xAE || id == 0xE0 {
                        let (sw, sh) =
                            parse_mkv_video_dims(&tracks_payload[body_start..body_end], depth + 1);
                        if w.is_none() {
                            w = sw;
                        }
                        if h.is_none() {
                            h = sh;
                        }
                    } else if (id == 0xB0 || id == 0xBA) && (1..=4).contains(&sz) {
                        let mut v = 0u32;
                        for &b in &tracks_payload[body_start..body_end] {
                            v = (v << 8) | u32::from(b);
                        }
                        if (1..=16_384).contains(&v) {
                            if id == 0xB0 {
                                w = Some(v);
                            } else {
                                h = Some(v);
                            }
                        }
                    }
                    pos = body_end;
                    continue;
                }
            }
        }
        pos += 1;
    }
    (w, h)
}

pub(super) fn process_mkv(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 24 || !data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli MKV/WebM EBML başlığı bulunamadı; oynatılamaz.",
            ),
        );
    }

    let Some((Some(ebml_sz), ebml_vint_w)) = read_ebml_size(data, 4) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM EBML boyutu geçersiz; oynatılamaz.",
            ),
        );
    };
    let Some(seg_search_start) = usize::try_from(ebml_sz)
        .ok()
        .and_then(|sz| (4 + ebml_vint_w).checked_add(sz))
    else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM EBML boyutu geçersiz; oynatılamaz.",
            ),
        );
    };
    if seg_search_start
        .checked_add(8)
        .is_none_or(|n| n > data.len())
    {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment başlığı eksik; oynatılamaz.",
            ),
        );
    }

    // Locate Segment (18 53 80 67)
    let seg_pos = if data[seg_search_start..].starts_with(&[0x18, 0x53, 0x80, 0x67]) {
        seg_search_start
    } else if let Some(rel) = data[seg_search_start..data.len().min(seg_search_start + 64)]
        .windows(4)
        .position(|w| w == [0x18, 0x53, 0x80, 0x67])
    {
        seg_search_start + rel
    } else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment (18 53 80 67) bulunamadı; oynatılamaz.",
            ),
        );
    };

    let Some((seg_sz_opt, seg_vint_w)) = read_ebml_size(data, seg_pos + 4) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment boyutu geçersiz; oynatılamaz.",
            ),
        );
    };

    let seg_body_start = seg_pos + 4 + seg_vint_w;
    let seg_truncated =
        seg_sz_opt.is_some_and(|sz| (seg_body_start as u64).saturating_add(sz) > data.len() as u64);

    // Walk Level-1 elements inside Segment for Tracks (16 54 AE 6B) and Cluster (1F 43 B6 75).
    let mut pos = seg_body_start;
    let mut has_tracks = false;
    let mut has_cluster = false;
    let mut width = None;
    let mut height = None;
    let mut truncated_cluster_vint: Option<(usize, usize)> = None;

    while pos + 4 <= data.len() {
        let Some((id, id_len)) = read_ebml_id(data, pos) else {
            break;
        };
        let Some((sz_opt, sz_w)) = read_ebml_size(data, pos + id_len) else {
            break;
        };
        let body_start = pos + id_len + sz_w;
        if body_start > data.len() {
            break;
        }

        match id {
            0x1654_AE6B => {
                // Tracks
                let body_end = sz_opt
                    .map(|s| (body_start as u64).saturating_add(s).min(data.len() as u64) as usize)
                    .unwrap_or(data.len());
                if body_end > body_start + 4 {
                    has_tracks = true;
                    let (w, h) = parse_mkv_video_dims(&data[body_start..body_end], 0);
                    if width.is_none() {
                        width = w;
                        height = h;
                    }
                }
            }
            0x1F43_B675 => {
                // Cluster
                let avail = data.len() - body_start;
                if avail >= 4 && has_nontrivial_bytes(&data[body_start..], 2) {
                    has_cluster = true;
                    if sz_opt
                        .is_some_and(|s| (body_start as u64).saturating_add(s) > data.len() as u64)
                    {
                        truncated_cluster_vint = Some((pos + id_len, sz_w));
                    }
                }
            }
            _ => {}
        }

        match sz_opt {
            Some(sz) => {
                let next = (body_start as u64).saturating_add(sz);
                if next > data.len() as u64 {
                    break;
                }
                pos = next as usize;
            }
            None => {
                // Unknown-sized element: scan forward for Tracks/Cluster signatures if still missing.
                if !has_tracks {
                    if let Some(rel) = data[body_start..]
                        .windows(4)
                        .position(|w| w == [0x16, 0x54, 0xAE, 0x6B])
                    {
                        pos = body_start + rel;
                        continue;
                    }
                }
                if !has_cluster {
                    if let Some(rel) = data[body_start..]
                        .windows(4)
                        .position(|w| w == [0x1F, 0x43, 0xB6, 0x75])
                    {
                        pos = body_start + rel;
                        continue;
                    }
                }
                break;
            }
        }
    }

    if !has_tracks || !has_cluster {
        return (
            None,
            MediaRepairReport::unrecoverable(
                width,
                height,
                "MKV/WebM iz bilgisi (Tracks) veya medya kümesi (Cluster) eksik; oynatılamaz.",
            ),
        );
    }

    if seg_truncated || truncated_cluster_vint.is_some() {
        let out = if build_output {
            let mut repaired = data.to_vec();
            if seg_truncated {
                write_ebml_unknown_vint(&mut repaired, seg_pos + 4, seg_vint_w);
            }
            if let Some((vpos, vw)) = truncated_cluster_vint {
                write_ebml_unknown_vint(&mut repaired, vpos, vw);
            }
            Some(repaired)
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::repaired(
                width,
                height,
                "Kesilmiş MKV/WebM segment/küme boyutu onarıldı; kurtarılan bölüm oynatılabilir.",
            ),
        );
    }

    (
        if build_output {
            Some(data.to_vec())
        } else {
            None
        },
        MediaRepairReport::intact(
            width,
            height,
            "MKV/WebM yapısı (EBML + Tracks + Cluster) sağlam; doğrudan oynatılabilir.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_ebml_id_and_size_handle_bounds_and_unknown_vint() {
        assert_eq!(read_ebml_id(&[], 0), None);
        assert_eq!(
            read_ebml_id(&[0x1A, 0x45, 0xDF, 0xA3], 0),
            Some((0x1A45_DFA3, 4))
        );
        assert_eq!(read_ebml_size(&[0xFF], 0), Some((None, 1)));
        assert_eq!(read_ebml_size(&[0x85], 0), Some((Some(5), 1)));
    }

    #[test]
    fn process_mkv_rejects_overflowing_ebml_header_size_cleanly() {
        let mut data = vec![0x1A, 0x45, 0xDF, 0xA3];
        // 8-byte VINT representing (2^56 - 2), overflowing checked additions cleanly
        data.extend_from_slice(&[0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE]);
        data.resize(64, 0x00);
        let (out, rep) = process_mkv(&data, true);
        assert!(out.is_none());
        assert_eq!(rep.status, "unrecoverable");
    }
}
