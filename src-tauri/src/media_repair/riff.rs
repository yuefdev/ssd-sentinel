use super::bytes::{has_nontrivial_bytes, read_u32_le};
use super::types::MediaRepairReport;

/// Reads RIFF size header (`+4..+8`) + 8 for AVI/WEBP/WAV, clamped safely to slice bounds.
pub fn find_riff_size(data: &[u8]) -> Option<usize> {
    if data.len() < 12 || &data[0..4] != b"RIFF" {
        return None;
    }
    let form = &data[8..12];
    if !matches!(form, b"WEBP" | b"AVI " | b"WAVE") {
        return None;
    }
    let payload_sz = read_u32_le(data, 4)? as usize;
    let total = payload_sz.checked_add(8)?;
    if total < 12 {
        return None;
    }
    Some(total.min(data.len()))
}

// ============================================================================
// 7. RIFF Container Formats: WEBP, AVI, WAV
// ============================================================================

fn parse_webp_dimensions(fourcc: &[u8], payload: &[u8]) -> Option<(u32, u32)> {
    match fourcc {
        b"VP8 " => {
            if payload.len() < 10 {
                return None;
            }
            if (payload[0] & 0x01) != 0 || payload[3..6] != [0x9D, 0x01, 0x2A] {
                return None;
            }
            let w = (u16::from_le_bytes([payload[6], payload[7]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([payload[8], payload[9]]) & 0x3FFF) as u32;
            (w > 0 && h > 0).then_some((w, h))
        }
        b"VP8L" => {
            if payload.len() < 5 || payload[0] != 0x2F {
                return None;
            }
            let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        b"VP8X" => {
            if payload.len() < 10 {
                return None;
            }
            let w = 1
                + (u32::from(payload[4])
                    | (u32::from(payload[5]) << 8)
                    | (u32::from(payload[6]) << 16));
            let h = 1
                + (u32::from(payload[7])
                    | (u32::from(payload[8]) << 8)
                    | (u32::from(payload[9]) << 16));
            (w > 0 && h > 0 && w <= 16_384 && h <= 16_384).then_some((w, h))
        }
        _ => None,
    }
}

pub(super) fn process_webp(
    data: &[u8],
    build_output: bool,
) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 24 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli WebP RIFF başlığı bulunamadı; açılamaz.",
            ),
        );
    }

    let first_cc = &data[12..16];
    if !matches!(first_cc, b"VP8 " | b"VP8L" | b"VP8X") {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "WebP VP8/VP8L/VP8X akış başlığı eksik; açılamaz.",
            ),
        );
    }

    let declared_riff_total = (read_u32_le(data, 4).unwrap_or(0) as usize).saturating_add(8);
    let first_payload = &data[20..];
    let Some((width, height)) = parse_webp_dimensions(first_cc, first_payload) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "WebP görüntü başlığı (VP8/VP8L/VP8X) bozuk; açılamaz.",
            ),
        );
    };

    // Walk sub-chunks to see whether RIFF/chunk lengths fit inside available bytes.
    let mut pos = 12usize;
    let mut needs_patch = declared_riff_total > data.len() || declared_riff_total < 24;
    let mut truncated_chunk_off: Option<usize> = None;
    let mut has_image_payload = false;

    while pos + 8 <= data.len() {
        let cc = &data[pos..pos + 4];
        if !cc.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            break;
        }
        let csz = read_u32_le(data, pos + 4).unwrap_or(0) as usize;
        let payload_start = pos + 8;
        let avail = data.len() - payload_start;
        if matches!(cc, b"VP8 " | b"VP8L" | b"ANMF")
            && avail >= 5
            && has_nontrivial_bytes(&data[payload_start..], 2)
        {
            has_image_payload = true;
        }
        if csz > avail {
            needs_patch = true;
            truncated_chunk_off = Some(pos);
            break;
        }
        let padded = csz.saturating_add(csz & 1);
        let Some(next) = payload_start.checked_add(padded) else {
            break;
        };
        pos = next;
        if pos >= declared_riff_total {
            break;
        }
    }

    if !has_image_payload && first_cc == b"VP8X" {
        return (
            None,
            MediaRepairReport::unrecoverable(
                Some(width),
                Some(height),
                "WebP VP8X başlığı var ancak görüntü karesi yok; açılamaz.",
            ),
        );
    }

    if !needs_patch {
        let intact_end = declared_riff_total.min(data.len());
        return (
            if build_output {
                Some(data[..intact_end].to_vec())
            } else {
                None
            },
            MediaRepairReport::intact(
                Some(width),
                Some(height),
                "WebP yapısı sağlam; doğrudan açılabilir.",
            ),
        );
    }

    let out = if build_output {
        let mut repaired = data.to_vec();
        if let Some(chunk_off) = truncated_chunk_off {
            let new_csz = (repaired.len() - (chunk_off + 8)) as u32;
            repaired[chunk_off + 4..chunk_off + 8].copy_from_slice(&new_csz.to_le_bytes());
        }
        let new_riff_sz = (repaired.len() - 8) as u32;
        repaired[4..8].copy_from_slice(&new_riff_sz.to_le_bytes());
        Some(repaired)
    } else {
        None
    };

    (
        out,
        MediaRepairReport::repaired(
            Some(width),
            Some(height),
            "Kesilmiş WebP RIFF ve veri parçası boyutu onarıldı; görsel açılabilir.",
        ),
    )
}

fn parse_avi_avih_dims(hdrl_data: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut pos = 0usize;
    while pos + 8 <= hdrl_data.len() {
        let id = &hdrl_data[pos..pos + 4];
        let sz = read_u32_le(hdrl_data, pos + 4).unwrap_or(0) as usize;
        if id == b"avih" && pos + 8 + 40 <= hdrl_data.len() && sz >= 40 {
            let w = read_u32_le(hdrl_data, pos + 8 + 32).unwrap_or(0);
            let h = read_u32_le(hdrl_data, pos + 8 + 36).unwrap_or(0);
            if (1..=16_384).contains(&w) && (1..=16_384).contains(&h) {
                return (Some(w), Some(h));
            }
        }
        let step = 8usize.saturating_add(sz).saturating_add(sz & 1);
        if step < 8 || pos.checked_add(step).is_none_or(|n| n > hdrl_data.len()) {
            break;
        }
        pos += step;
    }
    (None, None)
}

pub(super) fn process_avi(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 32 || &data[0..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli AVI RIFF başlığı bulunamadı; oynatılamaz.",
            ),
        );
    }

    let declared_riff_total = (read_u32_le(data, 4).unwrap_or(0) as usize).saturating_add(8);
    let mut pos = 12usize;
    let mut has_hdrl = false;
    let mut width = None;
    let mut height = None;
    let mut movi_info: Option<(usize, usize, bool)> = None; // (list_offset, declared_end, truncated)

    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let sz = read_u32_le(data, pos + 4).unwrap_or(0) as usize;
        let payload_start = pos + 8;

        if id == b"LIST" && payload_start + 4 <= data.len() {
            let list_type = &data[payload_start..payload_start + 4];
            let declared_end = payload_start.saturating_add(sz);
            if list_type == b"hdrl" {
                if declared_end <= data.len() && sz >= 12 {
                    has_hdrl = true;
                    let (w, h) = parse_avi_avih_dims(&data[payload_start + 4..declared_end]);
                    width = w;
                    height = h;
                } else {
                    break;
                }
            } else if list_type == b"movi" {
                let truncated = declared_end > data.len();
                movi_info = Some((pos, declared_end, truncated));
                if truncated {
                    break;
                }
            }
        }

        let step = 8usize.saturating_add(sz).saturating_add(sz & 1);
        if step < 8 || pos.checked_add(step).is_none_or(|n| n > data.len()) {
            break;
        }
        pos += step;
    }

    let Some((movi_off, _movi_decl_end, movi_truncated)) = movi_info else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                width,
                height,
                "AVI başlığı (hdrl) veya medya akışı (movi) eksik; oynatılamaz.",
            ),
        );
    };

    if !has_hdrl {
        return (
            None,
            MediaRepairReport::unrecoverable(
                width,
                height,
                "AVI hdrl başlık listesi eksik; oynatılamaz.",
            ),
        );
    }

    let movi_data_start = movi_off + 12;
    if movi_data_start + 8 > data.len() || !has_nontrivial_bytes(&data[movi_data_start..], 4) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                width,
                height,
                "AVI movi medya verisi boş veya sıfırlanmış; oynatılamaz.",
            ),
        );
    }

    let riff_truncated = declared_riff_total > data.len() || declared_riff_total < movi_data_start;
    if !riff_truncated && !movi_truncated {
        let end = declared_riff_total.min(data.len());
        return (
            if build_output {
                Some(data[..end].to_vec())
            } else {
                None
            },
            MediaRepairReport::intact(
                width,
                height,
                "AVI kapsayıcısı (hdrl + movi) sağlam; doğrudan oynatılabilir.",
            ),
        );
    }

    // Truncated AVI -> find clean end inside `movi` (last complete sub-chunk if any, else EOF).
    let mut sub_pos = movi_data_start;
    let mut last_complete_frame = movi_data_start;
    while sub_pos + 8 <= data.len() {
        let sub_cc = &data[sub_pos..sub_pos + 4];
        if !sub_cc
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b' ')
        {
            break;
        }
        let sub_sz = read_u32_le(data, sub_pos + 4).unwrap_or(0) as usize;
        let next = sub_pos
            .saturating_add(8)
            .saturating_add(sub_sz)
            .saturating_add(sub_sz & 1);
        if next <= data.len() && next > sub_pos {
            last_complete_frame = next;
            sub_pos = next;
        } else {
            break;
        }
    }

    let final_end = if last_complete_frame > movi_data_start {
        last_complete_frame
    } else {
        data.len()
    };

    let out = if build_output {
        let mut repaired = data[..final_end].to_vec();
        let new_movi_sz = (repaired.len() - (movi_off + 8)) as u32;
        repaired[movi_off + 4..movi_off + 8].copy_from_slice(&new_movi_sz.to_le_bytes());
        let new_riff_sz = (repaired.len() - 8) as u32;
        repaired[4..8].copy_from_slice(&new_riff_sz.to_le_bytes());
        Some(repaired)
    } else {
        None
    };

    (
        out,
        MediaRepairReport::repaired(
            width,
            height,
            "Kesilmiş AVI RIFF/movi boyutu onarıldı; kurtarılan bölüm oynatılabilir.",
        ),
    )
}

pub(super) fn process_wav(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli WAV RIFF başlığı bulunamadı; açılamaz.",
            ),
        );
    }

    let declared_riff_total = (read_u32_le(data, 4).unwrap_or(0) as usize).saturating_add(8);
    let mut pos = 12usize;
    let mut has_fmt = false;
    let mut data_chunk: Option<(usize, usize, bool)> = None;

    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        let sz = read_u32_le(data, pos + 4).unwrap_or(0) as usize;
        let payload_start = pos + 8;
        if id == b"fmt " && sz >= 16 && payload_start + sz <= data.len() {
            has_fmt = true;
        } else if id == b"data" {
            let truncated = payload_start.saturating_add(sz) > data.len();
            data_chunk = Some((pos, sz, truncated));
            if truncated {
                break;
            }
        }
        let step = 8usize.saturating_add(sz).saturating_add(sz & 1);
        if step < 8 || pos.checked_add(step).is_none_or(|n| n > data.len()) {
            break;
        }
        pos += step;
    }

    let Some((data_off, _decl_sz, data_truncated)) = data_chunk else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "WAV ses verisi (data) bölümü eksik; oynatılamaz.",
            ),
        );
    };
    if !has_fmt || data_off + 8 >= data.len() {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "WAV biçim başlığı (fmt) eksik; oynatılamaz.",
            ),
        );
    }

    let riff_truncated = declared_riff_total > data.len() || declared_riff_total < data_off + 8;
    if !riff_truncated && !data_truncated {
        return (
            if build_output {
                Some(data[..declared_riff_total.min(data.len())].to_vec())
            } else {
                None
            },
            MediaRepairReport::intact(None, None, "WAV ses yapısı sağlam; doğrudan oynatılabilir."),
        );
    }

    let out = if build_output {
        let mut repaired = data.to_vec();
        let new_data_sz = (repaired.len() - (data_off + 8)) as u32;
        repaired[data_off + 4..data_off + 8].copy_from_slice(&new_data_sz.to_le_bytes());
        let new_riff_sz = (repaired.len() - 8) as u32;
        repaired[4..8].copy_from_slice(&new_riff_sz.to_le_bytes());
        Some(repaired)
    } else {
        None
    };

    (
        out,
        MediaRepairReport::repaired(
            None,
            None,
            "Kesilmiş WAV RIFF/data başlığı onarıldı; kurtarılan ses oynatılabilir.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_riff_size_validates_form_and_clamps_to_buffer() {
        assert_eq!(find_riff_size(&[]), None);
        assert_eq!(find_riff_size(b"RIFF\x20\x00\x00\x00XXXX"), None);
        let buf = b"RIFF\x10\x00\x00\x00WEBP1234567890123456";
        assert_eq!(find_riff_size(buf), Some(24));
        let truncated = b"RIFF\xFF\x00\x00\x00WAVE1234";
        assert_eq!(find_riff_size(truncated), Some(truncated.len()));
    }

    #[test]
    fn process_webp_and_avi_handle_corrupt_headers_and_overflow_chunk_size() {
        let mut corrupt_webp = b"RIFF\x20\x00\x00\x00WEBPVP8 \x08\x00\x00\x00".to_vec();
        corrupt_webp.resize(32, 0x00);
        let (out, rep) = process_webp(&corrupt_webp, true);
        assert!(out.is_none());
        assert_eq!(rep.status, "unrecoverable");

        let mut avi_hdrl = Vec::new();
        avi_hdrl.extend_from_slice(b"avih");
        avi_hdrl.extend_from_slice(&u32::MAX.to_le_bytes());
        avi_hdrl.extend_from_slice(&[0u8; 40]);
        assert_eq!(parse_avi_avih_dims(&avi_hdrl), (None, None));
    }
}
