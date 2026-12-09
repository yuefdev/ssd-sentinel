use super::bytes::read_u16_le;
use super::types::MediaRepairReport;

// ============================================================================
// 5. GIF Inspection & Active Repair
// ============================================================================

pub(super) fn process_gif(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 14 || (!data.starts_with(b"GIF87a") && !data.starts_with(b"GIF89a")) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli GIF başlığı bulunamadı; açılamaz.",
            ),
        );
    }
    let width = read_u16_le(data, 6).unwrap_or(0) as u32;
    let height = read_u16_le(data, 8).unwrap_or(0) as u32;
    if width == 0 || height == 0 {
        return (
            None,
            MediaRepairReport::unrecoverable(None, None, "GIF ekran boyutları geçersiz; açılamaz."),
        );
    }

    let packed = data[10];
    let gct_size = if (packed & 0x80) != 0 {
        3 * (1usize << ((packed & 0x07) + 1))
    } else {
        0
    };
    let mut pos = 13 + gct_size;
    if pos >= data.len() {
        return (
            None,
            MediaRepairReport::unrecoverable(
                Some(width),
                Some(height),
                "GIF renk tablosu veya görüntü bloğu kesilmiş; açılamaz.",
            ),
        );
    }

    let mut complete_images = 0usize;
    let mut last_clean_end = pos;
    let mut partial_image_fix: Option<(usize, u8)> = None; // (sub_block_len_offset, new_len)
    let mut needs_sub_terminator = false;

    while pos < data.len() {
        match data[pos] {
            0x3B => {
                // Proper GIF trailer.
                if complete_images >= 1 {
                    let end = pos + 1;
                    let out = if build_output {
                        Some(data[..end].to_vec())
                    } else {
                        None
                    };
                    return (
                        out,
                        MediaRepairReport::intact(
                            Some(width),
                            Some(height),
                            "GIF yapısı sağlam; doğrudan açılabilir.",
                        ),
                    );
                }
                return (
                    None,
                    MediaRepairReport::unrecoverable(
                        Some(width),
                        Some(height),
                        "GIF dosyasında görüntü karesi bulunamadı; açılamaz.",
                    ),
                );
            }
            0x21 => {
                // Extension introducer.
                if pos + 2 >= data.len() {
                    break;
                }
                let mut cur = pos + 2;
                let mut ext_ok = false;
                while cur < data.len() {
                    let sub_len = data[cur] as usize;
                    cur += 1;
                    if sub_len == 0 {
                        ext_ok = true;
                        break;
                    }
                    if cur + sub_len > data.len() {
                        break;
                    }
                    cur += sub_len;
                }
                if !ext_ok {
                    break;
                }
                pos = cur;
                last_clean_end = pos;
            }
            0x2C => {
                // Image Descriptor (10 bytes).
                if pos + 10 > data.len() {
                    break;
                }
                let img_w = read_u16_le(data, pos + 5).unwrap_or(0);
                let img_h = read_u16_le(data, pos + 7).unwrap_or(0);
                if img_w == 0 || img_h == 0 {
                    break;
                }
                let img_packed = data[pos + 9];
                let lct_size = if (img_packed & 0x80) != 0 {
                    3 * (1usize << ((img_packed & 0x07) + 1))
                } else {
                    0
                };
                let lzw_pos = pos + 10 + lct_size;
                if lzw_pos >= data.len() {
                    break;
                }
                let lzw_min = data[lzw_pos];
                if !(2..=12).contains(&lzw_min) {
                    break;
                }

                let mut cur = lzw_pos + 1;
                let mut img_data_bytes = 0usize;
                let mut finished_img = false;

                while cur < data.len() {
                    let sub_len = data[cur] as usize;
                    if sub_len == 0 {
                        cur += 1;
                        finished_img = true;
                        break;
                    }
                    if cur + 1 + sub_len <= data.len() {
                        img_data_bytes += sub_len;
                        cur += 1 + sub_len;
                    } else {
                        // Truncated mid-sub-block!
                        let avail = data.len() - (cur + 1);
                        if avail > 0 {
                            img_data_bytes += avail;
                            partial_image_fix = Some((cur, avail as u8));
                            needs_sub_terminator = true;
                            last_clean_end = data.len();
                        } else if img_data_bytes > 0 {
                            needs_sub_terminator = true;
                            last_clean_end = cur;
                        }
                        break;
                    }
                }

                if finished_img && img_data_bytes > 0 {
                    complete_images += 1;
                    pos = cur;
                    last_clean_end = pos;
                } else if !finished_img && img_data_bytes > 0 {
                    if cur >= data.len() && partial_image_fix.is_none() {
                        needs_sub_terminator = true;
                        last_clean_end = data.len();
                    }
                    complete_images += 1;
                    break;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }

    if complete_images >= 1 {
        let out = if build_output {
            let mut repaired = data[..last_clean_end].to_vec();
            if let Some((off, new_len)) = partial_image_fix {
                if off < repaired.len() {
                    repaired[off] = new_len;
                }
            }
            if needs_sub_terminator {
                repaired.push(0x00);
            }
            repaired.push(0x3B);
            Some(repaired)
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::repaired(
                Some(width),
                Some(height),
                "Eksik GIF alt-blok sonlandırıcı/trailer (0x3B) onarıldı; görsel açılabilir.",
            ),
        );
    }

    (
        None,
        MediaRepairReport::unrecoverable(
            Some(width),
            Some(height),
            "GIF görüntü akışı bulunamadı veya hasarlı; açılamaz.",
        ),
    )
}
