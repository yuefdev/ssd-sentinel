use super::bytes::{read_i32_le, read_u16_le, read_u32_le};
use super::types::MediaRepairReport;

// ============================================================================
// 6. BMP Inspection & Active Scanline/Header Repair
// ============================================================================

pub(super) fn process_bmp(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 54 || &data[0..2] != b"BM" {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli BMP başlığı bulunamadı; açılamaz.",
            ),
        );
    }

    let bf_size = read_u32_le(data, 2).unwrap_or(0);
    let bf_off_bits = read_u32_le(data, 10).unwrap_or(0) as usize;
    let dib_size = read_u32_le(data, 14).unwrap_or(0) as usize;
    let bi_width = read_i32_le(data, 18).unwrap_or(0);
    let bi_height = read_i32_le(data, 22).unwrap_or(0);
    let bi_planes = read_u16_le(data, 26).unwrap_or(0);
    let bi_bpp = read_u16_le(data, 28).unwrap_or(0);
    let bi_compression = read_u32_le(data, 30).unwrap_or(u32::MAX);
    let bi_size_image = read_u32_le(data, 34).unwrap_or(0) as usize;

    let abs_height = bi_height.unsigned_abs();
    if dib_size < 40
        || bf_off_bits < 14usize.saturating_add(dib_size)
        || bf_off_bits >= data.len()
        || !(1..=65_535).contains(&bi_width)
        || !(1..=65_535).contains(&abs_height)
        || bi_planes != 1
        || !matches!(bi_bpp, 1 | 4 | 8 | 16 | 24 | 32)
        || bi_compression > 6
    {
        return (
            None,
            MediaRepairReport::unrecoverable(None, None, "BMP DIB başlığı geçersiz; açılamaz."),
        );
    }

    let width = bi_width as u32;
    let avail_pixels = data.len() - bf_off_bits;
    if avail_pixels == 0 {
        return (
            None,
            MediaRepairReport::unrecoverable(
                Some(width),
                Some(abs_height),
                "BMP piksel verisi eksik; açılamaz.",
            ),
        );
    }

    // Uncompressed / bitfields BMP
    if matches!(bi_compression, 0 | 3 | 6) {
        let row_stride = ((u64::from(width) * u64::from(bi_bpp)).div_ceil(32)) * 4;
        if row_stride == 0 {
            return (
                None,
                MediaRepairReport::unrecoverable(
                    None,
                    None,
                    "BMP satır uzunluğu geçersiz; açılamaz.",
                ),
            );
        }
        let expected_pixels = row_stride.saturating_mul(u64::from(abs_height));
        let expected_total = (bf_off_bits as u64).saturating_add(expected_pixels);

        if avail_pixels as u64 >= expected_pixels {
            let header_consistent =
                (bf_size as u64) >= expected_total && (bf_size as usize) <= data.len();
            if header_consistent {
                let out = if build_output {
                    Some(data[..expected_total as usize].to_vec())
                } else {
                    None
                };
                return (
                    out,
                    MediaRepairReport::intact(
                        Some(width),
                        Some(abs_height),
                        "BMP yapısı sağlam; doğrudan açılabilir.",
                    ),
                );
            }
            let new_total = expected_total as usize;
            let out = if build_output {
                let mut repaired = data[..new_total].to_vec();
                repaired[2..6].copy_from_slice(&(new_total as u32).to_le_bytes());
                repaired[34..38].copy_from_slice(&(expected_pixels as u32).to_le_bytes());
                Some(repaired)
            } else {
                None
            };
            return (
                out,
                MediaRepairReport::repaired(
                    Some(width),
                    Some(abs_height),
                    "BMP dosya boyutu başlığı onarıldı; görsel açılabilir.",
                ),
            );
        }

        // Truncated pixel array -> clamp height to complete recovered scanlines (preserving sign).
        let complete_rows = (avail_pixels as u64) / row_stride;
        if complete_rows >= 1 {
            let new_img_size = (complete_rows * row_stride) as usize;
            let new_total = bf_off_bits + new_img_size;
            let new_h_i32 = if bi_height < 0 {
                -(complete_rows as i32)
            } else {
                complete_rows as i32
            };
            let out = if build_output {
                let mut repaired = data[..new_total].to_vec();
                repaired[2..6].copy_from_slice(&(new_total as u32).to_le_bytes());
                repaired[22..26].copy_from_slice(&new_h_i32.to_le_bytes());
                repaired[34..38].copy_from_slice(&(new_img_size as u32).to_le_bytes());
                Some(repaired)
            } else {
                None
            };
            return (
                out,
                MediaRepairReport::repaired(
                    Some(width),
                    Some(complete_rows as u32),
                    format!(
                        "Kesilmiş BMP başlığı onarıldı ({complete_rows}/{abs_height} satır kurtarıldı)."
                    ),
                ),
            );
        }

        return (
            None,
            MediaRepairReport::unrecoverable(
                Some(width),
                Some(abs_height),
                "BMP dosyasında tek tam tarama satırı bile yok; açılamaz.",
            ),
        );
    }

    // RLE4 / RLE8 BMP (do not append RLE EOI markers to BI_JPEG / BI_PNG streams)
    if matches!(bi_compression, 1 | 2) && avail_pixels >= 2 {
        let expected_end = bf_off_bits.saturating_add(bi_size_image);
        if bi_size_image > 0
            && expected_end <= data.len()
            && (bf_size as usize) >= expected_end
            && (bf_size as usize) <= data.len()
        {
            return (
                if build_output {
                    Some(data[..expected_end].to_vec())
                } else {
                    None
                },
                MediaRepairReport::intact(
                    Some(width),
                    Some(abs_height),
                    "BMP (RLE) yapısı sağlam; doğrudan açılabilir.",
                ),
            );
        }
        let out = if build_output {
            let mut repaired = data.to_vec();
            repaired.extend_from_slice(&[0x00, 0x01]); // RLE End-Of-Bitmap marker
            let new_total = repaired.len() as u32;
            let new_img = (repaired.len() - bf_off_bits) as u32;
            repaired[2..6].copy_from_slice(&new_total.to_le_bytes());
            repaired[34..38].copy_from_slice(&new_img.to_le_bytes());
            Some(repaired)
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::repaired(
                Some(width),
                Some(abs_height),
                "Kesilmiş BMP (RLE) başlığı ve bitiş işareti onarıldı.",
            ),
        );
    }

    (
        None,
        MediaRepairReport::unrecoverable(
            Some(width),
            Some(abs_height),
            "BMP piksel verisi eksik; açılamaz.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_bmp_repairs_rle_header_with_zero_bf_size() {
        // Minimal 1x1 8bpp RLE8 BMP at offset 54 with 2 pixel bytes (`00 01`) and zeroed bfSize.
        let mut bmp = vec![0u8; 56];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&0u32.to_le_bytes()); // corrupt bfSize = 0
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes()); // bfOffBits
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // biSize
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes()); // biWidth
        bmp[22..26].copy_from_slice(&1i32.to_le_bytes()); // biHeight
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
        bmp[28..30].copy_from_slice(&8u16.to_le_bytes()); // biBitCount
        bmp[30..34].copy_from_slice(&1u32.to_le_bytes()); // BI_RLE8
        bmp[34..38].copy_from_slice(&2u32.to_le_bytes()); // biSizeImage = 2
        bmp[54..56].copy_from_slice(&[0x01, 0x00]); // EOI pixel data

        let (out, rep) = process_bmp(&bmp, true);
        assert_eq!(rep.status, "repaired");
        let repaired = out.expect("repaired output");
        assert_eq!(
            u32::from_le_bytes(repaired[2..6].try_into().unwrap()) as usize,
            repaired.len()
        );
    }
}
