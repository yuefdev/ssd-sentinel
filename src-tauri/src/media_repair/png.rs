use super::bytes::{crc32, crc32_two, read_u32_be, PNG_IEND_CHUNK, PNG_SIGNATURE};
use super::types::MediaRepairReport;

/// Walks PNG chunks (`IHDR`..`IEND`) using chunk lengths instead of naive signature scanning.
pub fn find_png_end(data: &[u8]) -> Option<usize> {
    if data.len() < 33 || !data.starts_with(&PNG_SIGNATURE) {
        return None;
    }
    parse_png_ihdr(data)?;

    let mut pos = 8usize;
    let mut seen_idat = false;
    while pos + 12 <= data.len() {
        let chunk_len = read_u32_be(data, pos)? as usize;
        let ctype = &data[pos + 4..pos + 8];
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            break;
        }
        let Some(chunk_end) = pos.checked_add(12).and_then(|v| v.checked_add(chunk_len)) else {
            break;
        };
        if ctype == b"IDAT" && (pos + 8 < data.len()) {
            seen_idat = true;
        }
        if chunk_end > data.len() {
            if seen_idat {
                return Some(data.len());
            }
            return None;
        }
        pos = chunk_end;
        if ctype == b"IEND" && chunk_len == 0 {
            return Some(pos);
        }
    }

    if seen_idat && pos > 33 {
        Some(pos)
    } else {
        None
    }
}

// ============================================================================
// 4. PNG Parser & Active Chunk/CRC-32/IEND Repairer
// ============================================================================

struct PngIhdr {
    width: u32,
    height: u32,
    color_type: u8,
    crc_valid: bool,
}

fn parse_png_ihdr(data: &[u8]) -> Option<PngIhdr> {
    if data.len() < 33 || !data.starts_with(&PNG_SIGNATURE) {
        return None;
    }
    let len = read_u32_be(data, 8)?;
    if len != 13 || &data[12..16] != b"IHDR" {
        return None;
    }
    let width = read_u32_be(data, 16)?;
    let height = read_u32_be(data, 20)?;
    if width == 0 || width > 65_535 || height == 0 || height > 65_535 {
        return None;
    }
    let bit_depth = data[24];
    let color_type = data[25];
    let compression = data[26];
    let filter = data[27];
    let interlace = data[28];

    let valid_pair = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        4 => matches!(bit_depth, 8 | 16),
        6 => matches!(bit_depth, 8 | 16),
        _ => false,
    };
    if !valid_pair || compression != 0 || filter != 0 || interlace > 1 {
        return None;
    }

    let stored_crc = read_u32_be(data, 29)?;
    let calc_crc = crc32(&data[12..29]);

    Some(PngIhdr {
        width,
        height,
        color_type,
        crc_valid: stored_crc == calc_crc,
    })
}

fn is_valid_zlib_header(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    cm == 8 && cinfo <= 7 && (((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0)
}

pub(super) fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(payload);
    let c = crc32_two(ctype, payload);
    out.extend_from_slice(&c.to_be_bytes());
}

pub(super) fn process_png(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    let Some(ihdr) = parse_png_ihdr(data) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli PNG imzası veya IHDR başlığı bulunamadı; açılamaz.",
            ),
        );
    };

    let mut pos = 8usize;
    let mut kept_chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    let mut has_plte = false;
    let mut first_idat_checked = false;
    let mut first_idat_zlib_ok = false;
    let mut idat_bytes_total = 0usize;
    let mut seen_valid_iend = false;
    let mut intact_end = 0usize;
    let mut any_crc_fixed = !ihdr.crc_valid;
    let mut truncated_chunk = false;

    while pos + 8 <= data.len() {
        let Some(chunk_len) = read_u32_be(data, pos).map(|v| v as usize) else {
            break;
        };
        let ctype: [u8; 4] = match data[pos + 4..pos + 8].try_into() {
            Ok(v) => v,
            Err(_) => break,
        };
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            truncated_chunk = true;
            break;
        }

        let payload_start = pos + 8;
        let full_chunk_end = pos.checked_add(12).and_then(|v| v.checked_add(chunk_len));

        match full_chunk_end {
            Some(end) if end <= data.len() => {
                let payload = &data[payload_start..payload_start + chunk_len];
                let stored_crc = read_u32_be(data, end - 4).unwrap_or(0);
                let calc_crc = crc32_two(&ctype, payload);
                let crc_ok = stored_crc == calc_crc;

                if &ctype == b"IEND" {
                    if chunk_len == 0 {
                        if !crc_ok {
                            any_crc_fixed = true;
                        }
                        seen_valid_iend = true;
                        intact_end = end;
                    } else {
                        truncated_chunk = true;
                    }
                    break;
                }

                if &ctype == b"PLTE" {
                    if !payload.is_empty() && payload.len().is_multiple_of(3) {
                        has_plte = true;
                        if !crc_ok {
                            any_crc_fixed = true;
                        }
                        kept_chunks.push((ctype, payload));
                    }
                } else if &ctype == b"IDAT" {
                    if !payload.is_empty() {
                        if !first_idat_checked {
                            first_idat_checked = true;
                            first_idat_zlib_ok = is_valid_zlib_header(payload);
                        }
                        if first_idat_zlib_ok {
                            if !crc_ok {
                                any_crc_fixed = true;
                            }
                            idat_bytes_total += payload.len();
                            kept_chunks.push((ctype, payload));
                        } else {
                            break;
                        }
                    }
                } else if &ctype == b"IHDR"
                    || matches!(
                        &ctype,
                        b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"iCCP" | b"bKGD" | b"pHYs"
                    )
                {
                    if !crc_ok {
                        any_crc_fixed = true;
                    }
                    kept_chunks.push((ctype, payload));
                } else if crc_ok {
                    kept_chunks.push((ctype, payload));
                }

                pos = end;
            }
            _ => {
                // Chunk is truncated before its declared end.
                truncated_chunk = true;
                if &ctype == b"IDAT" && payload_start < data.len() {
                    let mut avail = &data[payload_start..];
                    // Strip long trailing zero-sector padding if present (> 16 trailing zeros).
                    let trailing_zeros = avail.iter().rev().take_while(|&&b| b == 0).count();
                    if trailing_zeros >= 16 && avail.len() > trailing_zeros {
                        avail = &avail[..avail.len() - trailing_zeros];
                    }
                    if !first_idat_checked {
                        first_idat_zlib_ok = is_valid_zlib_header(avail);
                    }
                    if first_idat_zlib_ok && avail.len() >= 2 {
                        idat_bytes_total += avail.len();
                        kept_chunks.push((ctype, avail));
                    }
                }
                break;
            }
        }
    }

    let palette_ok = ihdr.color_type != 3 || has_plte;
    if !first_idat_zlib_ok || idat_bytes_total < 2 || !palette_ok {
        return (
            None,
            MediaRepairReport::unrecoverable(
                Some(ihdr.width),
                Some(ihdr.height),
                "PNG görüntü akışı (IDAT/zlib) eksik veya bozuk; açılamaz.",
            ),
        );
    }

    if seen_valid_iend && !any_crc_fixed && !truncated_chunk {
        let out = if build_output {
            Some(data[..intact_end].to_vec())
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::intact(
                Some(ihdr.width),
                Some(ihdr.height),
                "PNG yapısı ve CRC-32 toplamları sağlam; doğrudan açılabilir.",
            ),
        );
    }

    let out = if build_output {
        let approx = 8 + idat_bytes_total + kept_chunks.len() * 16 + 12;
        let mut rebuilt = Vec::with_capacity(approx);
        rebuilt.extend_from_slice(&PNG_SIGNATURE);
        for (ctype, payload) in kept_chunks {
            push_png_chunk(&mut rebuilt, &ctype, payload);
        }
        rebuilt.extend_from_slice(&PNG_IEND_CHUNK);
        Some(rebuilt)
    } else {
        None
    };

    (
        out,
        MediaRepairReport::repaired(
            Some(ihdr.width),
            Some(ihdr.height),
            "Eksik PNG IEND/CRC yapısı onarıldı; kurtarılan satırlar açılabilir.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_png_end_rejects_non_png_and_truncated_ihdr_without_idat() {
        assert_eq!(find_png_end(&[]), None);
        assert_eq!(find_png_end(b"not-a-png-header"), None);

        let mut ihdr_only = Vec::new();
        ihdr_only.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&16u32.to_be_bytes());
        ihdr.extend_from_slice(&16u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        push_png_chunk(&mut ihdr_only, b"IHDR", &ihdr);
        assert_eq!(find_png_end(&ihdr_only), None);

        ihdr_only.extend_from_slice(&PNG_IEND_CHUNK);
        assert_eq!(find_png_end(&ihdr_only), Some(ihdr_only.len()));
    }

    #[test]
    fn is_valid_zlib_header_checks_fcheck_mod31() {
        assert!(is_valid_zlib_header(&[0x78, 0x9C]));
        assert!(is_valid_zlib_header(&[0x78, 0x01]));
        assert!(!is_valid_zlib_header(&[0x78, 0x9D]));
        assert!(!is_valid_zlib_header(&[0x78]));
    }
}
