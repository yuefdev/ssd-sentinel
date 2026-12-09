use super::time_utf16::{decode_utf16le, decode_utf16le_exact, filetime_to_rfc3339};
use super::types::ParsedPrefetch;

/// Parses an uncompressed Windows Prefetch `SCCA` buffer (v23 / v26 / v30 / v31).
pub fn parse_prefetch_scca(data: &[u8]) -> Option<ParsedPrefetch> {
    if data.len() < 0xE0 || &data[4..8] != b"SCCA" {
        return None;
    }
    let version = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if !(23..=31).contains(&version) {
        return None;
    }
    let exe_name = decode_utf16le(&data[0x10..0x4C]).trim().to_owned();
    if exe_name.is_empty() {
        return None;
    }
    let str_off = u32::from_le_bytes(data[0x64..0x68].try_into().ok()?) as usize;
    let str_sz = u32::from_le_bytes(data[0x68..0x6C].try_into().ok()?) as usize;
    let last_ft = i64::from_le_bytes(data[0x80..0x88].try_into().ok()?);
    let last_run_at = filetime_to_rfc3339(last_ft);

    // v30/v31 220-byte layout has RunCount at 0xD0; Win10 1903+/Win11 212-byte variant at 0xC8.
    let rc_d0 = u32::from_le_bytes(data[0xD0..0xD4].try_into().ok()?);
    let rc_c8 = u32::from_le_bytes(data[0xC8..0xCC].try_into().ok()?);
    let run_count = if (1..1_000_000).contains(&rc_d0) {
        rc_d0
    } else if (1..1_000_000).contains(&rc_c8) {
        rc_c8
    } else {
        1
    };

    let mut full_path = None;
    let mut prefix_fallback = None;
    if str_off < data.len() && str_sz >= 8 {
        let end = str_off.saturating_add(str_sz).min(data.len());
        let exe_lower = exe_name.to_ascii_lowercase();
        let needle_suffix = format!("\\{exe_lower}");
        let mut cursor = str_off;
        while cursor + 4 <= end {
            // Scan exact UTF-16LE NUL terminator to avoid cursor drift on invalid code units
            let mut term = cursor;
            while term + 2 <= end && (data[term] != 0 || data[term + 1] != 0) {
                term += 2;
            }
            if term > cursor {
                let s = decode_utf16le_exact(&data[cursor..term]);
                let sl = s.to_ascii_lowercase();
                if sl.ends_with(&needle_suffix) {
                    full_path = Some(s);
                    break;
                }
                // Handle Windows Prefetch 29-char truncated exe_name in header
                if prefix_fallback.is_none() && sl.ends_with(".exe") {
                    if let Some(fname) = sl.rsplit('\\').next() {
                        if fname.starts_with(&exe_lower) {
                            prefix_fallback = Some(s);
                        }
                    }
                }
            }
            if term + 2 > end {
                break;
            }
            cursor = term + 2;
        }
    }

    Some(ParsedPrefetch {
        exe_name,
        full_path: full_path.or(prefix_fallback),
        run_count,
        last_run_at,
    })
}

/// Fallback parser for Windows Prefetch `.pf` filenames (`APPNAME.EXE-A1B2C3D4.pf`) when
/// decompression or full-path string extraction fails.
pub fn parse_prefetch_filename_fallback(
    file_name: &str,
    modified_at: Option<String>,
) -> Option<ParsedPrefetch> {
    let trimmed = file_name.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.ends_with(".pf") {
        return None;
    }
    let without_pf = &trimmed[..trimmed.len() - 3];
    let (exe_part, hash_part) = without_pf.rsplit_once('-')?;
    if hash_part.len() != 8 || !hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let exe_clean = exe_part.trim();
    if exe_clean.len() < 4 {
        return None;
    }
    let exe_name = if exe_clean.to_ascii_lowercase().ends_with(".exe") {
        exe_clean.to_owned()
    } else if exe_clean.len() >= 25 {
        // Prefetch truncates long executable names around 29 chars
        format!("{exe_clean}.exe")
    } else {
        return None;
    };
    Some(ParsedPrefetch {
        exe_name,
        full_path: None,
        run_count: 1,
        last_run_at: modified_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_parsers_reject_invalid_magic_and_short_names() {
        assert_eq!(parse_prefetch_scca(&[0u8; 32]), None);
        assert_eq!(parse_prefetch_filename_fallback("NOTAPF.TXT", None), None);
        assert_eq!(
            parse_prefetch_filename_fallback("CMD.EXE-1234.pf", None),
            None
        );
        let parsed = parse_prefetch_filename_fallback("RUSTC.EXE-A1B2C3D4.pf", None).unwrap();
        assert_eq!(parsed.exe_name, "RUSTC.EXE");
        assert_eq!(parsed.run_count, 1);
    }
}
