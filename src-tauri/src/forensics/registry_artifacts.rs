use super::path_norm::normalize_windows_path;
use super::time_utf16::{decode_utf16le_exact, filetime_to_rfc3339};
use super::types::VolumeMap;

/// Parses a Windows 7/10/11 72-byte UserAssist binary registry payload.
pub fn parse_userassist_72(data: &[u8]) -> Option<(u32, Option<String>)> {
    if data.len() < 68 {
        return None;
    }
    let run_count = u32::from_le_bytes(data[4..8].try_into().ok()?);
    let ft = i64::from_le_bytes(data[60..68].try_into().ok()?);
    Some((run_count, filetime_to_rfc3339(ft)))
}

/// Parses Windows 10/11 `AppCompatCache` (ShimCache) `10ts` binary entries.
pub fn parse_shimcache_10ts(data: &[u8]) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let Some(mut pos) = data.windows(4).position(|w| w == b"10ts") else {
        return out;
    };
    while pos + 14 <= data.len() {
        if &data[pos..pos + 4] != b"10ts" {
            let Some(rel) = data[pos..].windows(4).position(|w| w == b"10ts") else {
                break;
            };
            pos += rel;
            if pos + 14 > data.len() {
                break;
            }
        }
        let entry_size =
            u32::from_le_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]])
                as usize;
        let path_len = u16::from_le_bytes([data[pos + 12], data[pos + 13]]) as usize;
        let path_start = pos + 14;
        let path_end = path_start.saturating_add(path_len);
        if (8..=1024).contains(&path_len) && path_end <= data.len() {
            let raw_path = decode_utf16le_exact(&data[path_start..path_end]);
            let clean = raw_path
                .strip_prefix("\\??\\")
                .or_else(|| raw_path.strip_prefix("SYSVOL\\"))
                .unwrap_or(&raw_path)
                .to_owned();
            let modified = if path_end + 8 <= data.len() {
                let ft =
                    i64::from_le_bytes(data[path_end..path_end + 8].try_into().unwrap_or([0; 8]));
                filetime_to_rfc3339(ft)
            } else {
                None
            };
            if clean.len() >= 6 {
                out.push((clean, modified));
            }
        }
        let advance = if entry_size >= 12 {
            12usize.saturating_add(entry_size)
        } else {
            14usize.saturating_add(path_len).max(16)
        };
        if advance == 0 || pos.saturating_add(advance) <= pos {
            break;
        }
        pos = pos.saturating_add(advance);
    }
    out
}

/// Parses a Windows Firewall rule string (`v2.31|Action=Allow|...|App=C:\Path\App.exe|Name=MyApp|`).
pub fn parse_firewall_rule_value(
    raw: &str,
    vol_map: &VolumeMap,
) -> Option<(String, Option<String>)> {
    let mut app_raw: Option<&str> = None;
    let mut name_raw: Option<&str> = None;
    for part in raw.split('|') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("App") {
            app_raw = Some(val);
        } else if key.eq_ignore_ascii_case("Name") {
            name_raw = Some(val);
        }
    }
    let app = app_raw?;
    if app.eq_ignore_ascii_case("System") {
        return None;
    }
    let normalized = normalize_windows_path(app, vol_map, None)?;
    if !normalized.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let friendly = name_raw
        .map(str::trim)
        .filter(|n| {
            n.len() >= 2
                && !n.starts_with('@')
                && !n.to_ascii_lowercase().starts_with("allow ")
                && !n.to_ascii_lowercase().starts_with("block ")
        })
        .map(str::to_owned);
    Some((normalized, friendly))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn registry_parsers_reject_short_or_malformed_buffers() {
        assert_eq!(parse_userassist_72(&[0u8; 16]), None);
        let vm = VolumeMap {
            device_to_drive: vec![],
            guid_to_drive: HashMap::new(),
            serial_to_drive: HashMap::new(),
            system_drive: "C:".to_owned(),
        };
        assert!(parse_shimcache_10ts(&[0u8; 12]).is_empty());
        assert_eq!(
            parse_firewall_rule_value("v2.31|Action=Allow|Name=@{Pkg}", &vm),
            None
        );
        assert_eq!(
            parse_firewall_rule_value(
                "v2.31|Action=Allow|App=C:\\Tools\\Server.exe|Name=My Server|",
                &vm
            ),
            Some((
                "C:\\Tools\\Server.exe".to_owned(),
                Some("My Server".to_owned())
            ))
        );
    }
}
