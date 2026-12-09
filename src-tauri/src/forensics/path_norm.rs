use super::types::VolumeMap;

pub fn rot13_decode(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect()
}

pub fn resolve_known_folder_guid(path: &str) -> String {
    let up = path.to_ascii_uppercase();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\User".into());
    let appdata =
        std::env::var("APPDATA").unwrap_or_else(|_| format!("{user_profile}\\AppData\\Roaming"));
    let local_appdata =
        std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{user_profile}\\AppData\\Local"));
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());

    let table: [(&str, String); 11] = [
        (
            "{6D809377-6AF0-444B-8957-A3773F02200E}",
            format!("{sys_drive}\\Program Files"),
        ),
        (
            "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
            format!("{sys_drive}\\Program Files (x86)"),
        ),
        (
            "{374DE290-123F-4565-9164-39C4925E467B}",
            format!("{user_profile}\\Downloads"),
        ),
        (
            "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
            format!("{user_profile}\\Desktop"),
        ),
        (
            "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
            format!("{user_profile}\\Documents"),
        ),
        ("{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}", local_appdata),
        ("{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}", appdata),
        ("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}", program_data),
        (
            "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
            format!("{sys_drive}\\Program Files"),
        ),
        (
            "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}",
            format!("{sys_drive}\\Windows\\System32"),
        ),
        (
            "{F38BF404-1D43-42F2-9305-67DE0B28FC23}",
            format!("{sys_drive}\\Windows"),
        ),
    ];
    for (guid, replacement) in &table {
        if up.starts_with(guid) {
            return format!("{replacement}{}", &path[guid.len()..]);
        }
    }
    path.to_owned()
}

pub fn expand_windows_env_vars(raw: &str, system_drive: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let sys_drive = if system_drive.is_empty() {
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
    } else {
        system_drive.to_owned()
    };
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| format!("{sys_drive}\\Windows"));
    let pf =
        std::env::var("ProgramFiles").unwrap_or_else(|_| format!("{sys_drive}\\Program Files"));
    let pf86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| format!("{sys_drive}\\Program Files (x86)"));
    let up = std::env::var("USERPROFILE").unwrap_or_else(|_| format!("{sys_drive}\\Users\\User"));
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Local"));
    let appdata = std::env::var("APPDATA").unwrap_or_else(|_| format!("{up}\\AppData\\Roaming"));
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| format!("{sys_drive}\\ProgramData"));
    let public = std::env::var("PUBLIC").unwrap_or_else(|_| format!("{sys_drive}\\Users\\Public"));

    let vars: [(&str, &str); 10] = [
        ("%systemdrive%", &sys_drive),
        ("%systemroot%", &sys_root),
        ("%windir%", &sys_root),
        ("%programfiles%", &pf),
        ("%programfiles(x86)%", &pf86),
        ("%userprofile%", &up),
        ("%localappdata%", &local),
        ("%appdata%", &appdata),
        ("%programdata%", &pd),
        ("%public%", &public),
    ];

    let mut out = raw.to_owned();
    for (token, value) in vars {
        let lower = out.to_ascii_lowercase();
        if let Some(idx) = lower.find(token) {
            let mut next = String::with_capacity(out.len() + value.len());
            next.push_str(&out[..idx]);
            next.push_str(value);
            next.push_str(&out[idx + token.len()..]);
            out = next;
        }
    }
    out
}

/// Extracts uppercase single drive letter (e.g. `"C"`) from a Windows path.
pub fn extract_drive_letter(path: &str) -> Option<String> {
    let trimmed = path
        .trim()
        .trim_matches('"')
        .strip_prefix("\\\\?\\")
        .or_else(|| path.trim().trim_matches('"').strip_prefix("\\??\\"))
        .unwrap_or_else(|| path.trim().trim_matches('"'));
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase().to_string())
    } else {
        None
    }
}

/// Normalizes Windows kernel/Prefetch/Firewall/Registry paths into canonical `X:\...` DOS paths.
/// Supports:
/// - `\Device\HarddiskVolumeN\...` (longest-first + boundary-checked)
/// - `\VOLUME{guid}\...` and `\\?\Volume{guid}\...`
/// - `\VOLUME{<filetime_hex>-<serial_hex>}\...` (Windows 10/11 Prefetch format)
/// - `\??\C:\...`, `\\?\C:\...`, `SYSVOL\...`, `\SystemRoot\...`
/// - Known folder GUIDs and `%ProgramFiles%` / `%USERPROFILE%` / `%LOCALAPPDATA%` env vars
pub fn normalize_windows_path(
    raw: &str,
    vol_map: &VolumeMap,
    fallback_letter: Option<&str>,
) -> Option<String> {
    let mut s = raw
        .trim()
        .trim_matches('"')
        .trim_end_matches('\0')
        .replace('/', "\\");
    if s.is_empty() {
        return None;
    }

    let sys_drive = if vol_map.system_drive.is_empty() {
        "C:".to_owned()
    } else {
        vol_map.system_drive.clone()
    };

    s = resolve_known_folder_guid(&s);
    s = expand_windows_env_vars(&s, &sys_drive);

    if let Some(rest) = s.strip_prefix("\\??\\") {
        s = rest.to_owned();
    } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
        let lower_rest = rest.to_ascii_lowercase();
        if lower_rest.starts_with("volume{") {
            s = format!("\\{rest}");
        } else {
            s = rest.to_owned();
        }
    }

    let lower = s.to_ascii_lowercase();

    // 1. \SystemRoot\...
    if lower.starts_with("\\systemroot\\") {
        s = format!("{sys_drive}\\Windows{}", &s["\\systemroot".len()..]);
    } else if lower.starts_with("sysvol\\") {
        s = format!("{sys_drive}\\{}", &s["sysvol\\".len()..]);
    } else if lower.starts_with("\\device\\") {
        // 2. \Device\HarddiskVolumeN\... (ensure longest prefix first + path boundary!)
        let mut sorted: Vec<&(String, String)> = vol_map.device_to_drive.iter().collect();
        sorted.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        let mut mapped = None;
        for (dev, drive) in sorted {
            if lower.starts_with(dev.as_str()) {
                let boundary = s.len() == dev.len() || s.as_bytes().get(dev.len()) == Some(&b'\\');
                if boundary {
                    mapped = Some(format!("{drive}{}", &s[dev.len()..]));
                    break;
                }
            }
        }
        s = mapped?;
    } else if lower.starts_with("\\volume{") {
        // 3. \VOLUME{guid}\... OR Win10/11 Prefetch \VOLUME{<ft_hex>-<serial_hex>}\...
        let close_idx = s.find('}')?;
        let inside = &s[7..=close_idx]; // includes `{...}`
        let inside_lower = inside.to_ascii_lowercase();
        let tail = &s[close_idx + 1..];
        let tail_slash = if tail.starts_with('\\') {
            tail.to_owned()
        } else {
            format!("\\{tail}")
        };

        let mut resolved_drive: Option<String> = vol_map.guid_to_drive.get(&inside_lower).cloned();
        if resolved_drive.is_none() {
            // Try Prefetch `{01d8f3a1b2c3d4e5-a1b2c3d4}` volume serial suffix
            let inner = inside.trim_start_matches('{').trim_end_matches('}');
            if let Some((_, serial_hex)) = inner.rsplit_once('-') {
                if serial_hex.len() == 8 && serial_hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    if let Ok(serial) = u32::from_str_radix(serial_hex, 16) {
                        resolved_drive = vol_map.serial_to_drive.get(&serial).cloned();
                    }
                }
            }
        }
        if resolved_drive.is_none() {
            if let Some(fb) = fallback_letter {
                let ch = fb.trim().trim_end_matches(':');
                if ch.len() == 1 && ch.as_bytes()[0].is_ascii_alphabetic() {
                    resolved_drive = Some(format!("{}:", ch.to_ascii_uppercase()));
                }
            }
        }
        let drive = resolved_drive?;
        s = format!("{drive}{tail_slash}");
    }

    // Collapse duplicate backslashes inside path
    while s.contains("\\\\") {
        s = s.replace("\\\\", "\\");
    }

    // Validate `X:\...`
    let bytes = s.as_bytes();
    if bytes.len() >= 6 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let upper_drive = (bytes[0] as char).to_ascii_uppercase();
        Some(format!("{upper_drive}{}", &s[1..]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn rot13_known_folder_and_env_expansion_handle_edge_cases() {
        assert_eq!(
            rot13_decode("P:\\Cebtenz Svyrf\\Ncc.rkr"),
            "C:\\Program Files\\App.exe"
        );
        let known =
            resolve_known_folder_guid("{6D809377-6AF0-444B-8957-A3773F02200E}\\Tool\\tool.exe");
        assert!(
            known.ends_with("\\Program Files\\Tool\\tool.exe"),
            "{known}"
        );
        let expanded = expand_windows_env_vars("%LOCALAPPDATA%\\Discord\\app.exe", "D:");
        assert!(expanded.ends_with("\\Discord\\app.exe"), "{expanded}");
        assert!(expanded.contains("AppData\\Local"), "{expanded}");
        assert_eq!(
            extract_drive_letter("\\\\?\\d:\\Games\\app.exe"),
            Some("D".to_owned())
        );
        assert_eq!(extract_drive_letter("/usr/bin/env"), None);
    }

    #[test]
    fn normalize_windows_path_rejects_relative_and_normalizes_case() {
        let vm = VolumeMap {
            device_to_drive: vec![],
            guid_to_drive: HashMap::new(),
            serial_to_drive: HashMap::new(),
            system_drive: "C:".to_owned(),
        };
        assert_eq!(normalize_windows_path("relative\\app.exe", &vm, None), None);
        assert_eq!(
            normalize_windows_path("\\??\\c:\\Program Files\\Foo\\\\bar.exe", &vm, None).as_deref(),
            Some("C:\\Program Files\\Foo\\bar.exe")
        );
    }
}
