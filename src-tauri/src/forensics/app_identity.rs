use super::known_apps::lookup_known_app;
use super::path_norm::extract_drive_letter;
use std::path::Path;

fn strip_trailing_app_modifiers(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    // Strip common file extensions
    for ext in [".exe", ".msi", ".msix", ".lnk", ".pf"] {
        if s.to_ascii_lowercase().ends_with(ext) {
            s.truncate(s.len() - ext.len());
        }
    }
    // Strip trailing parentheticals like `(64-bit)` or `(x64)`
    if let Some(idx) = s.rfind('(') {
        if s.ends_with(')') && idx >= 3 {
            s = s[..idx].trim().to_owned();
        }
    }
    // Iteratively strip trailing version numbers, platform tags, and installer suffixes
    const SUFFIX_WORDS: &[&str] = &[
        "win64-shipping",
        "win32-shipping",
        "shipping",
        "webinstaller",
        "websetup",
        "installer",
        "install",
        "setup",
        "bootstrapper",
        "downloader",
        "portable",
        "launcher",
        "desktop",
        "windows",
        "win64",
        "win32",
        "amd64",
        "arm64",
        "64bit",
        "32bit",
        "x86_64",
        "x64",
        "x86",
        "64",
        "32",
        "win",
    ];

    for _ in 0..5 {
        let trimmed = s.trim_end_matches([' ', '-', '_', '.']).to_owned();
        let lower = trimmed.to_ascii_lowercase();
        let mut changed = false;

        // 1. Delimited version tokens at end like `-3.0.21`, `_v2.4`, ` 1.2.3`
        if let Some(sep_pos) = trimmed.rfind(['-', '_', ' ']) {
            let tail = &trimmed[sep_pos + 1..];
            let tail_v = tail.trim_start_matches(['v', 'V']);
            let is_ver = !tail_v.is_empty()
                && tail_v.chars().all(|c| c.is_ascii_digit() || c == '.')
                && tail_v.chars().any(|c| c.is_ascii_digit());
            if is_ver && sep_pos >= 2 {
                let candidate = trimmed[..sep_pos].trim_end_matches([' ', '-', '_', '.']);
                if candidate
                    .chars()
                    .filter(|c| c.is_ascii_alphabetic())
                    .count()
                    >= 2
                {
                    s = candidate.to_owned();
                    changed = true;
                }
            }
        }
        if changed {
            continue;
        }

        // 2. Trailing modifier words (either delimited or CamelCase concatenated like `SpotifySetup`)
        for &word in SUFFIX_WORDS {
            if lower.ends_with(word) && trimmed.len() > word.len() {
                let cut = trimmed.len() - word.len();
                let before = trimmed[..cut].trim_end_matches([' ', '-', '_', '.']);
                let delimited = matches!(trimmed.as_bytes()[cut - 1], b' ' | b'-' | b'_' | b'.');
                let camel_boundary = trimmed.as_bytes()[cut].is_ascii_uppercase()
                    && trimmed.as_bytes()[cut - 1].is_ascii_lowercase();
                let digits_suffix = matches!(word, "64" | "32")
                    && trimmed.as_bytes()[cut - 1].is_ascii_alphabetic();
                let compound_setup = matches!(
                    word,
                    "setup" | "installer" | "install" | "websetup" | "portable"
                ) && before.len() >= 3;
                if (delimited || camel_boundary || digits_suffix || compound_setup)
                    && before.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 2
                {
                    s = before.to_owned();
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            s = trimmed;
            break;
        }
    }
    s
}

/// Computes a normalized deduplication key for an app name / exe / AppData folder so
/// `SpotifySetup.exe`, `Spotify.exe`, and `AppData\Roaming\Spotify` all map to `"spotify"`.
pub fn canonical_app_key(name_or_path: &str) -> String {
    let base = if name_or_path.contains('\\') || name_or_path.contains('/') {
        let p = name_or_path.replace('/', "\\");
        let file_part = p.rsplit('\\').next().unwrap_or(&p);
        let stem_clean = strip_trailing_app_modifiers(file_part);
        let stem_lower = stem_clean.to_ascii_lowercase();
        // If exe filename is generic (`launcher`, `client`, `game`, `app`, `start`, `main`),
        // prefer the meaningful parent app directory!
        if matches!(
            stem_lower.as_str(),
            "" | "app"
                | "main"
                | "start"
                | "play"
                | "run"
                | "game"
                | "client"
                | "launcher"
                | "bin"
                | "bin64"
                | "win64"
                | "x64"
        ) {
            extract_app_folder_from_path(&p).unwrap_or(stem_clean)
        } else {
            stem_clean
        }
    } else {
        strip_trailing_app_modifiers(name_or_path)
    };

    let mut key: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    // Preserve `++` distinction for `Notepad++` vs Windows `notepad`
    if name_or_path.contains("++") && key == "notepad" {
        key = "notepadpp".into();
    }
    if let Some((canon, _, _, _)) = lookup_known_app(&key) {
        return canon.to_owned();
    }
    key
}

fn is_generic_dir_segment(seg_lower: &str) -> bool {
    matches!(
        seg_lower,
        "bin"
            | "bin64"
            | "bin32"
            | "binaries"
            | "x64"
            | "x86"
            | "win64"
            | "win32"
            | "64bit"
            | "32bit"
            | "release"
            | "debug"
            | "current"
            | "application"
            | "program"
            | "programs"
            | "program files"
            | "program files (x86)"
            | "appdata"
            | "roaming"
            | "local"
            | "locallow"
            | "programdata"
            | "users"
            | "downloads"
            | "desktop"
            | "documents"
            | "steamapps"
            | "common"
            | "games"
            | "epic games"
            | "riot games"
            | "xboxgames"
            | "gog games"
            | "steamlibrary"
    ) || seg_lower.starts_with("app-")
}

fn extract_app_folder_from_path(path: &str) -> Option<String> {
    let norm = path.replace('/', "\\");
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return None;
    }
    // Walk upwards from parent directory skipping generic `bin`, `x64`, `app-1.0.x`, etc.
    for &seg in parts[1..parts.len() - 1].iter().rev() {
        let sl = seg.to_ascii_lowercase();
        if !is_generic_dir_segment(&sl) && seg.len() >= 2 {
            return Some(seg.to_owned());
        }
    }
    None
}

/// Derives the app's install directory from an executable path, excluding `Downloads`/`Desktop`.
pub fn extract_install_dir(exe_path: &str) -> Option<String> {
    if exe_path.starts_with('/') {
        let parent = Path::new(exe_path).parent()?;
        let parent_str = parent.to_string_lossy().into_owned();
        let pl = parent_str.to_ascii_lowercase();
        if parent_str.len() <= 1
            || matches!(
                pl.as_str(),
                "/" | "/bin"
                    | "/sbin"
                    | "/usr"
                    | "/usr/bin"
                    | "/usr/sbin"
                    | "/usr/local/bin"
                    | "/opt"
            )
            || pl.ends_with("/downloads")
            || pl.ends_with("/desktop")
            || pl.ends_with("/documents")
            || pl.contains("/.local/share/trash")
        {
            return None;
        }
        let mut cur = parent;
        for _ in 0..3 {
            let Some(name) = cur.file_name().and_then(|s| s.to_str()) else {
                break;
            };
            let nl = name.to_ascii_lowercase();
            if matches!(
                nl.as_str(),
                "bin" | "bin64" | "bin32" | "lib" | "lib64" | "x64" | "x86"
            ) {
                if let Some(up) = cur.parent() {
                    let up_s = up.to_string_lossy();
                    if up_s.len() > 1 && up_s != "/usr" && up_s != "/usr/local" {
                        cur = up;
                        continue;
                    }
                }
            }
            break;
        }
        let out = cur.to_string_lossy().into_owned();
        return (out.len() > 1).then_some(out);
    }
    let norm = exe_path.replace('/', "\\");
    extract_drive_letter(&norm)?;
    let parent = Path::new(&norm).parent()?;
    let parent_str = parent.to_string_lossy().into_owned();
    let pl = parent_str.to_ascii_lowercase();
    // Skip drive root (`C:\`) or generic user folders (`Downloads`, `Desktop`, `Documents`)
    if parent_str.len() <= 3
        || pl.ends_with("\\downloads")
        || pl.ends_with("\\desktop")
        || pl.ends_with("\\documents")
        || pl.ends_with("\\temp")
        || pl.ends_with("\\program files")
        || pl.ends_with("\\program files (x86)")
        || pl.contains("$recycle.bin")
    {
        return None;
    }
    // Peel off generic binary leaf subdirs like `\bin\x64` or `\app-1.0.9015`
    let mut cur = parent;
    for _ in 0..3 {
        let Some(name) = cur.file_name().and_then(|s| s.to_str()) else {
            break;
        };
        let nl = name.to_ascii_lowercase();
        if matches!(
            nl.as_str(),
            "bin"
                | "bin64"
                | "bin32"
                | "binaries"
                | "x64"
                | "x86"
                | "win64"
                | "win32"
                | "64bit"
                | "32bit"
                | "current"
        ) || nl.starts_with("app-")
        {
            if let Some(up) = cur.parent() {
                if up.to_string_lossy().len() > 3 {
                    cur = up;
                    continue;
                }
            }
        }
        break;
    }
    let out = cur.to_string_lossy().into_owned();
    if out.len() <= 3 {
        None
    } else {
        Some(out)
    }
}

/// Classifies a deleted app into `"Oyun"` | `"Uygulama"` | `"Araç"`.
pub fn classify_app_category(
    canonical_key: &str,
    exe_path: &str,
    name: &str,
    is_game_hint: bool,
) -> &'static str {
    if let Some((_, _, cat, _)) = lookup_known_app(canonical_key) {
        return cat;
    }
    let lower_path = exe_path.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    const GAME_MARKERS: &[&str] = &[
        "\\steamapps\\",
        "\\steamlibrary\\",
        "\\epic games\\",
        "\\riot games\\",
        "\\xboxgames\\",
        "\\games\\",
        "\\oyun",
        "\\ubisoft",
        "\\ea games\\",
        "\\ea desktop\\",
        "\\gog games\\",
        "\\battlenet\\",
        "\\blizzard\\",
        "\\rockstar games\\",
        "-win64-shipping",
        "unityplayer",
        "unrealengine",
    ];
    if is_game_hint || GAME_MARKERS.iter().any(|m| lower_path.contains(m)) {
        return "Oyun";
    }
    const TOOL_MARKERS: &[&str] = &[
        "\\tools\\",
        "\\utils\\",
        "\\utilities\\",
        "\\sysinternals\\",
        "\\portable\\",
        "uninstaller",
        "benchmark",
        "monitor",
        "cleaner",
        "defrag",
        "partition",
        "backup",
        "recovery",
        "vpn",
        "ssh",
        "ftp",
        "terminal",
        "debugger",
        "compiler",
        "sdk",
        "cli",
        "zip",
        "rar",
        "driver",
    ];
    if TOOL_MARKERS
        .iter()
        .any(|m| lower_path.contains(m) || lower_name.contains(m))
    {
        return "Araç";
    }
    "Uygulama"
}

fn sanitize_shell_display_token(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
        .collect();
    let collapsed = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "app".into()
    } else {
        collapsed.chars().take(64).collect()
    }
}

/// Returns the most accurate `winget` command (`winget install --id ... -e` for known apps,
/// otherwise `winget search "<name>"`).
pub fn winget_command_for_app(canonical_key: &str, display_name: &str) -> String {
    if let Some((_, _, _, winget_id)) = lookup_known_app(canonical_key) {
        return format!("winget install --id {winget_id} -e");
    }
    let clean = sanitize_shell_display_token(display_name);
    format!("winget search \"{clean}\"")
}

/// Returns a native reinstall/search command for Linux package managers when the target
/// lives on a POSIX mount/path, otherwise preserves `winget_command_for_app`.
pub fn reinstall_command_for_app(
    canonical_key: &str,
    display_name: &str,
    exe_path: &str,
    selected_letter: &str,
) -> String {
    if !selected_letter.starts_with('/') && !exe_path.starts_with('/') {
        return winget_command_for_app(canonical_key, display_name);
    }
    let clean_name = sanitize_shell_display_token(display_name);
    let pkg_slug: String = canonical_key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let pkg_fallback: String = clean_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let pkg = if pkg_slug.len() >= 2 {
        pkg_slug.as_str()
    } else if !pkg_fallback.is_empty() {
        pkg_fallback.as_str()
    } else {
        "app"
    };
    if Path::new("/usr/bin/pacman").is_file() || Path::new("/bin/pacman").is_file() {
        return format!("sudo pacman -S {pkg}  # or: pacman -Ss \"{clean_name}\"");
    }
    if Path::new("/usr/bin/apt-get").is_file() || Path::new("/usr/bin/apt").is_file() {
        return format!("sudo apt install {pkg}  # or: apt search \"{clean_name}\"");
    }
    if Path::new("/usr/bin/dnf").is_file() {
        return format!("sudo dnf install {pkg}  # or: dnf search \"{clean_name}\"");
    }
    if Path::new("/usr/bin/zypper").is_file() {
        return format!("sudo zypper install {pkg}  # or: zypper search \"{clean_name}\"");
    }
    format!("flatpak search \"{clean_name}\"")
}

/// Returns a clean user-facing display name for an app, preferring known catalog names or
/// stripping ugly installer/arch suffixes.
pub fn clean_app_display_name(raw_name: &str, exe_path: &str) -> String {
    let key = canonical_app_key(if raw_name.trim().len() >= 2 {
        raw_name
    } else {
        exe_path
    });
    if let Some((_, known_display, _, _)) = lookup_known_app(&key) {
        return known_display.to_owned();
    }
    let base = if raw_name.trim().len() >= 2 {
        strip_trailing_app_modifiers(raw_name)
    } else {
        let stem = Path::new(exe_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Uygulama");
        let stripped = strip_trailing_app_modifiers(stem);
        let sl = stripped.to_ascii_lowercase();
        if matches!(
            sl.as_str(),
            "" | "app" | "main" | "start" | "play" | "game" | "client" | "launcher"
        ) {
            extract_app_folder_from_path(exe_path).unwrap_or(stripped)
        } else {
            stripped
        }
    };
    let spaced = base.replace(['_', '-'], " ");
    let collapsed: Vec<&str> = spaced.split_whitespace().collect();
    if collapsed.is_empty() {
        return "Uygulama".into();
    }
    let joined = collapsed.join(" ");
    // Title-case ALL-UPPERCASE Prefetch names like `DISCORD` -> `Discord`
    if joined.len() >= 4
        && joined
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .all(|c| c.is_ascii_uppercase())
    {
        let mut chars = joined.chars();
        if let Some(first) = chars.next() {
            return format!(
                "{}{}",
                first.to_ascii_uppercase(),
                chars.as_str().to_ascii_lowercase()
            );
        }
    }
    joined
}

#[cfg(windows)]
pub(super) fn clean_exe_from_command(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        &trimmed[..idx + 4]
    } else {
        trimmed.split(',').next().unwrap_or("")
    };
    let clean = candidate.trim().trim_matches('"');
    if clean.len() >= 6 && clean.to_ascii_lowercase().ends_with(".exe") {
        Some(clean.to_owned())
    } else {
        None
    }
}

pub(super) fn friendly_name_from_path(path: &str) -> String {
    clean_app_display_name("", path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_identity_helpers_normalize_and_extract_install_dirs() {
        assert_eq!(canonical_app_key("Discord v1.0.9001 (64-bit)"), "discord");
        assert_eq!(canonical_app_key("SpotifySetup.exe"), "spotify");
        assert_eq!(
            extract_install_dir("/opt/Vendor/AppName/bin/app").as_deref(),
            Some("/opt/Vendor/AppName")
        );
        assert_eq!(extract_install_dir("/usr/bin/python3"), None);
        assert_eq!(friendly_name_from_path("/opt/Tools/MyApp/app"), "MyApp");
        assert_eq!(
            winget_command_for_app("unknown_app", "Bad$(rm -rf /);echo"),
            "winget search \"Badrm -rf echo\""
        );
    }
}
