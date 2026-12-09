use super::path_norm::normalize_windows_path;
use super::types::{ParsedGameConfig, VolumeMap};

/// Parses a `HKCU\System\GameConfigStore\Children\*` entry (`MatchedExeFullPath` + `TitleName`).
pub fn parse_game_config_entry(
    matched_exe: &str,
    title_name: Option<&str>,
    vol_map: &VolumeMap,
) -> Option<ParsedGameConfig> {
    let normalized = normalize_windows_path(matched_exe, vol_map, None)?;
    if !normalized.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let title = title_name
        .map(str::trim)
        .filter(|t| {
            t.len() >= 2
                && !t.starts_with('@')
                && !t.eq_ignore_ascii_case("desktop")
                && !t.eq_ignore_ascii_case("window")
        })
        .map(str::to_owned);
    let fname_lower = normalized
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let stem = fname_lower.trim_end_matches(".exe");
    const NON_GAME_FULLSCREEN: &[&str] = &[
        "chrome",
        "msedge",
        "firefox",
        "brave",
        "opera",
        "vivaldi",
        "vlc",
        "mpc-hc",
        "mpc-hc64",
        "mpv",
        "potplayermini",
        "potplayermini64",
        "obs64",
        "obs32",
        "discord",
        "spotify",
        "telegram",
        "code",
        "blender",
        "zoom",
        "teams",
        "slack",
        "notion",
        "figma",
        "whatsapp",
        "winword",
        "excel",
        "powerpnt",
        "acrobat",
    ];
    let is_game = !NON_GAME_FULLSCREEN.contains(&stem);
    Some(ParsedGameConfig {
        exe_path: normalized,
        title,
        is_game,
    })
}
