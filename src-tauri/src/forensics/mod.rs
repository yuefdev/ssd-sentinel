mod app_identity;
mod game_configs;
mod known_apps;
mod noise;
mod ntfs_artifacts;
mod path_norm;
mod prefetch;
mod registry_artifacts;
mod time_utf16;
mod types;
#[cfg(windows)]
mod win;

#[cfg(windows)]
use app_identity::clean_exe_from_command;
#[cfg(any(windows, target_os = "linux"))]
use app_identity::friendly_name_from_path;
pub use app_identity::{
    canonical_app_key, classify_app_category, clean_app_display_name, extract_install_dir,
    reinstall_command_for_app, winget_command_for_app,
};
pub use game_configs::parse_game_config_entry;
pub use known_apps::lookup_known_app;
pub use noise::is_noise_app_exe;
pub use ntfs_artifacts::{parse_indx_slack, parse_lnk_target_path, parse_usn_records_v2};
pub use path_norm::{
    expand_windows_env_vars, extract_drive_letter, normalize_windows_path,
    resolve_known_folder_guid, rot13_decode,
};
pub use prefetch::{parse_prefetch_filename_fallback, parse_prefetch_scca};
pub use registry_artifacts::{
    parse_firewall_rule_value, parse_shimcache_10ts, parse_userassist_72,
};
#[cfg(any(windows, target_os = "linux"))]
use time_utf16::system_time_to_rfc3339;
#[cfg(windows)]
use time_utf16::{decode_utf16le, filetime_to_rfc3339};
#[cfg(any(windows, target_os = "linux"))]
use types::MAX_FORENSIC_APPS;
#[cfg(test)]
use types::WINDOWS_EPOCH_OFFSET_100NS;
pub use types::{
    AppDataEntry, CachedMsiFile, DownloadsInstaller, ForensicAppTrace, ForensicSweep,
    IndxGhostEntry, ParsedGameConfig, ParsedPrefetch, UsnDeletedRecord, VolumeMap, VssSnapshotFile,
};

#[cfg(any(windows, test))]
use std::collections::HashMap;
#[cfg(windows)]
use std::io::Read;
use std::{
    collections::HashSet,
    fs::File,
    path::{Path, PathBuf},
};

pub fn collect_forensic_sweep(letter: &str) -> ForensicSweep {
    #[cfg(windows)]
    {
        win::collect_windows_forensics(letter)
    }
    #[cfg(target_os = "linux")]
    {
        linux_forensics::collect_linux_forensics(letter)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = letter;
        ForensicSweep::default()
    }
}

pub fn read_usn_deleted_records(letter: &str, max_records: usize) -> Vec<UsnDeletedRecord> {
    #[cfg(windows)]
    {
        win::read_usn_deleted_records(letter, max_records)
    }
    #[cfg(not(windows))]
    {
        let _ = (letter, max_records);
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
mod linux_forensics {
    use super::*;
    use crate::platform;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;

    fn linux_homes() -> Vec<PathBuf> {
        let mut homes = Vec::new();
        let mut seen = HashSet::new();
        if let Some(h) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            let p = PathBuf::from(h);
            if p.is_dir() && seen.insert(p.clone()) {
                homes.push(p);
            }
        }
        if let Ok(entries) = std::fs::read_dir("/home") {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() && !platform::reparse(&p) && seen.insert(p.clone()) {
                    homes.push(p);
                }
            }
        }
        homes
    }

    fn linux_mount_for_path(path: &str, fallback_letter: &str) -> String {
        if !path.starts_with('/') {
            return platform::normalize_volume_id(fallback_letter);
        }
        crate::platform_linux::mounted_volumes()
            .into_iter()
            .filter(|v| {
                let mp = v.mount_point.as_str();
                mp == "/" || path == mp || path.starts_with(&format!("{mp}/"))
            })
            .max_by_key(|v| v.mount_point.len())
            .map(|v| platform::normalize_volume_id(&v.mount_point))
            .unwrap_or_else(|| platform::normalize_volume_id(fallback_letter))
    }

    fn bump_source(sweep: &mut ForensicSweep, name: &str) {
        *sweep.source_counts.entry(name.to_owned()).or_insert(0) += 1;
    }

    fn read_tail(path: &Path, max_bytes: usize) -> Option<String> {
        let mut f = File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        if len > max_bytes as u64 {
            let _ = f.seek(SeekFrom::Start(len - max_bytes as u64));
        }
        let mut buf = String::new();
        f.take(max_bytes as u64).read_to_string(&mut buf).ok()?;
        Some(buf)
    }

    fn percent_decode_file_uri(href: &str) -> Option<String> {
        let rest = href.strip_prefix("file://")?;
        let bytes = rest.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(a), Some(b)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        let s = String::from_utf8_lossy(&out).into_owned();
        s.starts_with('/').then_some(s)
    }

    fn command_binary_exists(cmd: &str) -> bool {
        let tok = cmd
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        if tok.is_empty() {
            return true;
        }
        if tok.starts_with('/') {
            return Path::new(tok).exists();
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                if dir.join(tok).is_file() {
                    return true;
                }
            }
        }
        false
    }

    fn scan_snapshot_subtree(
        snap_root: &Path,
        sub_base: &Path,
        live_prefix: &Path,
        drive_letter: &str,
        expected_dev: u64,
        depth: usize,
        sweep: &mut ForensicSweep,
    ) {
        if depth > 3 || sweep.vss_files.len() >= 150 || platform::reparse(snap_root) {
            return;
        }
        let Ok(entries) = std::fs::read_dir(snap_root) else {
            return;
        };
        for ent in entries.flatten() {
            if sweep.vss_files.len() >= 150 {
                break;
            }
            let p = ent.path();
            if platform::reparse(&p) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.dev() != expected_dev {
                continue;
            }
            let Ok(rel) = p.strip_prefix(sub_base) else {
                continue;
            };
            let rel_s = rel.to_string_lossy();
            if rel_s.starts_with("proc/")
                || rel_s.starts_with("sys/")
                || rel_s.starts_with("dev/")
                || rel_s.starts_with("run/")
                || rel_s.starts_with("usr/")
                || rel_s.starts_with("var/cache/")
            {
                continue;
            }
            if meta.is_dir() {
                scan_snapshot_subtree(
                    &p,
                    sub_base,
                    live_prefix,
                    drive_letter,
                    expected_dev,
                    depth + 1,
                    sweep,
                );
            } else if meta.is_file() && meta.len() >= 512 {
                let live_path = live_prefix.join(rel);
                if !live_path.exists() {
                    let modified_at = meta.modified().ok().and_then(system_time_to_rfc3339);
                    bump_source(sweep, "Linux Snapshot");
                    sweep.vss_files.push(VssSnapshotFile {
                        original_path: live_path.to_string_lossy().into_owned(),
                        vss_path: p.to_string_lossy().into_owned(),
                        size_bytes: meta.len(),
                        modified_at,
                        drive_letter: drive_letter.to_owned(),
                    });
                }
            }
        }
    }

    fn collect_linux_snapshots(letter: &str, sweep: &mut ForensicSweep) {
        let mount = PathBuf::from(if letter.starts_with('/') { letter } else { "/" });
        let candidates = [
            mount.join(".snapshots"),
            PathBuf::from("/.snapshots"),
            mount.join(".zfs/snapshot"),
            PathBuf::from("/run/timeshift/backup"),
        ];
        let mut seen = HashSet::new();
        for base in candidates {
            if !base.is_dir() || platform::reparse(&base) {
                continue;
            }
            let Ok(canon) = base.canonicalize() else {
                continue;
            };
            if !seen.insert(canon.clone()) {
                continue;
            }
            let Ok(snaps) = std::fs::read_dir(&canon) else {
                continue;
            };
            for snap in snaps.flatten().take(4) {
                if sweep.vss_files.len() >= 150 {
                    break;
                }
                let sp = snap.path();
                if !sp.is_dir() || platform::reparse(&sp) {
                    continue;
                }
                let snap_dir = if sp.join("snapshot").is_dir() {
                    sp.join("snapshot")
                } else if sp.join("localhost").is_dir() {
                    sp.join("localhost")
                } else {
                    sp
                };
                if let Ok(meta) = std::fs::metadata(&snap_dir) {
                    sweep.vss_shadows_found += 1;
                    let home_sub = snap_dir.join("home");
                    if home_sub.is_dir() && !platform::reparse(&home_sub) {
                        if let Ok(hm) = std::fs::metadata(&home_sub) {
                            scan_snapshot_subtree(
                                &home_sub,
                                &snap_dir,
                                &mount,
                                &platform::normalize_volume_id(letter),
                                hm.dev(),
                                0,
                                sweep,
                            );
                        }
                    } else {
                        scan_snapshot_subtree(
                            &snap_dir,
                            &snap_dir,
                            &mount,
                            &platform::normalize_volume_id(letter),
                            meta.dev(),
                            0,
                            sweep,
                        );
                    }
                }
            }
        }
    }

    fn collect_desktop_and_xbel(home: &Path, letter: &str, sweep: &mut ForensicSweep) {
        let apps_dir = home.join(".local/share/applications");
        if let Ok(entries) = std::fs::read_dir(&apps_dir) {
            for ent in entries.flatten().take(200) {
                if sweep.traces.len() >= MAX_FORENSIC_APPS {
                    break;
                }
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(content) = std::fs::read_to_string(&p) else {
                    continue;
                };
                let mut name = None;
                let mut exec = None;
                let mut is_game = false;
                let mut no_display = false;
                for line in content.lines() {
                    let l = line.trim();
                    if let Some(v) = l.strip_prefix("Name=") {
                        name = Some(v.to_owned());
                    } else if let Some(v) = l.strip_prefix("Exec=") {
                        exec = Some(v.to_owned());
                    } else if let Some(v) = l.strip_prefix("Categories=") {
                        if v.to_ascii_lowercase().contains("game") {
                            is_game = true;
                        }
                    } else if l == "NoDisplay=true" {
                        no_display = true;
                    }
                }
                if no_display {
                    continue;
                }
                let Some(exec_cmd) = exec else {
                    continue;
                };
                if !command_binary_exists(&exec_cmd) {
                    let bin_path = exec_cmd
                        .split_whitespace()
                        .next()
                        .unwrap_or(&exec_cmd)
                        .trim_matches('"')
                        .to_owned();
                    let app_name = name.unwrap_or_else(|| friendly_name_from_path(&bin_path));
                    let modified_at = ent
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(system_time_to_rfc3339);
                    bump_source(sweep, ".desktop Kısayol");
                    let dl = linux_mount_for_path(&bin_path, letter);
                    sweep.traces.push(ForensicAppTrace {
                        install_dir: extract_install_dir(&bin_path),
                        exe_path: bin_path,
                        name: app_name,
                        publisher: None,
                        sources: vec![".desktop".into()],
                        run_count: None,
                        last_run_at: modified_at,
                        vss_path: None,
                        drive_letter: dl,
                        is_game,
                        appdata_paths: Vec::new(),
                        leftover_bytes: 0,
                    });
                }
            }
        }

        let xbel = home.join(".local/share/recently-used.xbel");
        if let Ok(xml) = std::fs::read_to_string(&xbel) {
            if let Ok(doc) = roxmltree::Document::parse(&xml) {
                for node in doc.descendants().filter(|n| n.has_tag_name("bookmark")) {
                    if sweep.traces.len() >= MAX_FORENSIC_APPS {
                        break;
                    }
                    let Some(href) = node.attribute("href") else {
                        continue;
                    };
                    let Some(file_path) = percent_decode_file_uri(href) else {
                        continue;
                    };
                    if Path::new(&file_path).exists() {
                        continue;
                    }
                    let ext = Path::new(&file_path)
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(ext.as_str(), "appimage" | "deb" | "rpm" | "exe" | "sh") {
                        bump_source(sweep, "XBEL Son Kullanılan");
                        let modified_at = node.attribute("modified").map(str::to_owned);
                        let dl = linux_mount_for_path(&file_path, letter);
                        sweep.traces.push(ForensicAppTrace {
                            install_dir: extract_install_dir(&file_path),
                            name: friendly_name_from_path(&file_path),
                            exe_path: file_path,
                            publisher: None,
                            sources: vec!["recently-used.xbel".into()],
                            run_count: None,
                            last_run_at: modified_at,
                            vss_path: None,
                            drive_letter: dl,
                            is_game: false,
                            appdata_paths: Vec::new(),
                            leftover_bytes: 0,
                        });
                    }
                }
            }
        }
    }

    fn collect_game_launchers(home: &Path, letter: &str, sweep: &mut ForensicSweep) {
        let steam_dirs = [
            home.join(".local/share/Steam/steamapps"),
            home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps"),
        ];
        for sa in steam_dirs {
            let Ok(entries) = std::fs::read_dir(&sa) else {
                continue;
            };
            for ent in entries.flatten().take(120) {
                if sweep.traces.len() >= MAX_FORENSIC_APPS {
                    break;
                }
                let p = ent.path();
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if !fname.starts_with("appmanifest_") || !fname.ends_with(".acf") {
                    continue;
                }
                let Ok(txt) = std::fs::read_to_string(&p) else {
                    continue;
                };
                let mut app_name = None;
                let mut install_dir = None;
                for line in txt.lines() {
                    let parts: Vec<&str> = line.split('"').collect();
                    if parts.len() >= 4 {
                        match parts[1] {
                            "name" => app_name = Some(parts[3].to_owned()),
                            "installdir" => install_dir = Some(parts[3].to_owned()),
                            _ => {}
                        }
                    }
                }
                let (Some(name), Some(dir_name)) = (app_name, install_dir) else {
                    continue;
                };
                let game_path = sa.join("common").join(&dir_name);
                if !game_path.exists() {
                    bump_source(sweep, "Steam Manifest");
                    let gp_str = game_path.to_string_lossy().into_owned();
                    let dl = linux_mount_for_path(&gp_str, letter);
                    sweep.traces.push(ForensicAppTrace {
                        exe_path: format!("{gp_str}/{dir_name}"),
                        name,
                        publisher: Some("Steam".into()),
                        sources: vec!["Steam ACF".into()],
                        run_count: None,
                        last_run_at: None,
                        vss_path: None,
                        drive_letter: dl,
                        is_game: true,
                        install_dir: Some(gp_str),
                        appdata_paths: Vec::new(),
                        leftover_bytes: 0,
                    });
                }
            }
        }

        let lutris_dir = home.join(".config/lutris/games");
        if let Ok(entries) = std::fs::read_dir(&lutris_dir) {
            for ent in entries.flatten().take(80) {
                if sweep.traces.len() >= MAX_FORENSIC_APPS {
                    break;
                }
                let Ok(txt) = std::fs::read_to_string(ent.path()) else {
                    continue;
                };
                let mut exe = None;
                let mut name = None;
                for line in txt.lines() {
                    let t = line.trim();
                    if let Some(v) = t.strip_prefix("exe:") {
                        exe = Some(v.trim().trim_matches('"').to_owned());
                    } else if let Some(v) = t.strip_prefix("name:") {
                        name = Some(v.trim().trim_matches('"').to_owned());
                    }
                }
                if let Some(exe_path) = exe.filter(|e| e.starts_with('/') && !Path::new(e).exists())
                {
                    bump_source(sweep, "Lutris");
                    let dl = linux_mount_for_path(&exe_path, letter);
                    sweep.traces.push(ForensicAppTrace {
                        install_dir: extract_install_dir(&exe_path),
                        name: name.unwrap_or_else(|| friendly_name_from_path(&exe_path)),
                        exe_path,
                        publisher: Some("Lutris".into()),
                        sources: vec!["Lutris".into()],
                        run_count: None,
                        last_run_at: None,
                        vss_path: None,
                        drive_letter: dl,
                        is_game: true,
                        appdata_paths: Vec::new(),
                        leftover_bytes: 0,
                    });
                }
            }
        }

        let heroic_json = home.join(".config/heroic/installed.json");
        if let Ok(raw) = std::fs::read_to_string(&heroic_json) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                for g in val["installed"].as_array().into_iter().flatten().take(80) {
                    if sweep.traces.len() >= MAX_FORENSIC_APPS {
                        break;
                    }
                    let Some(ip) = g["install_path"].as_str().filter(|s| s.starts_with('/')) else {
                        continue;
                    };
                    if !Path::new(ip).exists() {
                        bump_source(sweep, "Heroic Launcher");
                        let title = g["title"].as_str().unwrap_or("Heroic Game").to_owned();
                        let exe = g["executable"].as_str().unwrap_or("game");
                        let full = format!("{ip}/{exe}");
                        let dl = linux_mount_for_path(&full, letter);
                        sweep.traces.push(ForensicAppTrace {
                            exe_path: full,
                            name: title,
                            publisher: Some("Heroic".into()),
                            sources: vec!["Heroic".into()],
                            run_count: None,
                            last_run_at: None,
                            vss_path: None,
                            drive_letter: dl,
                            is_game: true,
                            install_dir: Some(ip.to_owned()),
                            appdata_paths: Vec::new(),
                            leftover_bytes: 0,
                        });
                    }
                }
            }
        }
    }

    fn bounded_dir_size(path: &Path, expected_dev: u64, limit: usize) -> u64 {
        let mut stack = vec![path.to_path_buf()];
        let mut total = 0u64;
        let mut count = 0usize;
        while let Some(cur) = stack.pop() {
            if count >= limit {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&cur) else {
                continue;
            };
            for ent in entries.flatten() {
                if count >= limit {
                    break;
                }
                let p = ent.path();
                if platform::reparse(&p) {
                    continue;
                }
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.dev() != expected_dev {
                    continue;
                }
                if m.is_dir() {
                    stack.push(p);
                } else {
                    total = total.saturating_add(m.len());
                    count += 1;
                }
            }
        }
        total
    }

    fn collect_appdata_and_downloads(home: &Path, letter: &str, sweep: &mut ForensicSweep) {
        for (sub, scope) in [(".config", "~/.config"), (".local/share", "~/.local/share")] {
            let dir = home.join(sub);
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in entries.flatten().take(120) {
                let p = ent.path();
                if !p.is_dir() || platform::reparse(&p) {
                    continue;
                }
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let lower = fname.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "systemd"
                        | "dconf"
                        | "pulse"
                        | "gtk-3.0"
                        | "gtk-4.0"
                        | "gnome-session"
                        | "fontconfig"
                        | "applications"
                        | "trash"
                        | "icons"
                        | "mime"
                        | "keyrings"
                ) {
                    continue;
                }
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                let sz = bounded_dir_size(&p, m.dev(), 120);
                if sz < 4096 {
                    continue;
                }
                sweep.appdata_entries.push(AppDataEntry {
                    folder_name: fname.to_owned(),
                    path: p.to_string_lossy().into_owned(),
                    size_bytes: sz,
                    scope: scope.into(),
                    is_installed: false,
                    has_registry_key: false,
                    modified_at: m.modified().ok().and_then(system_time_to_rfc3339),
                });
            }
        }

        let dl_dir = home.join("Downloads");
        if let Ok(entries) = std::fs::read_dir(&dl_dir) {
            for ent in entries.flatten().take(150) {
                let p = ent.path();
                if !p.is_file() || platform::reparse(&p) {
                    continue;
                }
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(
                    ext.as_str(),
                    "appimage" | "deb" | "rpm" | "flatpakref" | "exe" | "msi"
                ) {
                    let meta = std::fs::metadata(&p).ok();
                    let full = p.to_string_lossy().into_owned();
                    let dl = linux_mount_for_path(&full, letter);
                    sweep.downloads_installers.push(DownloadsInstaller {
                        path: full,
                        file_name: fname.to_owned(),
                        size_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                        modified_at: meta
                            .and_then(|m| m.modified().ok())
                            .and_then(system_time_to_rfc3339),
                        drive_letter: dl,
                    });
                }
            }
        }
    }

    fn collect_package_removal_logs(sweep: &mut ForensicSweep) {
        let mut push_pkg = |pkg: &str, src: &str, ts: Option<String>| {
            if pkg.len() < 3
                || pkg.starts_with("lib")
                || pkg.ends_with("-dev")
                || pkg.ends_with("-common")
                || sweep.traces.len() >= MAX_FORENSIC_APPS
            {
                return;
            }
            if Path::new("/usr/bin").join(pkg).exists() {
                return;
            }
            bump_source(sweep, src);
            sweep.traces.push(ForensicAppTrace {
                exe_path: format!("/usr/bin/{pkg}"),
                name: pkg.to_owned(),
                publisher: None,
                sources: vec![src.to_owned()],
                run_count: None,
                last_run_at: ts,
                vss_path: None,
                drive_letter: "/".into(),
                is_game: false,
                install_dir: None,
                appdata_paths: Vec::new(),
                leftover_bytes: 0,
            });
        };

        if let Some(txt) = read_tail(Path::new("/var/log/pacman.log"), 512 * 1024) {
            for line in txt.lines().rev().take(400) {
                if let Some(idx) = line.find("[ALPM] removed ") {
                    let pkg = line[idx + 15..].split_whitespace().next().unwrap_or("");
                    let ts = line
                        .strip_prefix('[')
                        .and_then(|s| s.split(']').next())
                        .map(str::to_owned);
                    push_pkg(pkg, "pacman.log", ts);
                }
            }
        }
        if let Some(txt) = read_tail(Path::new("/var/log/dpkg.log"), 512 * 1024) {
            for line in txt.lines().rev().take(400) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 && parts[2] == "remove" {
                    let pkg = parts[3].split(':').next().unwrap_or("");
                    let ts = Some(format!("{}T{}", parts[0], parts[1]));
                    push_pkg(pkg, "dpkg.log", ts);
                }
            }
        }
        if let Some(txt) = read_tail(Path::new("/var/log/dnf.log"), 512 * 1024) {
            for line in txt.lines().rev().take(400) {
                if let Some(idx) = line.find("Erased: ") {
                    let raw = line[idx + 8..].split_whitespace().next().unwrap_or("");
                    let pkg = raw.split('-').next().unwrap_or("");
                    push_pkg(pkg, "dnf.log", None);
                }
            }
        }
    }

    pub fn collect_linux_forensics(letter: &str) -> ForensicSweep {
        let mut sweep = ForensicSweep::default();
        collect_linux_snapshots(letter, &mut sweep);
        for home in linux_homes() {
            collect_desktop_and_xbel(&home, letter, &mut sweep);
            collect_game_launchers(&home, letter, &mut sweep);
            collect_appdata_and_downloads(&home, letter, &mut sweep);
        }
        collect_package_removal_logs(&mut sweep);
        sweep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_volume_map() -> VolumeMap {
        let mut guid_to_drive = HashMap::new();
        guid_to_drive.insert(
            "{a1b2c3d4-1111-2222-3333-444455556666}".to_owned(),
            "C:".to_owned(),
        );
        guid_to_drive.insert(
            "{f0e1d2c3-aaaa-bbbb-cccc-ddddeeeeffff}".to_owned(),
            "D:".to_owned(),
        );
        let mut serial_to_drive = HashMap::new();
        serial_to_drive.insert(0xCAFE_BABEu32, "C:".to_owned());
        serial_to_drive.insert(0xDEAD_BEEFu32, "D:".to_owned());
        VolumeMap {
            device_to_drive: vec![
                ("\\device\\harddiskvolume1".to_owned(), "C:".to_owned()),
                ("\\device\\harddiskvolume10".to_owned(), "E:".to_owned()),
                ("\\device\\harddiskvolume3".to_owned(), "D:".to_owned()),
            ],
            guid_to_drive,
            serial_to_drive,
            system_drive: "C:".to_owned(),
        }
    }

    #[test]
    fn volume_guid_serial_and_device_normalization_handles_all_windows_formats() {
        let vm = test_volume_map();

        // Standard \VOLUME{guid}\...
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{f0e1d2c3-aaaa-bbbb-cccc-ddddeeeeffff}\\Games\\Hades\\Hades.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("D:\\Games\\Hades\\Hades.exe")
        );

        // Prefetch Win10/11 \VOLUME{filetime-serial}\...
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da3a4b5c6d7e8f-deadbeef}\\SteamLibrary\\Cyberpunk2077.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("D:\\SteamLibrary\\Cyberpunk2077.exe")
        );
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da3a4b5c6d7e8f-cafebabe}\\Users\\Ali\\Discord.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("C:\\Users\\Ali\\Discord.exe")
        );

        // \Device\HarddiskVolume10 must NOT match \Device\HarddiskVolume1!
        assert_eq!(
            normalize_windows_path(
                "\\Device\\HarddiskVolume10\\Apps\\Blender\\blender.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("E:\\Apps\\Blender\\blender.exe")
        );
        assert_eq!(
            normalize_windows_path(
                "\\Device\\HarddiskVolume1\\Program Files\\Spotify\\Spotify.exe",
                &vm,
                None,
            )
            .as_deref(),
            Some("C:\\Program Files\\Spotify\\Spotify.exe")
        );

        // Unmapped volume returns None without fallback (prevents false cross-drive mapping)
        assert_eq!(
            normalize_windows_path("\\VOLUME{01da000000000000-11223344}\\App.exe", &vm, None),
            None
        );
        // With explicit fallback letter it maps cleanly
        assert_eq!(
            normalize_windows_path(
                "\\VOLUME{01da000000000000-11223344}\\App.exe",
                &vm,
                Some("F"),
            )
            .as_deref(),
            Some("F:\\App.exe")
        );
    }

    #[test]
    fn firewall_rules_and_game_config_store_parsers_extract_apps_and_games() {
        let vm = test_volume_map();

        let fw_rule = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App=D:\\SteamLibrary\\steamapps\\common\\Hades\\x64\\Hades.exe|Name=Hades|Desc=Hades|";
        let (exe, name) = parse_firewall_rule_value(fw_rule, &vm).unwrap();
        assert_eq!(
            exe,
            "D:\\SteamLibrary\\steamapps\\common\\Hades\\x64\\Hades.exe"
        );
        assert_eq!(name.as_deref(), Some("Hades"));

        // Indirect Windows resource Name=@FirewallAPI.dll should be ignored while keeping exe
        let fw_indirect =
            "v2.31|Action=Allow|App=C:\\Apps\\ObsStudio\\obs64.exe|Name=@FirewallAPI.dll,-28752|";
        let (exe2, name2) = parse_firewall_rule_value(fw_indirect, &vm).unwrap();
        assert_eq!(exe2, "C:\\Apps\\ObsStudio\\obs64.exe");
        assert_eq!(name2, None);

        // System rule without .exe is skipped
        assert!(
            parse_firewall_rule_value("v2.31|Action=Allow|App=System|Name=Kernel|", &vm).is_none()
        );

        // GameConfigStore game entry
        let gcs = parse_game_config_entry(
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe",
            Some("Cyberpunk 2077"),
            &vm,
        )
        .unwrap();
        assert_eq!(
            gcs.exe_path,
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe"
        );
        assert_eq!(gcs.title.as_deref(), Some("Cyberpunk 2077"));
        assert!(gcs.is_game);

        // Fullscreen browser/media player in GameConfigStore is NOT tagged as game
        let gcs_vlc = parse_game_config_entry(
            "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe",
            Some("VLC media player"),
            &vm,
        )
        .unwrap();
        assert!(!gcs_vlc.is_game);
    }

    #[test]
    fn noise_filter_blocks_windows_system_binaries_and_keeps_real_apps() {
        for noisy in [
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Windows\\System32\\conhost.exe",
            "C:\\Windows\\System32\\RuntimeBroker.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\msedgewebview2.exe",
            "C:\\Users\\Ali\\AppData\\Local\\Temp\\is-A1B2C.tmp\\setup_temp.exe",
            "C:\\Program Files\\MyApp\\unins000.exe",
            "C:\\Program Files\\MyApp\\uninstall.exe",
            "C:\\Tools\\smartctl.exe",
            "C:\\Program Files\\SSD Sentinel\\ssd-sentinel.exe",
            "C:\\Apps\\4f8a9c12.exe",
            "C:\\Apps\\ab.exe",
            "TIWORKER.EXE",
            "COMPATTELRUNNER.EXE",
        ] {
            assert!(is_noise_app_exe(noisy, None), "Expected noise: {noisy}");
        }

        for real in [
            "C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe",
            "D:\\Games\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe",
            "C:\\Program Files\\7-Zip\\7zFM.exe",
            "C:\\Program Files\\VideoLAN\\VLC\\vlc.exe",
            "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe",
            "D:\\Tools\\Rufus\\rufus-4.5.exe",
            "C:\\Users\\Ali\\Downloads\\DiscordSetup.exe",
        ] {
            assert!(
                !is_noise_app_exe(real, None),
                "False positive noise: {real}"
            );
        }
    }

    #[test]
    fn canonical_app_key_and_prefetch_filename_fallback_normalize_cleanly() {
        assert_eq!(
            canonical_app_key("C:\\Users\\Ali\\Downloads\\SpotifySetup.exe"),
            "spotify"
        );
        assert_eq!(
            canonical_app_key("C:\\Users\\Ali\\AppData\\Roaming\\Spotify\\Spotify.exe"),
            "spotify"
        );
        assert_eq!(canonical_app_key("Spotify"), "spotify");
        assert_eq!(
            canonical_app_key("OBS-Studio-30.2.3-Windows-Installer.exe"),
            "obsstudio"
        );
        assert_eq!(canonical_app_key("obs64.exe"), "obsstudio");
        assert_eq!(canonical_app_key("Hades-Win64-Shipping.exe"), "hades");
        assert_eq!(
            winget_command_for_app("spotify", "Spotify"),
            "winget install --id Spotify.Spotify -e"
        );
        assert_eq!(
            winget_command_for_app("mycustomtool", "My Custom Tool"),
            "winget search \"My Custom Tool\""
        );

        let fb = parse_prefetch_filename_fallback(
            "DISCORD.EXE-A1B2C3D4.pf",
            Some("2026-05-01T10:00:00+00:00".into()),
        )
        .unwrap();
        assert_eq!(fb.exe_name, "DISCORD.EXE");
        assert_eq!(fb.full_path, None);
        assert_eq!(fb.run_count, 1);
        assert!(parse_prefetch_filename_fallback("NOTVALID.pf", None).is_none());
    }

    #[test]
    fn rot13_and_userassist_72byte_decoder_extract_runs_and_timestamp() {
        assert_eq!(
            rot13_decode("P:\\Cebtenz Svyrf\\Ncc\\tnzr.rkr"),
            "C:\\Program Files\\App\\game.exe"
        );
        let mut blob = [0u8; 72];
        blob[4..8].copy_from_slice(&17u32.to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_730_000_000 * 10_000_000;
        blob[60..68].copy_from_slice(&ft.to_le_bytes());
        let (runs, ts) = parse_userassist_72(&blob).unwrap();
        assert_eq!(runs, 17);
        assert!(ts.unwrap().starts_with("2024-10-27"));
    }

    #[test]
    fn shimcache_10ts_parser_reads_paths_and_timestamps() {
        let mut data = vec![0u8; 52]; // Win10 global header
        let path_u16: Vec<u16> = "\\??\\D:\\Games\\CyberApp.exe".encode_utf16().collect();
        let path_bytes: Vec<u8> = path_u16.iter().flat_map(|w| w.to_le_bytes()).collect();
        let entry_body_len = (2 + path_bytes.len() + 8 + 4) as u32;
        data.extend_from_slice(b"10ts");
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&entry_body_len.to_le_bytes());
        data.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        data.extend_from_slice(&path_bytes);
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_720_000_000 * 10_000_000;
        data.extend_from_slice(&ft.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());

        let parsed = parse_shimcache_10ts(&data);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "D:\\Games\\CyberApp.exe");
        assert!(parsed[0].1.as_deref().unwrap().starts_with("2024-07-03"));
    }

    #[test]
    fn prefetch_scca_v30_extracts_exe_path_run_count_and_timestamp() {
        let mut pf = vec![0u8; 512];
        pf[0..4].copy_from_slice(&30u32.to_le_bytes());
        pf[4..8].copy_from_slice(b"SCCA");
        for (i, w) in "DISCORD.EXE".encode_utf16().enumerate() {
            pf[0x10 + i * 2..0x12 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        let strings_off = 0x100usize;
        let full_str: Vec<u16> = "\\VOLUME{123}\\USERS\\DEMO\\DISCORD.EXE"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let s_bytes: Vec<u8> = full_str.iter().flat_map(|w| w.to_le_bytes()).collect();
        pf[0x64..0x68].copy_from_slice(&(strings_off as u32).to_le_bytes());
        pf[0x68..0x6C].copy_from_slice(&(s_bytes.len() as u32).to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_735_000_000 * 10_000_000;
        pf[0x80..0x88].copy_from_slice(&ft.to_le_bytes());
        pf[0xD0..0xD4].copy_from_slice(&24u32.to_le_bytes());
        pf[strings_off..strings_off + s_bytes.len()].copy_from_slice(&s_bytes);

        let parsed = parse_prefetch_scca(&pf).unwrap();
        assert_eq!(parsed.exe_name, "DISCORD.EXE");
        assert_eq!(parsed.run_count, 24);
        assert_eq!(
            parsed.full_path.as_deref(),
            Some("\\VOLUME{123}\\USERS\\DEMO\\DISCORD.EXE")
        );
    }

    #[test]
    fn usn_record_v2_and_indx_slack_and_lnk_parsers_work() {
        // USN_RECORD_V2 deleted file
        let fname: Vec<u16> = "SteamSetup.exe".encode_utf16().collect();
        let fbytes: Vec<u8> = fname.iter().flat_map(|w| w.to_le_bytes()).collect();
        let rec_len = (60 + fbytes.len()).div_ceil(8) * 8;
        let mut usn = vec![0u8; rec_len];
        usn[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        usn[4..6].copy_from_slice(&2u16.to_le_bytes());
        usn[8..16].copy_from_slice(&777u64.to_le_bytes());
        usn[16..24].copy_from_slice(&55u64.to_le_bytes());
        let ft = WINDOWS_EPOCH_OFFSET_100NS + 1_740_000_000 * 10_000_000;
        usn[32..40].copy_from_slice(&ft.to_le_bytes());
        usn[40..44].copy_from_slice(&0x0000_0200u32.to_le_bytes()); // FILE_DELETE
        usn[56..58].copy_from_slice(&(fbytes.len() as u16).to_le_bytes());
        usn[58..60].copy_from_slice(&60u16.to_le_bytes());
        usn[60..60 + fbytes.len()].copy_from_slice(&fbytes);

        let usn_parsed = parse_usn_records_v2(&usn);
        assert_eq!(usn_parsed.len(), 1);
        assert_eq!(usn_parsed[0].file_name, "SteamSetup.exe");
        assert_eq!(usn_parsed[0].parent_ref, 55);

        // INDX slack ghost entry
        let mut indx = vec![0u8; 4096];
        indx[0..4].copy_from_slice(b"INDX");
        indx[4..6].copy_from_slice(&40u16.to_le_bytes());
        indx[6..8].copy_from_slice(&1u16.to_le_bytes());
        indx[28..32].copy_from_slice(&200u32.to_le_bytes()); // slack starts at 224
        let gpos = 256usize;
        let gname: Vec<u16> = "OyunSave.zip".encode_utf16().collect();
        let glen = (16 + 66 + gname.len() * 2).div_ceil(8) * 8;
        indx[gpos + 8..gpos + 10].copy_from_slice(&(glen as u16).to_le_bytes());
        indx[gpos + 10..gpos + 12].copy_from_slice(&((66 + gname.len() * 2) as u16).to_le_bytes());
        indx[gpos + 16..gpos + 24].copy_from_slice(&88u64.to_le_bytes());
        indx[gpos + 16 + 16..gpos + 16 + 24].copy_from_slice(&ft.to_le_bytes());
        indx[gpos + 16 + 48..gpos + 16 + 56].copy_from_slice(&65536u64.to_le_bytes());
        indx[gpos + 16 + 64] = gname.len() as u8;
        indx[gpos + 16 + 65] = 1;
        for (i, w) in gname.iter().enumerate() {
            indx[gpos + 16 + 66 + i * 2..gpos + 16 + 68 + i * 2].copy_from_slice(&w.to_le_bytes());
        }
        let ghosts = parse_indx_slack(&indx);
        assert_eq!(ghosts.len(), 1);
        assert_eq!(ghosts[0].file_name, "OyunSave.zip");
        assert_eq!(ghosts[0].real_size, 65536);

        // MS-SHLLINK (.lnk)
        let mut lnk = vec![0u8; 76];
        lnk[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        lnk[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        lnk[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo only
        let target = b"D:\\Apps\\Blender\\blender.exe\0";
        let li_sz = (28 + target.len()) as u32;
        lnk.extend_from_slice(&li_sz.to_le_bytes());
        lnk.extend_from_slice(&28u32.to_le_bytes());
        lnk.extend_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(&28u32.to_le_bytes()); // LocalBasePathOffset
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(&0u32.to_le_bytes());
        lnk.extend_from_slice(target);
        assert_eq!(
            parse_lnk_target_path(&lnk).as_deref(),
            Some("D:\\Apps\\Blender\\blender.exe")
        );
    }
}
