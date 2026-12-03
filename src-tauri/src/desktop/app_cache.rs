//! Opt-in, bounded preparation of installed application assets. No process hooks or user-document reads.
mod usage;
use super::quick_open::local_letter;
use crate::core::{lock, Core};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::Read,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};

extern "C" {
    fn sentinel_volume_ready(letter: u8) -> i32;
    fn sentinel_rotating(letter: u8) -> i32;
    fn sentinel_package_dir(family: *const u16, dst: *mut u16, cap: u32) -> i32;
}
const MIB: u64 = 1 << 20;
const ASSETS: &[&str] = &[
    "resources/app/package.json",
    "resources/app/product.json",
    "resources/app/out/main.js",
    "resources/app/out/vs/code/electron-browser/workbench/workbench.html",
    "resources/app/out/vs/workbench/workbench.desktop.main.js",
    "resources/app.asar",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "chrome_100_percent.pak",
    "resources.pak",
    "icudtl.dat",
];

fn package(family: &str) -> Option<PathBuf> {
    let name: Vec<u16> = family.encode_utf16().chain([0]).collect();
    let mut buf = vec![0u16; 32768];
    let n = unsafe { sentinel_package_dir(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    (n > 0).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize])))
}

fn discover(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = extra.to_vec();
    for (family, exe) in [
        ("OpenAI.Codex_2p2nqsd0c76g0", "Codex.exe"),
        ("Claude_pzs8sxrjxfjjc", "claude.exe"),
    ] {
        if let Some(dir) = package(family) {
            paths.push(dir.join("app").join(exe));
        }
    }
    for base in [
        std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Programs")),
        std::env::var_os("ProgramFiles").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    {
        for rel in [
            "antigravity/Antigravity.exe",
            "Microsoft VS Code/Code.exe",
            "cursor/Cursor.exe",
        ] {
            paths.push(base.join(rel));
        }
    }
    paths.retain(|p| p.is_file() && local_letter(p).is_some());
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| seen.insert(p.to_string_lossy().to_lowercase()));
    paths
}

fn assets(exe: &Path) -> Vec<PathBuf> {
    let Some(parent) = exe.parent() else {
        return vec![];
    };
    let mut root = parent.to_owned();
    // VS Code's Windows distribution can keep its resources under a commit ID.
    if exe
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("Code.exe"))
        && !root.join("resources/app").is_dir()
    {
        let mut versions = fs::read_dir(parent)
            .into_iter()
            .flatten()
            .take(64)
            .flatten()
            .filter(|v| {
                let n = v.file_name();
                let s = n.to_string_lossy();
                (8..=40).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit())
            })
            .map(|v| v.path())
            .filter(|p| local_letter(p).is_some() && p.join("resources/app").is_dir())
            .collect::<Vec<_>>();
        versions.sort_by_key(|p| fs::metadata(p).and_then(|m| m.modified()).ok());
        if let Some(v) = versions.pop() {
            root = v;
        }
    }
    ASSETS
        .iter()
        .map(|s| root.join(s))
        .chain([exe.to_owned()])
        .collect()
}

pub fn prepare(exe: &Path, active: impl Fn() -> bool) -> (&'static str, u64) {
    let Some(letter) = local_letter(exe) else {
        return ("unsupported", 0);
    };
    if !exe.is_file()
        || !exe
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return ("unsupported", 0);
    }
    if unsafe { sentinel_rotating(letter) } == 0 {
        return ("not_hdd", 0);
    }
    if !active() || unsafe { sentinel_volume_ready(letter) } == 0 {
        return ("busy", 0);
    }
    let mut buf = vec![0u8; 256 * 1024];
    let mut bytes = 0;
    for p in assets(exe) {
        if !active() || bytes >= 16 * MIB {
            break;
        }
        if local_letter(&p) != Some(letter) {
            continue;
        }
        let Ok(file) = File::open(p) else { continue };
        let mut stream = file.take((16 * MIB - bytes).min(6 * MIB));
        while active() {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => bytes += n as u64,
            }
        }
    }
    (
        if !active() {
            "off"
        } else if bytes == 0 {
            "unsupported"
        } else {
            "prepared"
        },
        bytes,
    )
}

#[derive(Default, Deserialize, Serialize, Clone)]
struct Config {
    enabled: bool,
    extra: Vec<PathBuf>,
    #[serde(default)]
    auto_select: bool,
    #[serde(default)]
    visits: usage::Counts,
}
pub(super) struct Cache {
    file: PathBuf,
    cfg: Mutex<Config>,
    pub(super) status: Mutex<serde_json::Value>,
}
impl Cache {
    pub(super) fn new(core: &Core) -> Arc<Self> {
        let file = core.config.data_dir.join("app-cache.json");
        let cfg: Config = fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| Config {
                auto_select: true,
                ..Config::default()
            });
        Arc::new(Self {
            file,
            cfg: Mutex::new(cfg),
            status: Mutex::new(serde_json::json!({"reason":"waiting"})),
        })
    }
    pub(super) fn enabled(&self) -> bool {
        lock(&self.cfg).enabled
    }
    pub(super) fn auto_select(&self) -> bool {
        lock(&self.cfg).auto_select
    }
    fn save(&self, cfg: &Config) -> Result<(), String> {
        let tmp = self.file.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(cfg).map_err(|e| e.to_string())?)
            .and_then(|_| fs::rename(tmp, &self.file))
            .map_err(|e| e.to_string())
    }
    pub(super) fn update(
        &self,
        enabled: Option<bool>,
        extra: Option<PathBuf>,
        auto_select: Option<bool>,
    ) -> Result<(), String> {
        let mut guard = lock(&self.cfg);
        let mut next = guard.clone();
        if let Some(value) = enabled {
            next.enabled = value;
        }
        if let Some(value) = auto_select {
            next.auto_select = value;
            if !value {
                next.visits.clear();
            }
        }
        if let Some(p) = extra {
            if local_letter(&p).is_none()
                || !p.is_file()
                || !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                return Err("Yerel EXE gerekli / Select a local EXE".into());
            }
            if !next.extra.contains(&p) {
                if next.extra.len() >= 8 {
                    return Err("En fazla 8 uygulama / Up to 8 applications".into());
                }
                next.extra.push(p);
            }
        }
        self.save(&next)?;
        *guard = next;
        *lock(&self.status) = serde_json::json!({"reason":"waiting"});
        Ok(())
    }
    pub(super) fn start(self: Arc<Self>, core: Arc<Core>) {
        std::thread::spawn(move || {
            let mut last = HashMap::<PathBuf, Instant>::new();
            let mut targets = vec![];
            let mut discovery = None;
            let mut extra_count = None;
            let mut previous_focus = None;
            while !core.stop.load(Ordering::Acquire) {
                let cfg = lock(&self.cfg).clone();
                if cfg.enabled {
                    if extra_count != Some((cfg.extra.len(), cfg.auto_select))
                        || discovery
                            .is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(600))
                    {
                        targets = discover(&cfg.extra);
                        if cfg.auto_select {
                            targets.retain(|p| {
                                local_letter(p)
                                    .is_some_and(|l| unsafe { sentinel_rotating(l) } != 0)
                            });
                        }
                        discovery = Some(Instant::now());
                        if extra_count != Some((cfg.extra.len(), cfg.auto_select)) {
                            last.clear();
                            previous_focus = None;
                        }
                        extra_count = Some((cfg.extra.len(), cfg.auto_select));
                    }
                    let choice = if cfg.auto_select {
                        let focus = usage::foreground_target(&targets);
                        let mut guard = lock(&self.cfg);
                        if guard.enabled && guard.auto_select && focus != previous_focus.as_ref() {
                            if let Some(p) = focus {
                                guard.visits.retain(|k, _| targets.contains(k));
                                let n = guard.visits.entry(p.clone()).or_default();
                                *n = n.saturating_add(1);
                                // A read-only portable directory can still learn for this session.
                                if let Err(e) = self.save(&guard) {
                                    eprintln!("app-cache: {e}");
                                }
                            }
                            previous_focus = focus.cloned();
                        }
                        let best = usage::favourite(&targets, &guard.visits);
                        if best.is_none()
                            || best == focus
                            || best.is_some_and(|p| {
                                last.get(p)
                                    .is_some_and(|t| t.elapsed() < Duration::from_secs(3600))
                            })
                        {
                            let reason = if targets.is_empty() {
                                "no_hdd_app"
                            } else if best.is_none() {
                                "learning"
                            } else if best == focus {
                                "in_use"
                            } else {
                                "cooldown"
                            };
                            *lock(&self.status) = serde_json::json!({"reason":reason,"app":best.and_then(|p| p.file_name()?.to_str())});
                            None
                        } else {
                            best
                        }
                    } else {
                        targets.iter().find(|p| {
                            last.get(*p)
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(3600))
                        })
                    };
                    if let Some(exe) = choice {
                        if let Ok(_permit) = core.reserve() {
                            let (reason, bytes) = prepare(exe, || {
                                let now = lock(&self.cfg);
                                now.enabled
                                    && now.auto_select == cfg.auto_select
                                    && !core.stop.load(Ordering::Acquire)
                            });
                            if reason != "busy" {
                                last.insert(exe.clone(), Instant::now());
                            }
                            // Rotate even when a device is busy, so it cannot starve other targets.
                            *lock(&self.status) = serde_json::json!({"reason":reason,"app":exe.file_name().and_then(|s|s.to_str()),"bytes":bytes,"found":targets.len()});
                            if !cfg.auto_select {
                                targets.rotate_left(1);
                            }
                        }
                    } else if !cfg.auto_select && targets.is_empty() {
                        *lock(&self.status) = serde_json::json!({"reason":"none","found":0});
                    }
                } else {
                    discovery = None;
                    previous_focus = None;
                    last.clear();
                    targets.clear();
                }
                for _ in 0..20 {
                    if core.stop.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versioned_layout_only_targets_install_assets() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("abcdef1234/resources/app");
        fs::create_dir_all(&dir).unwrap();
        let exe = temp.path().join("Code.exe");
        fs::write(&exe, b"stub").unwrap();
        let list = assets(&exe);
        assert!(list.contains(&dir.join("out/main.js")));
        assert!(!list.iter().any(|p| p.ends_with("settings.json")));
        assert_eq!(list.last(), Some(&exe));
    }
    #[test]
    #[ignore = "real HDD benchmark with explicit owned fixture"]
    fn fixture_prepare() {
        let exe = PathBuf::from(std::env::var_os("SENTINEL_IDE_FIXTURE").unwrap());
        let (state, bytes) = prepare(&exe, || true);
        println!("PREP {state} {bytes}");
    }
}
