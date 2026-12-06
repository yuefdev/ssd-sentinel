use crate::{
    core::{Config, Core, JobRequest},
    dev_workspace, platform, report, tiering,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static REPLAY_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct EphemeralWriteUnlock<'a> {
    core: &'a Core,
    prev: bool,
}

impl<'a> EphemeralWriteUnlock<'a> {
    fn acquire(core: &'a Core) -> Self {
        let prev = core.read_only_guard.swap(false, Ordering::SeqCst);
        Self { core, prev }
    }
}

impl Drop for EphemeralWriteUnlock<'_> {
    fn drop(&mut self) {
        self.core.read_only_guard.store(self.prev, Ordering::SeqCst);
    }
}

fn cli_exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| {
        p.parent().map(|d| {
            #[cfg(windows)]
            {
                PathBuf::from(d.to_string_lossy().trim_start_matches("\\\\?\\"))
            }
            #[cfg(not(windows))]
            {
                d.to_path_buf()
            }
        })
    })
}

fn resolve_cli_data_dir(
    snapshot_dir: Option<&PathBuf>,
    explicit_data_dir: Option<PathBuf>,
    portable_flag: bool,
) -> (PathBuf, bool, bool) {
    let exe_dir = cli_exe_dir();
    let env_portable = std::env::var("SSD_SENTINEL_PORTABLE")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
    let marker = exe_dir
        .as_deref()
        .is_some_and(|d| d.join("portable.txt").is_file() || d.join("portable").is_file());
    let is_portable = portable_flag || env_portable || marker;

    if let Some(dir) = explicit_data_dir {
        return (dir, false, is_portable);
    }
    if snapshot_dir.is_some() {
        let seq = REPLAY_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ssd-sentinel-cli-replay-{}-{seq}",
            std::process::id()
        ));
        return (dir, true, false);
    }
    if is_portable {
        if let Some(dir) = exe_dir {
            return (dir.join("data"), false, true);
        }
    }
    #[cfg(windows)]
    let dir = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(|base| base.join("com.ssdsentinel.desktop"))
        .unwrap_or_else(|| std::env::temp_dir().join("ssd-sentinel"));
    #[cfg(not(windows))]
    let dir = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir)
        .join("ssd-sentinel");
    (dir, false, false)
}

fn build_core(
    snapshot_dir: Option<PathBuf>,
    explicit_data_dir: Option<PathBuf>,
    explicit_smartctl: Option<PathBuf>,
    portable_flag: bool,
) -> Result<(std::sync::Arc<Core>, Option<PathBuf>), String> {
    let (data_dir, should_cleanup, is_portable) =
        resolve_cli_data_dir(snapshot_dir.as_ref(), explicit_data_dir, portable_flag);
    let cleanup = should_cleanup.then(|| data_dir.clone());
    fs::create_dir_all(&data_dir).map_err(|e| format!("data_dir: {e}"))?;
    let core = Core::new(Config {
        smartctl: explicit_smartctl.unwrap_or_else(platform::discover_smartctl),
        data_dir,
        snapshot_dir,
    })?;
    core.set_portable(is_portable);
    let _ = core.refresh_now();
    Ok((core, cleanup))
}

fn find_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let eq_prefix = format!("{flag}=");
    for (i, arg) in args.iter().enumerate() {
        if let Some(val) = arg.strip_prefix(&eq_prefix) {
            if val.is_empty() {
                return Err(format!("{flag} requires an argument"));
            }
            return Ok(Some(val.to_owned()));
        }
        if arg == flag {
            let val = args
                .get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires an argument"))?;
            return Ok(Some(val.clone()));
        }
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn positional_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if matches!(
            args[i].as_str(),
            "--snapshot-dir" | "--size-mib" | "--data-dir" | "--smartctl"
        ) {
            if args.get(i + 1).is_some_and(|v| !v.starts_with("--")) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if args[i].starts_with("--") {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

pub fn print_help() {
    println!(
        "SSD Sentinel {} — Storage Diagnostics, Benchmark, Surface Repair & Data Recovery

USAGE:
    ssd-sentinel [GUI_OPTIONS]
    ssd-sentinel --cli <SUBCOMMAND> [OPTIONS]

GLOBAL FLAGS:
    -h, --help                Print help information
    -V, --version             Print version
    --cli <SUBCOMMAND>        Run headless CLI without opening GUI
    --privileged-helper       Internal Polkit stdio JSON-RPC helper

GUI OPTIONS:
    --snapshot-dir <DIR>      Open in read-only replay mode using fixture directory
    --data-dir <DIR>          Override SQLite/data directory
    --smartctl <PATH>         Override smartctl binary path
    --portable                Store settings & DB in ./data beside executable
    --minimized               Start hidden if a system tray watcher is available

CLI SUBCOMMANDS:
    status [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    perf   [--json]
    smart  <DISK_ID> [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    bench  <MOUNT_OR_LETTER> [--size-mib <N>] [--confirm] [--json] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    dev    <PATH> [--json]
    tier   <DISK_ID> <MOUNT_OR_LETTER> [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    report <OUT_HTML_OR_JSON> [--redact] [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() || has_flag(args, "--help") || has_flag(args, "-h") {
        print_help();
        return 0;
    }

    let json_mode = has_flag(args, "--json");
    let redact = has_flag(args, "--redact");
    let confirm = has_flag(args, "--confirm");
    let portable_flag = has_flag(args, "--portable");
    let snap = match find_flag_value(args, "--snapshot-dir") {
        Ok(s) => s.map(PathBuf::from),
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let explicit_data_dir = match find_flag_value(args, "--data-dir") {
        Ok(s) => s.map(PathBuf::from),
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let explicit_smartctl = match find_flag_value(args, "--smartctl") {
        Ok(s) => s.map(PathBuf::from),
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let size_mib: u64 = match find_flag_value(args, "--size-mib") {
        Ok(Some(v)) => match v.parse() {
            Ok(n) if matches!(n, 256 | 1024 | 4096) => n,
            Ok(_) => {
                eprintln!("--size-mib must be 256, 1024, or 4096");
                return 2;
            }
            Err(_) => {
                eprintln!("Invalid --size-mib value: {v}");
                return 2;
            }
        },
        Ok(None) => 256,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };

    let pos = positional_args(args);
    let Some(sub) = pos.first().map(String::as_str) else {
        print_help();
        return 2;
    };

    let mut code = 0;
    let mut temp_cleanup: Option<PathBuf> = None;

    match sub {
        "perf" => {
            let mut prev = Value::Null;
            match platform::performance(&mut prev, &std::sync::atomic::AtomicBool::new(false)) {
                Ok(v) => {
                    if json_mode {
                        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
                    } else {
                        for d in v["disks"].as_array().into_iter().flatten() {
                            println!(
                                "{}: read {:.1} MB/s · write {:.1} MB/s · IOPS {:.0} · queue {}",
                                d["device"].as_str().unwrap_or("—"),
                                d["read_mb_s"].as_f64().unwrap_or(0.0),
                                d["write_mb_s"].as_f64().unwrap_or(0.0),
                                d["iops"].as_f64().unwrap_or(0.0),
                                d["queue_depth"].as_u64().unwrap_or(0),
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("perf failed: {e}");
                    code = 1;
                }
            }
        }
        "dev" => {
            let target = pos.get(1).map(String::as_str).unwrap_or(".");
            let root = PathBuf::from(target);
            if !root.exists() {
                eprintln!("Path does not exist: {target}");
                code = 1;
            } else {
                let projs = dev_workspace::scan_directory_projects(&root);
                let total_bytes: u64 = projs.iter().map(|p| p.artifact_bytes).sum();
                let out = json!({
                    "root": target,
                    "projects": projs.len(),
                    "reclaimable_bytes": total_bytes,
                    "items": projs,
                });
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                } else {
                    println!(
                        "{}: {} project(s), {} reclaimable bytes",
                        target, out["projects"], out["reclaimable_bytes"]
                    );
                }
            }
        }
        "status" | "smart" | "report" | "tier" | "bench" => {
            let (core, cleanup) =
                match build_core(snap, explicit_data_dir, explicit_smartctl, portable_flag) {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                };
            temp_cleanup = cleanup;
            let state = core.state();

            match sub {
                "status" => {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&state).unwrap_or_default()
                        );
                    } else {
                        for d in state["disks"].as_array().into_iter().flatten() {
                            let pct = d["health"]["percent"]
                                .as_f64()
                                .map_or_else(|| "—".into(), |p| format!("{p:.0}%"));
                            let temp = d["metrics"]["temperature_c"]
                                .as_f64()
                                .map_or_else(|| "—".into(), |t| format!("{t:.0}°C"));
                            println!(
                                "[{}] {} ({}) · health {} · temp {} · dev {}",
                                d["id"].as_str().unwrap_or(""),
                                d["model"].as_str().unwrap_or(""),
                                d["type"].as_str().unwrap_or(""),
                                pct,
                                temp,
                                d["device"].as_str().unwrap_or(""),
                            );
                        }
                    }
                }
                "smart" => {
                    if let Some(id) = pos.get(1) {
                        let found = state["disks"].as_array().and_then(|arr| {
                            arr.iter().find(|d| {
                                d["id"].as_str() == Some(id.as_str())
                                    || d["device"].as_str() == Some(id.as_str())
                            })
                        });
                        match found {
                            Some(d) => {
                                if json_mode {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(d).unwrap_or_default()
                                    );
                                } else {
                                    println!(
                                        "{} ({})",
                                        d["model"].as_str().unwrap_or(""),
                                        d["device"].as_str().unwrap_or("")
                                    );
                                    for r in d["smart"].as_array().into_iter().flatten() {
                                        println!(
                                            "  {:>4} {:<32} raw={:<16} val={}",
                                            r["id"].as_str().unwrap_or(""),
                                            r["original"]
                                                .as_str()
                                                .or_else(|| r["name"].as_str())
                                                .unwrap_or(""),
                                            r["raw"].as_str().unwrap_or(""),
                                            r["value"]
                                        );
                                    }
                                }
                            }
                            None => {
                                eprintln!("Disk not found: {id}");
                                code = 1;
                            }
                        }
                    } else {
                        eprintln!("Usage: --cli smart <DISK_ID>");
                        code = 2;
                    }
                }
                "report" => {
                    if let Some(out_path) = pos.get(1) {
                        let content = if out_path.ends_with(".json") || json_mode {
                            let mut s = state.clone();
                            if redact {
                                report::redact_value(&mut s);
                            }
                            serde_json::to_string_pretty(&s).unwrap_or_default()
                        } else {
                            report::render_html_report("snapshot", &state, None, redact)
                        };
                        if let Err(e) = fs::write(out_path, content) {
                            eprintln!("Failed to write {out_path}: {e}");
                            code = 1;
                        } else {
                            println!("Report written to {out_path}");
                        }
                    } else {
                        eprintln!("Usage: --cli report <OUT_PATH.html|json> [--redact]");
                        code = 2;
                    }
                }
                "tier" => {
                    if let (Some(disk_id), Some(mount)) = (pos.get(1), pos.get(2)) {
                        match core.analyze_storage_tiering(disk_id, mount) {
                            Ok(v) => {
                                if json_mode {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&v).unwrap_or_default()
                                    );
                                } else {
                                    let summary = if core.is_en() {
                                        v["summary_en"]
                                            .as_str()
                                            .or_else(|| v["summary"].as_str())
                                            .or_else(|| v["summary_tr"].as_str())
                                    } else {
                                        v["summary_tr"]
                                            .as_str()
                                            .or_else(|| v["summary"].as_str())
                                            .or_else(|| v["summary_en"].as_str())
                                    }
                                    .unwrap_or("OK");
                                    println!("{summary}");
                                    println!("Reclaimable: {} bytes", v["total_reclaimable_bytes"]);
                                }
                            }
                            Err(e) => {
                                let _ = tiering::is_forbidden_path(std::path::Path::new(mount));
                                eprintln!("tier analysis failed: {e}");
                                code = 1;
                            }
                        }
                    } else {
                        eprintln!("Usage: --cli tier <DISK_ID> <MOUNT>");
                        code = 2;
                    }
                }
                "bench" => {
                    if let Some(mount) = pos.get(1) {
                        if !confirm {
                            eprintln!("Safety lock S1 active: pass --confirm to write temporary benchmark file on {mount}");
                            code = 2;
                        } else {
                            let disk_id = state["disks"]
                                .as_array()
                                .and_then(|ds| {
                                    ds.iter().find(|d| {
                                        d["volumes"].as_array().is_some_and(|vs| {
                                            vs.iter().any(|v| {
                                                v["letter"].as_str() == Some(mount.as_str())
                                            })
                                        })
                                    })
                                })
                                .and_then(|d| d["id"].as_str())
                                .unwrap_or("")
                                .to_owned();
                            if disk_id.is_empty() {
                                eprintln!("No disk owns mount {mount}");
                                code = 1;
                            } else {
                                let _unlock = EphemeralWriteUnlock::acquire(&core);
                                let conf = format!("benchmark:{disk_id}:{mount}");
                                match core.start_job(JobRequest {
                                    kind: "benchmark".into(),
                                    disk_id,
                                    letter: mount.clone(),
                                    options: crate::jobs::benchmark_options(
                                        "standard", "read", size_mib, 1,
                                    ),
                                    confirmation: conf,
                                }) {
                                    Ok(_) => loop {
                                        std::thread::sleep(std::time::Duration::from_millis(200));
                                        let j = core.state()["job"].clone();
                                        if !matches!(
                                            j["status"].as_str(),
                                            Some("preparing" | "running" | "cancelling")
                                        ) {
                                            println!(
                                                "{}",
                                                serde_json::to_string_pretty(&j)
                                                    .unwrap_or_default()
                                            );
                                            if j["status"].as_str() != Some("completed") {
                                                code = 1;
                                            }
                                            break;
                                        }
                                    },
                                    Err(e) => {
                                        eprintln!("bench failed: {e}");
                                        code = 1;
                                    }
                                }
                            }
                        }
                    } else {
                        eprintln!("Usage: --cli bench <MOUNT> [--size-mib <N>] [--confirm]");
                        code = 2;
                    }
                }
                _ => {}
            }
            core.shutdown();
        }
        other => {
            eprintln!("Unknown CLI subcommand: {other}");
            print_help();
            code = 2;
        }
    }

    if let Some(dir) = temp_cleanup {
        let _ = fs::remove_dir_all(dir);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vecs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn flag_parsing_supports_equals_syntax_and_rejects_missing_values() {
        let args_eq = vecs(&["status", "--snapshot-dir=/tmp/fix", "--json"]);
        assert_eq!(
            find_flag_value(&args_eq, "--snapshot-dir")
                .unwrap()
                .as_deref(),
            Some("/tmp/fix")
        );
        assert_eq!(positional_args(&args_eq), vec!["status"]);

        let args_space = vecs(&["bench", "/mnt/data", "--size-mib", "1024", "--confirm"]);
        assert_eq!(
            find_flag_value(&args_space, "--size-mib")
                .unwrap()
                .as_deref(),
            Some("1024")
        );
        assert_eq!(positional_args(&args_space), vec!["bench", "/mnt/data"]);

        let empty_eq = vecs(&["status", "--snapshot-dir="]);
        assert!(find_flag_value(&empty_eq, "--snapshot-dir").is_err());

        let dangling = vecs(&["status", "--snapshot-dir", "--json"]);
        assert!(find_flag_value(&dangling, "--snapshot-dir").is_err());

        let extra_space = vecs(&[
            "status",
            "--data-dir",
            "/tmp/data-out",
            "--smartctl",
            "/usr/sbin/smartctl",
            "--portable",
            "--json",
        ]);
        assert_eq!(
            find_flag_value(&extra_space, "--data-dir")
                .unwrap()
                .as_deref(),
            Some("/tmp/data-out")
        );
        assert_eq!(
            find_flag_value(&extra_space, "--smartctl")
                .unwrap()
                .as_deref(),
            Some("/usr/sbin/smartctl")
        );
        assert!(has_flag(&extra_space, "--portable"));
        assert_eq!(positional_args(&extra_space), vec!["status"]);

        let extra_eq = vecs(&[
            "bench",
            "/mnt/nvme",
            "--data-dir=/tmp/data-eq",
            "--smartctl=/bin/smartctl",
            "--confirm",
        ]);
        assert_eq!(
            find_flag_value(&extra_eq, "--data-dir").unwrap().as_deref(),
            Some("/tmp/data-eq")
        );
        assert_eq!(
            find_flag_value(&extra_eq, "--smartctl").unwrap().as_deref(),
            Some("/bin/smartctl")
        );
        assert_eq!(positional_args(&extra_eq), vec!["bench", "/mnt/nvme"]);
    }

    #[test]
    fn cli_benchmark_options_and_ephemeral_unlock_preserve_preferences() {
        let opts = crate::jobs::benchmark_options("standard", "read", 256, 1);
        crate::jobs::validate_options("benchmark", &opts).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let prefs_path = tmp.path().join("preferences.json");
        let original_prefs = r#"{"read_only_guard":true,"minimise_to_tray":true}"#;
        fs::write(&prefs_path, original_prefs).unwrap();

        let core = Core::new(Config {
            smartctl: PathBuf::from("smartctl"),
            data_dir: tmp.path().to_path_buf(),
            snapshot_dir: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")),
        })
        .unwrap();
        assert!(core.read_only_guard.load(Ordering::SeqCst));
        {
            let _unlock = EphemeralWriteUnlock::acquire(&core);
            assert!(!core.read_only_guard.load(Ordering::SeqCst));
        }
        assert!(core.read_only_guard.load(Ordering::SeqCst));
        assert_eq!(fs::read_to_string(&prefs_path).unwrap(), original_prefs);
        core.shutdown();

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let fixtures_str = fixtures.to_string_lossy().into_owned();
        let bench_args = vecs(&[
            "bench",
            "/",
            &format!("--snapshot-dir={fixtures_str}"),
            &format!("--data-dir={}", tmp.path().to_string_lossy()),
            "--confirm",
        ]);
        assert_ne!(run(&bench_args), 0);
        assert_eq!(fs::read_to_string(&prefs_path).unwrap(), original_prefs);
    }

    #[test]
    fn tier_replay_emits_both_summary_tr_and_summary_en() {
        let disk: crate::model::Disk = serde_json::from_value(json!({
            "id": "disk-0",
            "stable_identity": true,
            "device": "/dev/sda",
            "device_type": "ata",
            "model": "Demo SSD",
            "type": "SSD",
            "metrics": {},
            "health": { "status": "ok", "explanation": "ok" },
            "smart": [],
            "alerts": [],
            "capabilities": {},
            "nvme_eui64": [],
            "volumes": [{ "letter": "/", "size_bytes": 1000_u64, "free_bytes": 500_u64 }]
        }))
        .unwrap();
        let res = tiering::analyze_volume_replay(std::slice::from_ref(&disk), &disk, "/", &[]);
        assert!(res["summary_tr"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(res["summary_en"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn cli_fixture_replay_json_report_and_tempdir_cleanup_work() {
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let fixtures_str = fixtures.to_string_lossy().into_owned();
        let pid = std::process::id();

        let seq_before = REPLAY_DIR_SEQ.load(Ordering::Relaxed);
        let status_args = vecs(&[
            "status",
            &format!("--snapshot-dir={fixtures_str}"),
            "--json",
        ]);
        assert_eq!(run(&status_args), 0);

        let tmp = tempfile::tempdir().unwrap();
        let out_txt = tmp.path().join("state-out.txt");
        let report_args = vecs(&[
            "report",
            &out_txt.to_string_lossy(),
            "--json",
            "--redact",
            "--snapshot-dir",
            &fixtures_str,
        ]);
        assert_eq!(run(&report_args), 0);
        let written = fs::read_to_string(&out_txt).unwrap();
        let parsed: Value = serde_json::from_str(&written).unwrap();
        assert!(parsed["disks"].is_array());

        let missing_id_args = vecs(&["smart", "--snapshot-dir", &fixtures_str]);
        assert_eq!(run(&missing_id_args), 2);
        let seq_after = REPLAY_DIR_SEQ.load(Ordering::Relaxed);

        for seq in seq_before..seq_after {
            let leftover =
                std::env::temp_dir().join(format!("ssd-sentinel-cli-replay-{pid}-{seq}"));
            assert!(
                !leftover.exists(),
                "replay tempdir should be cleaned up: {}",
                leftover.display()
            );
        }
    }
}
