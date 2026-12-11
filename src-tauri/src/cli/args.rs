use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct CliCommon {
    pub snapshot_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub smartctl: Option<PathBuf>,
    pub portable: bool,
    pub json: bool,
}

pub(crate) fn find_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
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

pub(crate) fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub(super) fn positional_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if matches!(
            args[i].as_str(),
            "--snapshot-dir"
                | "--size-mib"
                | "--data-dir"
                | "--smartctl"
                | "--warn-temp"
                | "--crit-temp"
                | "--min-health"
                | "--interval"
                | "--webhook"
                | "--webhook-format"
                | "--telegram-chat-id"
                | "--cooldown"
                | "--bind"
                | "--path"
                | "--depth"
                | "--top"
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

pub(crate) fn parse_u64_flag(args: &[String], flag: &str, default: u64) -> Result<u64, String> {
    match find_flag_value(args, flag)? {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| format!("Invalid {flag} value: {raw}")),
        None => Ok(default),
    }
}

fn parse_f64_flag(args: &[String], flag: &str, default: f64) -> Result<f64, String> {
    match find_flag_value(args, flag)? {
        Some(raw) => {
            let val: f64 = raw
                .parse()
                .map_err(|_| format!("Invalid {flag} value: {raw}"))?;
            if !val.is_finite() {
                return Err(format!("Invalid {flag} value: {raw}"));
            }
            Ok(val)
        }
        None => Ok(default),
    }
}

pub(crate) fn parse_check_thresholds(args: &[String]) -> Result<(f64, f64, f64), String> {
    let warn_temp = parse_f64_flag(args, "--warn-temp", 55.0)?;
    if warn_temp <= 0.0 {
        return Err("--warn-temp must be > 0".into());
    }
    let crit_temp = parse_f64_flag(args, "--crit-temp", 65.0)?;
    if crit_temp < warn_temp {
        return Err("--crit-temp must be >= --warn-temp".into());
    }
    let min_health = parse_f64_flag(args, "--min-health", 50.0)?;
    if !(0.0..=100.0).contains(&min_health) {
        return Err("--min-health must be between 0 and 100".into());
    }
    Ok((warn_temp, crit_temp, min_health))
}

pub fn print_help() {
    println!(
        "SSD Sentinel {} — Storage Diagnostics, Benchmark, Surface Repair & Data Recovery

USAGE:
    ssd-sentinel [GUI_OPTIONS]
    ssd-sentinel --cli <SUBCOMMAND> [OPTIONS]
    ssd-sentinel-cli <SUBCOMMAND> [OPTIONS]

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
    status   [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    check    [--warn-temp <C>] [--crit-temp <C>] [--min-health <PCT>] [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
             Exit codes: 0=OK, 1=WARNING, 2=CRITICAL, 3=ERROR
    watch    [--interval <SEC>] [--warn-temp <C>] [--crit-temp <C>] [--min-health <PCT>]
             [--webhook <URL>] [--webhook-format generic|discord|slack|ntfy|gotify|telegram]
             [--telegram-chat-id <ID>] [--cooldown <SEC>] [--notify-recovery] [--once] [--json]
             [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    exporter [--bind <ADDR>] [--interval <SEC>] [--warn-temp <C>] [--crit-temp <C>]
             [--min-health <PCT>] [--once] [--snapshot-dir <DIR>] [--data-dir <DIR>]
             [--smartctl <PATH>] [--portable]
    space    [--path <DIR>] [--depth <N>] [--top <N>] [--same-fs] [--json]
    perf     [--json]
    smart    <DISK_ID> [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    bench    <MOUNT_OR_LETTER> [--size-mib <N>] [--confirm] [--json] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    dev      <PATH> [--json]
    tier     <DISK_ID> <MOUNT_OR_LETTER> [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]
    report   <OUT_HTML_OR_JSON> [--redact] [--json] [--snapshot-dir <DIR>] [--data-dir <DIR>] [--smartctl <PATH>] [--portable]",
        env!("CARGO_PKG_VERSION")
    );
}
