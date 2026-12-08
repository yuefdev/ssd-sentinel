use crate::{
    cli::{self, CliCommon},
    core::Core,
    monitor,
};
use serde_json::{json, Value};
use std::{
    fmt::Write as _,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Escapes Prometheus label values according to the Prometheus text exposition specification
/// (`\` -> `\\`, `"` -> `\"`, newline -> `\n`, carriage return -> `\r`).
pub fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_labels(pairs: &[(&str, &str)]) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{k}=\"{}\"", escape_label_value(v));
    }
    out.push('}');
    out
}

fn json_num(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Debug)]
pub struct ExporterSnapshot {
    pub metrics_text: String,
    pub healthz_json: String,
    pub drives_count: usize,
    pub stale: bool,
    pub last_refresh_unix: u64,
}

#[derive(Clone, Debug)]
pub struct ExporterConfig {
    pub bind: SocketAddr,
    pub interval_secs: u64,
    pub warn_temp: f64,
    pub crit_temp: f64,
    pub min_health: f64,
    pub once: bool,
}

pub fn parse_exporter_config(args: &[String]) -> Result<ExporterConfig, String> {
    let bind_raw = cli::find_flag_value(args, "--bind")?.unwrap_or_else(|| "127.0.0.1:9477".into());
    let bind: SocketAddr = bind_raw
        .parse()
        .map_err(|_| format!("Invalid --bind socket address '{bind_raw}' (expected IP:PORT)"))?;
    let interval_secs = cli::parse_u64_flag(args, "--interval", 30)?;
    if interval_secs == 0 {
        return Err("--interval must be >= 1 second".into());
    }
    let (warn_temp, crit_temp, min_health) = cli::parse_check_thresholds(args)?;
    let once = cli::has_flag(args, "--once");

    Ok(ExporterConfig {
        bind,
        interval_secs,
        warn_temp,
        crit_temp,
        min_health,
        once,
    })
}

pub fn render_prometheus_metrics(
    state: &Value,
    warn_temp: f64,
    crit_temp: f64,
    min_health: f64,
    scrape_duration_secs: f64,
    last_refresh_unix: u64,
) -> ExporterSnapshot {
    let stale = state["stale"].as_bool().unwrap_or(false);
    let disks = state["disks"].as_array().cloned().unwrap_or_default();
    let (overall_code, check_report) =
        cli::evaluate_health_check(state, warn_temp, crit_temp, min_health);
    let check_drives = check_report["drives"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let up = i32::from(!stale && !disks.is_empty());

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_up 1 if SSD Sentinel telemetry is fresh and at least one drive was read."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_up gauge");
    let _ = writeln!(out, "ssd_sentinel_up {up}");

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_stale 1 if the latest telemetry collection reported stale data."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_stale gauge");
    let _ = writeln!(out, "ssd_sentinel_stale {}", i32::from(stale));

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_drives_total Number of detected physical storage drives."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_drives_total gauge");
    let _ = writeln!(out, "ssd_sentinel_drives_total {}", disks.len());

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_last_refresh_timestamp_seconds Unix epoch timestamp of last telemetry refresh."
    );
    let _ = writeln!(
        out,
        "# TYPE ssd_sentinel_last_refresh_timestamp_seconds gauge"
    );
    let _ = writeln!(
        out,
        "ssd_sentinel_last_refresh_timestamp_seconds {last_refresh_unix}"
    );

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_scrape_duration_seconds Duration in seconds of the latest telemetry collection."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_scrape_duration_seconds gauge");
    let _ = writeln!(
        out,
        "ssd_sentinel_scrape_duration_seconds {scrape_duration_secs:.6}"
    );

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_warning_temp_threshold_celsius Configured warning temperature threshold in Celsius."
    );
    let _ = writeln!(
        out,
        "# TYPE ssd_sentinel_warning_temp_threshold_celsius gauge"
    );
    let _ = writeln!(
        out,
        "ssd_sentinel_warning_temp_threshold_celsius {warn_temp}"
    );

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_critical_temp_threshold_celsius Configured critical temperature threshold in Celsius."
    );
    let _ = writeln!(
        out,
        "# TYPE ssd_sentinel_critical_temp_threshold_celsius gauge"
    );
    let _ = writeln!(
        out,
        "ssd_sentinel_critical_temp_threshold_celsius {crit_temp}"
    );

    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_min_health_threshold_percent Configured minimum health warning threshold percentage."
    );
    let _ = writeln!(
        out,
        "# TYPE ssd_sentinel_min_health_threshold_percent gauge"
    );
    let _ = writeln!(
        out,
        "ssd_sentinel_min_health_threshold_percent {min_health}"
    );

    struct DriveLabels {
        labels: String,
    }
    let drive_labels: Vec<DriveLabels> = disks
        .iter()
        .map(|d| {
            let id = d["id"].as_str().unwrap_or("");
            let device = d["device"].as_str().unwrap_or("");
            let model = d["model"].as_str().unwrap_or("Unknown");
            let kind = d["type"].as_str().unwrap_or("Unknown");
            DriveLabels {
                labels: format_labels(&[
                    ("id", id),
                    ("device", device),
                    ("model", model),
                    ("type", kind),
                ]),
            }
        })
        .collect();

    if !disks.is_empty() {
        let _ = writeln!(
            out,
            "# HELP ssd_sentinel_drive_check_severity Threshold check severity per drive (0=ok, 1=warning, 2=critical)."
        );
        let _ = writeln!(out, "# TYPE ssd_sentinel_drive_check_severity gauge");
        for (idx, dl) in drive_labels.iter().enumerate() {
            let sev = check_drives
                .get(idx)
                .and_then(|c| c["status"].as_str())
                .map_or(0, |s| match s {
                    "critical" | "failing" => 2,
                    "warning" => 1,
                    _ => 0,
                });
            let _ = writeln!(out, "ssd_sentinel_drive_check_severity{} {sev}", dl.labels);
        }

        let _ = writeln!(
            out,
            "# HELP ssd_sentinel_drive_read_incomplete 1 if SMART telemetry for the drive was incomplete."
        );
        let _ = writeln!(out, "# TYPE ssd_sentinel_drive_read_incomplete gauge");
        for (d, dl) in disks.iter().zip(&drive_labels) {
            let inc = i32::from(d["read_incomplete"].as_bool().unwrap_or(false));
            let _ = writeln!(out, "ssd_sentinel_drive_read_incomplete{} {inc}", dl.labels);
        }
    }

    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_health_percent",
        "gauge",
        "Estimated remaining drive health/endurance percentage (0-100).",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["health"]["percent"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_temperature_celsius",
        "gauge",
        "Current drive temperature in degrees Celsius.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["temperature_c"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_capacity_bytes",
        "gauge",
        "Reported physical drive capacity in bytes.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["capacity_bytes"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_power_on_hours",
        "gauge",
        "Cumulative drive power-on hours.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["power_on_hours"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_power_cycles_total",
        "counter",
        "Cumulative drive power cycle count.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["power_cycles"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_written_bytes_total",
        "counter",
        "Cumulative host bytes written reported by SMART.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["written_bytes"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_read_bytes_total",
        "counter",
        "Cumulative host bytes read reported by SMART.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["read_bytes"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_percentage_used",
        "gauge",
        "NVMe SMART percentage_used endurance counter.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["percentage_used"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_media_errors_total",
        "counter",
        "Cumulative NVMe media and data integrity errors.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["media_errors"]),
    );
    emit_optional_family(
        &mut out,
        "ssd_sentinel_drive_unsafe_shutdowns_total",
        "counter",
        "Cumulative unsafe shutdown count.",
        &disks,
        &drive_labels
            .iter()
            .map(|d| d.labels.as_str())
            .collect::<Vec<_>>(),
        |d| json_num(&d["metrics"]["unsafe_shutdowns"]),
    );

    let healthz_json = serde_json::to_string(&json!({
        "status": if stale { "degraded" } else { "ok" },
        "check_status": check_report["status"],
        "check_exit_code": overall_code,
        "stale": stale,
        "drives": disks.len(),
        "last_refresh_unix": last_refresh_unix,
    }))
    .unwrap_or_else(|_| "{\"status\":\"ok\"}".into());

    ExporterSnapshot {
        metrics_text: out,
        healthz_json,
        drives_count: disks.len(),
        stale,
        last_refresh_unix,
    }
}

fn emit_optional_family<F>(
    out: &mut String,
    name: &str,
    metric_type: &str,
    help: &str,
    disks: &[Value],
    labels: &[&str],
    extract: F,
) where
    F: Fn(&Value) -> Option<f64>,
{
    let mut lines = Vec::new();
    for (d, lbl) in disks.iter().zip(labels) {
        if let Some(val) = extract(d) {
            lines.push(format!("{name}{lbl} {val}"));
        }
    }
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {metric_type}");
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
}

fn handle_http_connection(mut stream: TcpStream, snapshot: &Arc<RwLock<ExporterSnapshot>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }

    // Drain incoming headers bounded to avoid unread resets while capping total bytes.
    let mut total_hdr_bytes = request_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total_hdr_bytes = total_hdr_bytes.saturating_add(n);
                if line == "\r\n" || line == "\n" || total_hdr_bytes > 16 * 1024 {
                    break;
                }
            }
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("/");

    if method.is_empty() || raw_target.is_empty() {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"bad request\n",
            false,
        );
        return;
    }
    if !matches!(method, "GET" | "HEAD") {
        let _ = write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
            false,
        );
        return;
    }

    let head_only = method == "HEAD";
    let snap = match snapshot.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };

    match path {
        "/metrics" => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                snap.metrics_text.as_bytes(),
                head_only,
            );
        }
        "/healthz" => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                snap.healthz_json.as_bytes(),
                head_only,
            );
        }
        "/" => {
            let body = "<html><body><h1>SSD Sentinel Exporter</h1><ul><li><a href=\"/metrics\">/metrics</a></li><li><a href=\"/healthz\">/healthz</a></li></ul></body></html>\n";
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                body.as_bytes(),
                head_only,
            );
        }
        _ => {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
            );
        }
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !head_only && !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

pub struct ExporterServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    refresh_handle: Option<JoinHandle<()>>,
    accept_handle: Option<JoinHandle<()>>,
}

impl ExporterServer {
    pub fn start(
        core: Arc<Core>,
        cfg: ExporterConfig,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let initial_t0 = Instant::now();
        let initial_state = core.state();
        let initial_snap = render_prometheus_metrics(
            &initial_state,
            cfg.warn_temp,
            cfg.crit_temp,
            cfg.min_health,
            initial_t0.elapsed().as_secs_f64(),
            unix_now_secs(),
        );
        let shared = Arc::new(RwLock::new(initial_snap));

        let listener = TcpListener::bind(cfg.bind)
            .map_err(|e| format!("Failed to bind exporter on {}: {e}", cfg.bind))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed to configure nonblocking listener: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read bound socket address: {e}"))?;

        let refresh_stop = Arc::clone(&stop);
        let refresh_shared = Arc::clone(&shared);
        let refresh_core = Arc::clone(&core);
        let refresh_cfg = cfg.clone();
        let refresh_handle = thread::spawn(move || {
            while !refresh_stop.load(Ordering::Relaxed) {
                monitor::sleep_interruptible(
                    Duration::from_secs(refresh_cfg.interval_secs),
                    &refresh_stop,
                );
                if refresh_stop.load(Ordering::Relaxed) {
                    break;
                }
                let t0 = Instant::now();
                let _ = refresh_core.refresh_now();
                let state = refresh_core.state();
                let next_snap = render_prometheus_metrics(
                    &state,
                    refresh_cfg.warn_temp,
                    refresh_cfg.crit_temp,
                    refresh_cfg.min_health,
                    t0.elapsed().as_secs_f64(),
                    unix_now_secs(),
                );
                if let Ok(mut guard) = refresh_shared.write() {
                    *guard = next_snap;
                }
            }
        });

        let accept_stop = Arc::clone(&stop);
        let accept_shared = Arc::clone(&shared);
        let accept_handle = thread::spawn(move || {
            while !accept_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let snap_ref = Arc::clone(&accept_shared);
                        thread::spawn(move || handle_http_connection(stream, &snap_ref));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => {
                        if accept_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });

        Ok(Self {
            addr: bound_addr,
            stop,
            refresh_handle: Some(refresh_handle),
            accept_handle: Some(accept_handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.refresh_handle.take() {
            let _ = h.join();
        }
    }
}

pub fn run_exporter(common: &CliCommon, args: &[String]) -> i32 {
    let cfg = match parse_exporter_config(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };

    let t0 = Instant::now();
    let (core, cleanup) = match cli::build_core(
        common.snapshot_dir.clone(),
        common.data_dir.clone(),
        common.smartctl.clone(),
        common.portable,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("exporter init failed: {e}");
            return 1;
        }
    };

    if cfg.once {
        let state = core.state();
        let snap = render_prometheus_metrics(
            &state,
            cfg.warn_temp,
            cfg.crit_temp,
            cfg.min_health,
            t0.elapsed().as_secs_f64(),
            unix_now_secs(),
        );
        print!("{}", snap.metrics_text);
        core.shutdown();
        drop(core);
        drop(cleanup);
        return 0;
    }

    let global_stop = monitor::install_shutdown_handler();
    let stop = Arc::new(AtomicBool::new(false));
    let server = match ExporterServer::start(Arc::clone(&core), cfg.clone(), Arc::clone(&stop)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            core.shutdown();
            drop(core);
            drop(cleanup);
            return 1;
        }
    };

    eprintln!(
        "SSD Sentinel Prometheus exporter listening on http://{}/metrics (interval={}s)",
        server.local_addr(),
        cfg.interval_secs
    );

    while !global_stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(150));
    }
    server.shutdown();
    core.shutdown();
    drop(core);
    drop(cleanup);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Config, Core};
    use std::path::PathBuf;

    fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut stream, &mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
    }

    #[test]
    fn prometheus_label_escaping_handles_backslashes_quotes_and_newlines() {
        let escaped = escape_label_value("ACME \"Pro\" \\ Drive\nLine2\r\n");
        assert_eq!(escaped, "ACME \\\"Pro\\\" \\\\ Drive\\nLine2\\r\\n");
    }

    #[test]
    fn prometheus_rendering_escapes_labels_and_parses_string_byte_counters() {
        let state = json!({
            "stale": false,
            "disks": [{
                "id": "disk\\01",
                "device": "/dev/nvme0n1",
                "model": "Fast \"NVMe\"\nGen4",
                "type": "NVMe SSD",
                "read_incomplete": false,
                "health": { "status": "ok", "percent": 97 },
                "metrics": {
                    "temperature_c": 42,
                    "capacity_bytes": 1000204886016_u64,
                    "power_on_hours": 1234,
                    "power_cycles": 55,
                    "written_bytes": "512000000000",
                    "read_bytes": "256000000000",
                    "percentage_used": 3,
                    "media_errors": 0,
                    "unsafe_shutdowns": 2
                }
            }]
        });
        let snap = render_prometheus_metrics(&state, 55.0, 65.0, 50.0, 0.125, 1792553925);
        assert!(snap.metrics_text.contains("# HELP ssd_sentinel_up "));
        assert!(snap.metrics_text.contains("# TYPE ssd_sentinel_up gauge"));
        assert!(snap.metrics_text.contains("ssd_sentinel_up 1\n"));
        assert!(snap.metrics_text.contains(
            r#"id="disk\\01",device="/dev/nvme0n1",model="Fast \"NVMe\"\nGen4",type="NVMe SSD""#
        ));
        assert!(snap
            .metrics_text
            .contains("ssd_sentinel_drive_written_bytes_total{"));
        assert!(snap.metrics_text.contains(" 512000000000\n"));
        assert!(snap
            .metrics_text
            .contains("ssd_sentinel_drive_temperature_celsius{"));
        assert!(snap.metrics_text.contains(" 42\n"));
    }

    #[test]
    fn exporter_http_server_serves_metrics_healthz_and_404_over_loopback() {
        let tmp = tempfile::tempdir().unwrap();
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let core = Arc::new(
            Core::new(Config {
                smartctl: PathBuf::from("smartctl"),
                data_dir: tmp.path().to_path_buf(),
                snapshot_dir: Some(fixtures),
            })
            .unwrap(),
        );
        let _ = core.refresh_now();

        let cfg = ExporterConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            interval_secs: 60,
            warn_temp: 55.0,
            crit_temp: 65.0,
            min_health: 50.0,
            once: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let server = ExporterServer::start(Arc::clone(&core), cfg, Arc::clone(&stop)).unwrap();
        let addr = server.local_addr();

        let (m_head, m_body) = http_get(addr, "/metrics");
        assert!(m_head.starts_with("HTTP/1.1 200 OK"));
        assert!(m_head.contains("text/plain; version=0.0.4"));
        assert!(m_body.contains("ssd_sentinel_up 1"));
        assert!(m_body.contains("ssd_sentinel_drives_total 3"));
        assert!(m_body.contains("ssd_sentinel_drive_temperature_celsius{"));

        let (h_head, h_body) = http_get(addr, "/healthz");
        assert!(h_head.starts_with("HTTP/1.1 200 OK"));
        let h_json: Value = serde_json::from_str(&h_body).unwrap();
        assert_eq!(h_json["status"], "ok");
        assert_eq!(h_json["drives"], 3);
        assert_eq!(h_json["stale"], false);

        let (nf_head, _) = http_get(addr, "/unknown");
        assert!(nf_head.starts_with("HTTP/1.1 404 Not Found"));

        server.shutdown();
        core.shutdown();
    }

    #[test]
    fn run_exporter_once_cli_and_invalid_flags_return_expected_exit_codes() {
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tmp_data = tempfile::tempdir().unwrap();
        let once_args: Vec<String> = [
            "exporter",
            &format!("--snapshot-dir={}", fixtures.to_string_lossy()),
            &format!("--data-dir={}", tmp_data.path().to_string_lossy()),
            "--once",
            "--interval",
            "15",
            "--bind",
            "127.0.0.1:9477",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(cli::run(&once_args), 0);

        for bad in [
            vec!["exporter", "--bind=not-an-ip"],
            vec!["exporter", "--interval=0"],
            vec!["exporter", "--warn-temp=60", "--crit-temp=50"],
        ] {
            let owned: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(cli::run(&owned), 2, "expected exit 2 for {bad:?}");
        }
    }
}
