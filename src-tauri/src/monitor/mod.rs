use crate::cli::{self, CliCommon};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

static SHUTDOWN_STOP: AtomicBool = AtomicBool::new(false);
static HANDLERS_INSTALLED: OnceLock<()> = OnceLock::new();

/// Installs OS interrupt/termination handlers once per process and resets the stop flag.
/// Safe to call from CLI entrypoints; returns the global shutdown atomic reference.
pub fn install_shutdown_handler() -> &'static AtomicBool {
    SHUTDOWN_STOP.store(false, Ordering::SeqCst);
    HANDLERS_INSTALLED.get_or_init(|| {
        #[cfg(target_os = "linux")]
        unsafe {
            extern "C" fn handle_sig(_sig: libc::c_int) {
                SHUTDOWN_STOP.store(true, Ordering::SeqCst);
            }
            let handler = handle_sig as *const () as libc::sighandler_t;
            libc::signal(libc::SIGINT, handler);
            libc::signal(libc::SIGTERM, handler);
        }
        #[cfg(windows)]
        unsafe {
            unsafe extern "system" fn console_ctrl_handler(
                ctrl_type: u32,
            ) -> windows_sys::core::BOOL {
                use windows_sys::Win32::System::Console::{
                    CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
                };
                if matches!(
                    ctrl_type,
                    CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
                ) {
                    SHUTDOWN_STOP.store(true, Ordering::SeqCst);
                    return 1;
                }
                0
            }
            let _ = windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                Some(console_ctrl_handler),
                1,
            );
        }
    });
    &SHUTDOWN_STOP
}

/// Sleeps up to `total`, waking promptly when `stop` becomes `true`.
pub fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let slice = Duration::from_millis(200);
    let start = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let elapsed = start.elapsed();
        if elapsed >= total {
            break;
        }
        std::thread::sleep((total - elapsed).min(slice));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebhookFormat {
    Generic,
    Discord,
    Slack,
    Ntfy,
    Gotify,
    Telegram,
}

impl WebhookFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "generic" => Ok(Self::Generic),
            "discord" => Ok(Self::Discord),
            "slack" => Ok(Self::Slack),
            "ntfy" => Ok(Self::Ntfy),
            "gotify" => Ok(Self::Gotify),
            "telegram" => Ok(Self::Telegram),
            other => Err(format!(
                "Unsupported --webhook-format '{other}' (expected generic, discord, slack, ntfy, gotify, or telegram)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Ntfy => "ntfy",
            Self::Gotify => "gotify",
            Self::Telegram => "telegram",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedWebhookUrl {
    pub raw: String,
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedWebhookUrl {
    pub fn is_loopback(&self) -> bool {
        let bare = self.host.trim_matches(['[', ']']);
        bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
    }

    pub fn ntfy_topic(&self) -> String {
        let path_only = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
            .trim_matches('/');
        path_only
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("ssd-sentinel")
            .to_owned()
    }
}

/// Strictly validates webhook URLs, permitting only `http://` and `https://` targets.
pub fn validate_webhook_url(raw: &str) -> Result<ParsedWebhookUrl, String> {
    if raw.is_empty() {
        return Err("Webhook URL cannot be empty".into());
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Webhook URL must not contain whitespace or control characters".into());
    }

    let (is_https, rest) = if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
        (true, &raw[8..])
    } else if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        (false, &raw[7..])
    } else {
        return Err("Webhook URL must start with http:// or https://".into());
    };

    let (authority, path_raw) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("Webhook URL is missing a host".into());
    }
    if authority.contains('@') {
        return Err("Webhook URL must not include embedded user credentials".into());
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| "Webhook URL has an unclosed IPv6 host bracket".to_owned())?;
        let host_part = &authority[..=close];
        if host_part.len() <= 2 {
            return Err("Webhook URL has an empty IPv6 host".into());
        }
        let trailing = &authority[close + 1..];
        let port = if trailing.is_empty() {
            if is_https {
                443
            } else {
                80
            }
        } else if let Some(port_str) = trailing.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("Invalid port suffix in webhook URL".into());
        };
        (host_part.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 hosts in webhook URL must be enclosed in [...]".into());
        }
        if h.is_empty() {
            return Err("Webhook URL is missing a host".into());
        }
        (h.to_owned(), parse_port(p)?)
    } else {
        let default_port = if is_https { 443 } else { 80 };
        (authority.to_owned(), default_port)
    };

    let without_frag = path_raw.split('#').next().unwrap_or("/");
    let path_and_query = if without_frag.is_empty() {
        "/".to_owned()
    } else if without_frag.starts_with('?') {
        format!("/{without_frag}")
    } else {
        without_frag.to_owned()
    };

    let canonical_scheme = if is_https { "https" } else { "http" };
    let default_port = if is_https { 443 } else { 80 };
    let port_suffix = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };

    Ok(ParsedWebhookUrl {
        raw: format!("{canonical_scheme}://{host}{port_suffix}{path_and_query}"),
        is_https,
        host,
        port,
        path_and_query,
    })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() {
        return Err("Webhook URL port cannot be empty".into());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("Invalid webhook port '{raw}'"))?;
    if port == 0 {
        return Err("Webhook URL port must be between 1 and 65535".into());
    }
    Ok(port)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    Ok = 0,
    Warning = 1,
    Critical = 2,
}

impl Severity {
    pub fn from_status_str(status: &str) -> Self {
        match status {
            "critical" | "failing" => Self::Critical,
            "warning" => Self::Warning,
            _ => Self::Ok,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DriveAlertSummary {
    pub key: String,
    pub id: String,
    pub model: String,
    pub device: String,
    pub kind: String,
    pub severity: Severity,
    pub health_percent: Option<f64>,
    pub temperature_c: Option<f64>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationKind {
    Alert,
    Recovery,
}

impl NotificationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Recovery => "recovery",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct WatchNotification {
    pub kind: NotificationKind,
    pub severity: Severity,
    pub summary: String,
    pub drives: Vec<DriveAlertSummary>,
}

#[derive(Clone, Debug)]
struct DriveAlertRecord {
    active: Severity,
    last_alerted: Option<Severity>,
    last_alert_at: Option<Instant>,
}

impl Default for DriveAlertRecord {
    fn default() -> Self {
        Self {
            active: Severity::Ok,
            last_alerted: None,
            last_alert_at: None,
        }
    }
}

/// Stateful per-drive transition + cooldown deduplicator so steady unhealthy polls do not spam
/// webhooks while escalations notify immediately and recoveries emit cleanly when requested.
#[derive(Debug)]
pub struct AlertTracker {
    cooldown: Duration,
    notify_recovery: bool,
    records: HashMap<String, DriveAlertRecord>,
}

impl AlertTracker {
    pub fn new(cooldown: Duration, notify_recovery: bool) -> Self {
        Self {
            cooldown,
            notify_recovery,
            records: HashMap::new(),
        }
    }

    pub fn evaluate(&mut self, report: &Value, now: Instant) -> Vec<WatchNotification> {
        let stale = report["stale"].as_bool().unwrap_or(false);
        let drives = report["drives"].as_array().cloned().unwrap_or_default();

        let mut snapshots = Vec::new();
        if stale || drives.is_empty() {
            snapshots.push(DriveAlertSummary {
                key: "__sentinel__".into(),
                id: "__sentinel__".into(),
                model: "SSD Sentinel".into(),
                device: "all".into(),
                kind: "system".into(),
                severity: Severity::Critical,
                health_percent: None,
                temperature_c: None,
                reasons: vec![if stale {
                    "telemetry_stale".into()
                } else {
                    "no_drives_detected".into()
                }],
            });
            for (key, rec) in &mut self.records {
                if key != "__sentinel__" {
                    rec.active = Severity::Ok;
                }
            }
        } else {
            snapshots.push(DriveAlertSummary {
                key: "__sentinel__".into(),
                id: "__sentinel__".into(),
                model: "SSD Sentinel".into(),
                device: "all".into(),
                kind: "system".into(),
                severity: Severity::Ok,
                health_percent: None,
                temperature_c: None,
                reasons: Vec::new(),
            });
            for (idx, d) in drives.iter().enumerate() {
                let id = d["id"].as_str().unwrap_or("").to_owned();
                let device = d["device"].as_str().unwrap_or("").to_owned();
                let key = if !id.is_empty() {
                    id.clone()
                } else if !device.is_empty() {
                    device.clone()
                } else {
                    format!("drive-{idx}")
                };
                let severity = Severity::from_status_str(d["status"].as_str().unwrap_or("ok"));
                let reasons = d["reasons"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                snapshots.push(DriveAlertSummary {
                    key,
                    id,
                    model: d["model"].as_str().unwrap_or("Unknown").to_owned(),
                    device,
                    kind: d["type"].as_str().unwrap_or("Unknown").to_owned(),
                    severity,
                    health_percent: d["health_percent"].as_f64(),
                    temperature_c: d["temperature_c"].as_f64(),
                    reasons,
                });
            }
        }

        let mut alerted = Vec::new();
        let mut recovered = Vec::new();

        for item in snapshots {
            let rec = self.records.entry(item.key.clone()).or_default();
            match item.severity {
                Severity::Warning | Severity::Critical => {
                    let is_escalation = item.severity > rec.active && rec.active != Severity::Ok;
                    let cooldown_elapsed = rec
                        .last_alert_at
                        .is_none_or(|t| now.duration_since(t) >= self.cooldown);
                    let higher_than_last_sent =
                        rec.last_alerted.is_some_and(|prev| item.severity > prev);

                    let should_send = if is_escalation {
                        true
                    } else if rec.active == Severity::Ok {
                        self.cooldown.is_zero() || cooldown_elapsed || higher_than_last_sent
                    } else {
                        !self.cooldown.is_zero() && cooldown_elapsed
                    };

                    rec.active = item.severity;
                    if should_send {
                        rec.last_alerted = Some(item.severity);
                        rec.last_alert_at = Some(now);
                        alerted.push(item);
                    }
                }
                Severity::Ok => {
                    if rec.active != Severity::Ok {
                        rec.active = Severity::Ok;
                        if self.notify_recovery {
                            recovered.push(item);
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        if !alerted.is_empty() {
            let max_sev = alerted
                .iter()
                .map(|d| d.severity)
                .max()
                .unwrap_or(Severity::Warning);
            let details: Vec<String> = alerted.iter().map(format_drive_line).collect();
            out.push(WatchNotification {
                kind: NotificationKind::Alert,
                severity: max_sev,
                summary: format!(
                    "SSD Sentinel [{}]: {}",
                    max_sev.as_str().to_uppercase(),
                    details.join(" | ")
                ),
                drives: alerted,
            });
        }
        if !recovered.is_empty() {
            let details: Vec<String> = recovered.iter().map(format_drive_line).collect();
            out.push(WatchNotification {
                kind: NotificationKind::Recovery,
                severity: Severity::Ok,
                summary: format!("SSD Sentinel [RECOVERED]: {}", details.join(" | ")),
                drives: recovered,
            });
        }
        out
    }
}

fn format_drive_line(d: &DriveAlertSummary) -> String {
    let label = if d.device.is_empty() {
        d.model.as_str()
    } else {
        d.device.as_str()
    };
    let pct = d
        .health_percent
        .map_or_else(|| "—".into(), |p| format!("{p:.0}%"));
    let temp = d
        .temperature_c
        .map_or_else(|| "—".into(), |t| format!("{t:.0}C"));
    if d.reasons.is_empty() {
        format!("{label} ({}, {pct}, {temp})", d.model)
    } else {
        format!(
            "{label} ({}, {pct}, {temp}: {})",
            d.model,
            d.reasons.join(", ")
        )
    }
}

fn host_name() -> String {
    if let Ok(h) = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .map(|s| s.trim().to_owned())
    {
        if !h.is_empty() {
            return h;
        }
    }
    #[cfg(unix)]
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "localhost".into()
}

pub fn build_webhook_payload(
    format: WebhookFormat,
    notification: &WatchNotification,
    url: &ParsedWebhookUrl,
    telegram_chat_id: Option<&str>,
) -> Result<Value, String> {
    let host = host_name();
    let ts = chrono::Utc::now().to_rfc3339();
    let title = match notification.kind {
        NotificationKind::Alert => format!(
            "SSD Sentinel [{}] on {}",
            notification.severity.as_str().to_uppercase(),
            host
        ),
        NotificationKind::Recovery => format!("SSD Sentinel [RECOVERED] on {host}"),
    };
    let drive_lines: Vec<String> = notification.drives.iter().map(format_drive_line).collect();
    let body_text = if drive_lines.is_empty() {
        notification.summary.clone()
    } else {
        format!("{title}\n{}", drive_lines.join("\n"))
    };

    match format {
        WebhookFormat::Generic => {
            let drives_json: Vec<Value> = notification
                .drives
                .iter()
                .map(|d| {
                    json!({
                        "id": d.id,
                        "model": d.model,
                        "device": d.device,
                        "type": d.kind,
                        "status": d.severity.as_str(),
                        "health_percent": d.health_percent,
                        "temperature_c": d.temperature_c,
                        "reasons": d.reasons,
                    })
                })
                .collect();
            Ok(json!({
                "source": "ssd-sentinel",
                "version": env!("CARGO_PKG_VERSION"),
                "event": notification.kind.as_str(),
                "severity": notification.severity.as_str(),
                "hostname": host,
                "timestamp": ts,
                "summary": notification.summary,
                "drives": drives_json,
            }))
        }
        WebhookFormat::Discord => {
            let color = match (notification.kind, notification.severity) {
                (NotificationKind::Recovery, _) | (_, Severity::Ok) => 0x10B981_u64,
                (_, Severity::Warning) => 0xE6A23C_u64,
                (_, Severity::Critical) => 0xE04F5F_u64,
            };
            let fields: Vec<Value> = notification
                .drives
                .iter()
                .map(|d| {
                    let name = if d.device.is_empty() {
                        d.model.clone()
                    } else {
                        format!("{} ({})", d.device, d.model)
                    };
                    let pct = d
                        .health_percent
                        .map_or_else(|| "—".into(), |p| format!("{p:.0}%"));
                    let temp = d
                        .temperature_c
                        .map_or_else(|| "—".into(), |t| format!("{t:.0}°C"));
                    let reasons = if d.reasons.is_empty() {
                        "recovered".into()
                    } else {
                        d.reasons.join("; ")
                    };
                    json!({
                        "name": name,
                        "value": format!("Status: {} | Health: {pct} | Temp: {temp}\n{reasons}", d.severity.as_str()),
                        "inline": false,
                    })
                })
                .collect();
            Ok(json!({
                "content": notification.summary,
                "embeds": [{
                    "title": title,
                    "description": notification.summary,
                    "color": color,
                    "timestamp": ts,
                    "fields": fields,
                }],
            }))
        }
        WebhookFormat::Slack => {
            let color = match (notification.kind, notification.severity) {
                (NotificationKind::Recovery, _) | (_, Severity::Ok) => "#10b981",
                (_, Severity::Warning) => "#e6a23c",
                (_, Severity::Critical) => "#e04f5f",
            };
            Ok(json!({
                "text": notification.summary,
                "attachments": [{
                    "color": color,
                    "title": title,
                    "text": drive_lines.join("\n"),
                    "footer": format!("SSD Sentinel {}", env!("CARGO_PKG_VERSION")),
                }],
            }))
        }
        WebhookFormat::Ntfy => {
            let priority = match (notification.kind, notification.severity) {
                (NotificationKind::Recovery, _) | (_, Severity::Ok) => 3,
                (_, Severity::Warning) => 4,
                (_, Severity::Critical) => 5,
            };
            let tag = match (notification.kind, notification.severity) {
                (NotificationKind::Recovery, _) | (_, Severity::Ok) => "white_check_mark",
                (_, Severity::Warning) => "warning",
                (_, Severity::Critical) => "rotating_light",
            };
            Ok(json!({
                "topic": url.ntfy_topic(),
                "title": title,
                "message": drive_lines.join("\n"),
                "priority": priority,
                "tags": [tag, "ssd-sentinel"],
            }))
        }
        WebhookFormat::Gotify => {
            let priority = match (notification.kind, notification.severity) {
                (NotificationKind::Recovery, _) | (_, Severity::Ok) => 2,
                (_, Severity::Warning) => 5,
                (_, Severity::Critical) => 8,
            };
            Ok(json!({
                "title": title,
                "message": body_text,
                "priority": priority,
            }))
        }
        WebhookFormat::Telegram => {
            let chat_id = telegram_chat_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "--telegram-chat-id is required for telegram webhook format".to_owned()
                })?;
            Ok(json!({
                "chat_id": chat_id,
                "text": body_text,
                "disable_notification": notification.kind == NotificationKind::Recovery,
            }))
        }
    }
}

pub fn post_webhook_json(url: &ParsedWebhookUrl, payload: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(payload).map_err(|e| format!("JSON encode error: {e}"))?;

    #[cfg(target_os = "linux")]
    {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .http_status_as_error(false)
            .build()
            .new_agent();
        let resp = agent
            .post(&url.raw)
            .header(
                "User-Agent",
                &format!("SSD-Sentinel/{}", env!("CARGO_PKG_VERSION")),
            )
            .header("Content-Type", "application/json")
            .send(body.as_slice())
            .map_err(|e| format!("Webhook POST failed: {e}"))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("Webhook returned HTTP {status}"));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        winhttp_post_json(url, &body)
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        if url.is_https {
            return Err("HTTPS webhook delivery is not supported on this OS target".into());
        }
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let addr = format!("{}:{}", url.host, url.port);
        let mut stream =
            TcpStream::connect(&addr).map_err(|e| format!("Webhook TCP connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: SSD-Sentinel/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            url.path_and_query,
            url.host,
            url.port,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.write_all(&body))
            .map_err(|e| format!("Webhook write failed: {e}"))?;
        let mut buf = [0u8; 256];
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("Webhook read failed: {e}"))?;
        let head = String::from_utf8_lossy(&buf[..n]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(format!("Webhook returned HTTP {status}"));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn winhttp_post_json(url: &ParsedWebhookUrl, body: &[u8]) -> Result<(), String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReceiveResponse, WinHttpSendRequest,
        WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    struct HInternet(*mut c_void);
    impl Drop for HInternet {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let agent = wide(&format!("SSD-Sentinel/{}", env!("CARGO_PKG_VERSION")));
    let access_type = if url.is_loopback() {
        WINHTTP_ACCESS_TYPE_NO_PROXY
    } else {
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY
    };
    let session = HInternet(unsafe { WinHttpOpen(agent.as_ptr(), access_type, null(), null(), 0) });
    if session.0.is_null() {
        return Err("WinHttpOpen failed for webhook request".into());
    }
    let timeout_ms = 10_000;
    unsafe {
        WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    }

    let host_bare = url.host.trim_matches(['[', ']']);
    let host_w = wide(host_bare);
    let connect = HInternet(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), url.port, 0) });
    if connect.0.is_null() {
        return Err(format!(
            "WinHttpConnect failed for {}:{}",
            url.host, url.port
        ));
    }

    let verb = wide("POST");
    let path_w = wide(&url.path_and_query);
    let flags = if url.is_https { WINHTTP_FLAG_SECURE } else { 0 };
    let req = HInternet(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            flags,
        )
    });
    if req.0.is_null() {
        return Err("WinHttpOpenRequest failed for webhook request".into());
    }

    let hdr = wide("Content-Type: application/json\r\n");
    unsafe {
        WinHttpAddRequestHeaders(req.0, hdr.as_ptr(), u32::MAX, WINHTTP_ADDREQ_FLAG_ADD);
    }

    let body_len = u32::try_from(body.len()).map_err(|_| "Webhook payload too large".to_owned())?;
    let body_ptr = if body.is_empty() {
        null()
    } else {
        body.as_ptr().cast()
    };
    let sent = unsafe { WinHttpSendRequest(req.0, null(), 0, body_ptr, body_len, body_len, 0) };
    if sent == 0 || unsafe { WinHttpReceiveResponse(req.0, null_mut()) } == 0 {
        return Err("Webhook POST failed or timed out".into());
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = std::mem::size_of::<u32>() as u32;
    unsafe {
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_size,
            null_mut(),
        );
    }
    if !(200..300).contains(&status_code) {
        return Err(format!("Webhook returned HTTP {status_code}"));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct WatchConfig {
    pub interval_secs: u64,
    pub warn_temp: f64,
    pub crit_temp: f64,
    pub min_health: f64,
    pub webhook: Option<ParsedWebhookUrl>,
    pub webhook_format: WebhookFormat,
    pub telegram_chat_id: Option<String>,
    pub cooldown_secs: u64,
    pub notify_recovery: bool,
    pub once: bool,
    pub json: bool,
}

pub fn parse_watch_config(args: &[String], json: bool) -> Result<WatchConfig, String> {
    let interval_secs = cli::parse_u64_flag(args, "--interval", 60)?;
    if interval_secs == 0 {
        return Err("--interval must be >= 1 second".into());
    }
    let (warn_temp, crit_temp, min_health) = cli::parse_check_thresholds(args)?;
    let webhook = match cli::find_flag_value(args, "--webhook")? {
        Some(raw) => Some(validate_webhook_url(&raw)?),
        None => None,
    };
    let webhook_format = match cli::find_flag_value(args, "--webhook-format")? {
        Some(raw) => WebhookFormat::parse(&raw)?,
        None => WebhookFormat::Generic,
    };
    let telegram_chat_id = cli::find_flag_value(args, "--telegram-chat-id")?;
    if webhook_format == WebhookFormat::Telegram
        && telegram_chat_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
    {
        return Err("--telegram-chat-id is required when --webhook-format=telegram".into());
    }
    let cooldown_secs = cli::parse_u64_flag(args, "--cooldown", 900)?;
    let notify_recovery = cli::has_flag(args, "--notify-recovery");
    let once = cli::has_flag(args, "--once");

    Ok(WatchConfig {
        interval_secs,
        warn_temp,
        crit_temp,
        min_health,
        webhook,
        webhook_format,
        telegram_chat_id,
        cooldown_secs,
        notify_recovery,
        once,
        json,
    })
}

pub fn run_watch(common: &CliCommon, args: &[String]) -> i32 {
    let cfg = match parse_watch_config(args, common.json) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return 2;
        }
    };

    let (core, cleanup) = match cli::build_core(
        common.snapshot_dir.clone(),
        common.data_dir.clone(),
        common.smartctl.clone(),
        common.portable,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("watch init failed: {e}");
            return 1;
        }
    };

    let stop = install_shutdown_handler();
    let mut tracker =
        AlertTracker::new(Duration::from_secs(cfg.cooldown_secs), cfg.notify_recovery);
    let mut exit_code = 0;

    loop {
        let state = core.state();
        let (check_code, report) =
            cli::evaluate_health_check(&state, cfg.warn_temp, cfg.crit_temp, cfg.min_health);
        let notifications = tracker.evaluate(&report, Instant::now());

        let mut deliveries = Vec::new();
        for note in &notifications {
            if let Some(url) = &cfg.webhook {
                let res = build_webhook_payload(
                    cfg.webhook_format,
                    note,
                    url,
                    cfg.telegram_chat_id.as_deref(),
                )
                .and_then(|payload| post_webhook_json(url, &payload));
                match res {
                    Ok(()) => {
                        deliveries.push(json!({
                            "event": note.kind.as_str(),
                            "severity": note.severity.as_str(),
                            "format": cfg.webhook_format.as_str(),
                            "delivered": true,
                        }));
                    }
                    Err(err) => {
                        eprintln!("Webhook delivery error: {err}");
                        if cfg.once {
                            exit_code = 1;
                        }
                        deliveries.push(json!({
                            "event": note.kind.as_str(),
                            "severity": note.severity.as_str(),
                            "format": cfg.webhook_format.as_str(),
                            "delivered": false,
                            "error": err,
                        }));
                    }
                }
            }
        }

        if cfg.json {
            let line = json!({
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "status": report["status"],
                "exit_code": check_code,
                "stale": report["stale"],
                "drives": report["drives"],
                "notifications": notifications.iter().map(|n| json!({
                    "event": n.kind.as_str(),
                    "severity": n.severity.as_str(),
                    "summary": n.summary,
                    "drives": n.drives.len(),
                })).collect::<Vec<_>>(),
                "webhook_deliveries": deliveries,
            });
            println!("{}", serde_json::to_string(&line).unwrap_or_default());
        } else {
            let status_label = match check_code {
                2 => "CRITICAL",
                1 => "WARNING",
                _ => "OK",
            };
            let drive_count = report["drives"].as_array().map_or(0, Vec::len);
            println!(
                "[{}] {} · {} drive(s) · {} notification(s)",
                chrono::Utc::now().to_rfc3339(),
                status_label,
                drive_count,
                notifications.len(),
            );
            for note in &notifications {
                println!("  -> {}", note.summary);
            }
        }

        if cfg.once || stop.load(Ordering::Relaxed) {
            break;
        }
        sleep_interruptible(Duration::from_secs(cfg.interval_secs), stop);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let _ = core.refresh_now();
    }

    core.shutdown();
    drop(core);
    drop(cleanup);
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn webhook_url_validation_allows_http_https_and_rejects_unsafe_schemes() {
        let https = validate_webhook_url("HTTPS://discord.com/api/webhooks/123/abc").unwrap();
        assert!(https.is_https);
        assert_eq!(https.host, "discord.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.path_and_query, "/api/webhooks/123/abc");
        assert_eq!(https.raw, "https://discord.com/api/webhooks/123/abc");

        let local = validate_webhook_url("http://127.0.0.1:8080/hook?token=xyz#frag").unwrap();
        assert!(!local.is_https);
        assert_eq!(local.host, "127.0.0.1");
        assert_eq!(local.port, 8080);
        assert_eq!(local.path_and_query, "/hook?token=xyz");
        assert!(local.is_loopback());

        let v6 = validate_webhook_url("http://[::1]:9090/ntfy-topic").unwrap();
        assert_eq!(v6.host, "[::1]");
        assert_eq!(v6.port, 9090);
        assert_eq!(v6.ntfy_topic(), "ntfy-topic");
        assert!(v6.is_loopback());

        for bad in [
            "",
            "   ",
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "discord.com/api/webhooks/123",
            "https://",
            "http://user:pass@example.com/hook",
            "http://example.com:0/hook",
            "http://example.com:70000/hook",
            "https://example.com/hook\r\nX-Evil: 1",
        ] {
            assert!(
                validate_webhook_url(bad).is_err(),
                "expected invalid webhook URL to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn alert_tracker_deduplicates_within_cooldown_escalates_and_recovers() {
        let mut tracker = AlertTracker::new(Duration::from_secs(300), true);
        let t0 = Instant::now();

        let warn_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "warning",
                "health_percent": 92.0,
                "temperature_c": 57.0,
                "reasons": ["temp 57C >= warn 55C"]
            }]
        });
        let n1 = tracker.evaluate(&warn_report, t0);
        assert_eq!(n1.len(), 1);
        assert_eq!(n1[0].kind, NotificationKind::Alert);
        assert_eq!(n1[0].severity, Severity::Warning);

        // Repeated steady warning inside cooldown -> suppressed
        assert!(tracker
            .evaluate(&warn_report, t0 + Duration::from_secs(60))
            .is_empty());

        // Escalation to critical inside cooldown -> fires immediately
        let crit_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "critical",
                "health_percent": 92.0,
                "temperature_c": 68.0,
                "reasons": ["temp 68C >= crit 65C"]
            }]
        });
        let n2 = tracker.evaluate(&crit_report, t0 + Duration::from_secs(120));
        assert_eq!(n2.len(), 1);
        assert_eq!(n2[0].kind, NotificationKind::Alert);
        assert_eq!(n2[0].severity, Severity::Critical);

        // Steady critical inside cooldown -> suppressed
        assert!(tracker
            .evaluate(&crit_report, t0 + Duration::from_secs(200))
            .is_empty());

        // Steady critical after cooldown -> reminder fires
        let n3 = tracker.evaluate(&crit_report, t0 + Duration::from_secs(430));
        assert_eq!(n3.len(), 1);
        assert_eq!(n3[0].kind, NotificationKind::Alert);
        assert_eq!(n3[0].severity, Severity::Critical);

        // Recovery to OK -> emits recovery notification
        let ok_report = json!({
            "stale": false,
            "drives": [{
                "id": "disk-nvme0",
                "model": "NVMe Pro",
                "device": "/dev/nvme0n1",
                "type": "NVMe SSD",
                "status": "ok",
                "health_percent": 92.0,
                "temperature_c": 42.0,
                "reasons": []
            }]
        });
        let n4 = tracker.evaluate(&ok_report, t0 + Duration::from_secs(500));
        assert_eq!(n4.len(), 1);
        assert_eq!(n4[0].kind, NotificationKind::Recovery);
        assert_eq!(n4[0].severity, Severity::Ok);

        // Steady OK -> silent
        assert!(tracker
            .evaluate(&ok_report, t0 + Duration::from_secs(600))
            .is_empty());

        // Without --notify-recovery, recovery stays silent
        let mut quiet_tracker = AlertTracker::new(Duration::from_secs(300), false);
        assert_eq!(quiet_tracker.evaluate(&warn_report, t0).len(), 1);
        assert!(quiet_tracker
            .evaluate(&ok_report, t0 + Duration::from_secs(10))
            .is_empty());
    }

    #[test]
    fn webhook_payload_formats_and_loopback_delivery_work() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];
                let mut content_len = 0usize;
                let mut header_end = None;
                loop {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let body = header_end
                    .map(|end| String::from_utf8_lossy(&raw[end..end + content_len]).into_owned())
                    .unwrap_or_default();
                tx.send(body).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .unwrap();
            }
        });

        let parsed_url = validate_webhook_url(&format!("http://{addr}/alerts/my-ssd")).unwrap();
        let note = WatchNotification {
            kind: NotificationKind::Alert,
            severity: Severity::Critical,
            summary: "SSD Sentinel [CRITICAL]: /dev/nvme0n1 hot".into(),
            drives: vec![DriveAlertSummary {
                key: "d1".into(),
                id: "d1".into(),
                model: "Test NVMe".into(),
                device: "/dev/nvme0n1".into(),
                kind: "NVMe SSD".into(),
                severity: Severity::Critical,
                health_percent: Some(88.0),
                temperature_c: Some(71.0),
                reasons: vec!["temp 71C >= crit 65C".into()],
            }],
        };

        for fmt in [
            WebhookFormat::Generic,
            WebhookFormat::Discord,
            WebhookFormat::Slack,
            WebhookFormat::Ntfy,
            WebhookFormat::Gotify,
            WebhookFormat::Telegram,
        ] {
            let payload =
                build_webhook_payload(fmt, &note, &parsed_url, Some("-100999888")).unwrap();
            post_webhook_json(&parsed_url, &payload).unwrap();
            let received: Value = serde_json::from_str(&rx.recv().unwrap()).unwrap();
            match fmt {
                WebhookFormat::Generic => {
                    assert_eq!(received["source"], "ssd-sentinel");
                    assert_eq!(received["event"], "alert");
                    assert_eq!(received["severity"], "critical");
                }
                WebhookFormat::Discord => {
                    assert!(received["embeds"].as_array().is_some_and(|a| !a.is_empty()));
                }
                WebhookFormat::Slack => {
                    assert!(received["attachments"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty()));
                }
                WebhookFormat::Ntfy => {
                    assert_eq!(received["topic"], "my-ssd");
                    assert_eq!(received["priority"], 5);
                }
                WebhookFormat::Gotify => {
                    assert_eq!(received["priority"], 8);
                }
                WebhookFormat::Telegram => {
                    assert_eq!(received["chat_id"], "-100999888");
                    assert_eq!(received["disable_notification"], false);
                }
            }
        }
        server.join().unwrap();
    }

    #[test]
    fn run_watch_once_cli_dispatches_mock_webhook_and_rejects_bad_flags() {
        use std::path::PathBuf;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut content_len = 0usize;
            let mut header_end = None;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + content_len {
                        break;
                    }
                }
            }
            let body = header_end
                .map(|end| String::from_utf8_lossy(&raw[end..end + content_len]).into_owned())
                .unwrap_or_default();
            tx.send(body).unwrap();
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        });

        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let tmp_data = tempfile::tempdir().unwrap();
        let args: Vec<String> = [
            "watch",
            &format!("--snapshot-dir={}", fixtures.to_string_lossy()),
            &format!("--data-dir={}", tmp_data.path().to_string_lossy()),
            "--once",
            "--json",
            "--interval",
            "5",
            "--cooldown",
            "60",
            "--notify-recovery",
            "--webhook",
            &format!("http://{addr}/discord-hook"),
            "--webhook-format",
            "discord",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(cli::run(&args), 0);

        let received: Value = serde_json::from_str(&rx.recv().unwrap()).unwrap();
        assert!(received["embeds"].as_array().is_some_and(|a| !a.is_empty()));
        server.join().unwrap();

        for bad_args in [
            vec!["watch", "--webhook", "ftp://bad.example/hook"],
            vec!["watch", "--interval", "0"],
            vec!["watch", "--webhook-format", "telegram"],
            vec!["watch", "--webhook-format", "unknownfmt"],
            vec!["watch", "--warn-temp", "70", "--crit-temp", "60"],
        ] {
            let owned: Vec<String> = bad_args.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(cli::run(&owned), 2, "expected exit 2 for {bad_args:?}");
        }
    }
}
