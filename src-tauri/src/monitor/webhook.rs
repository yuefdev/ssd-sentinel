use super::{DriveAlertSummary, NotificationKind, Severity, WatchNotification};
use serde_json::{json, Value};
#[cfg(not(windows))]
use std::time::Duration;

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

    let (is_https, rest) = if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        (true, &raw[8..])
    } else if raw
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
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

pub(super) fn format_drive_line(d: &DriveAlertSummary) -> String {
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
            .max_redirects(0)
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
    let mut redirect_policy: u32 = 0; // WINHTTP_OPTION_REDIRECT_POLICY_NEVER
    unsafe {
        windows_sys::Win32::Networking::WinHttp::WinHttpSetOption(
            req.0,
            88, // WINHTTP_OPTION_REDIRECT_POLICY
            (&mut redirect_policy as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_webhook_url_handles_schemes_ipv6_ports_and_rejects_bad_inputs() {
        assert!(validate_webhook_url("").is_err());
        assert!(validate_webhook_url("ftp://example.com").is_err());
        assert!(validate_webhook_url("çalış://example.com").is_err());
        assert!(validate_webhook_url("şşşş://example.com").is_err());
        assert!(validate_webhook_url("🔥https://example.com").is_err());
        assert!(validate_webhook_url("https://user:pass@example.com/hook").is_err());
        assert!(validate_webhook_url("https://[::1]:0/hook").is_err());
        assert!(validate_webhook_url("https://example.com/hook with space").is_err());

        let v6 = validate_webhook_url("https://[::1]:8443/alerts?v=1#frag").unwrap();
        assert!(v6.is_https);
        assert_eq!(v6.host, "[::1]");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.path_and_query, "/alerts?v=1");
        assert!(v6.is_loopback());

        let def_http = validate_webhook_url("http://127.0.0.1?token=abc").unwrap();
        assert!(!def_http.is_https);
        assert_eq!(def_http.port, 80);
        assert_eq!(def_http.path_and_query, "/?token=abc");
    }

    #[test]
    fn webhook_format_and_payload_rendering_cover_generic_discord_and_slack() {
        assert_eq!(
            WebhookFormat::parse(" discord ").unwrap(),
            WebhookFormat::Discord
        );
        assert!(WebhookFormat::parse("unknown").is_err());

        let url = validate_webhook_url("https://example.com/hooks/test").unwrap();
        let note = WatchNotification {
            kind: NotificationKind::Alert,
            severity: Severity::Critical,
            summary: "Drive temp high".into(),
            drives: vec![DriveAlertSummary {
                key: "d0".into(),
                id: "d0".into(),
                model: "NVMe0".into(),
                device: "/dev/nvme0n1".into(),
                kind: "SSD".into(),
                severity: Severity::Critical,
                health_percent: Some(98.0),
                temperature_c: Some(72.0),
                reasons: vec!["temp>=crit".into()],
            }],
        };

        let gen = build_webhook_payload(WebhookFormat::Generic, &note, &url, None).unwrap();
        assert_eq!(gen["severity"], "critical");
        assert_eq!(gen["drives"][0]["temperature_c"], 72.0);

        let discord = build_webhook_payload(WebhookFormat::Discord, &note, &url, None).unwrap();
        assert_eq!(discord["embeds"][0]["color"], 0xE04F5F_u64);

        let slack = build_webhook_payload(WebhookFormat::Slack, &note, &url, None).unwrap();
        assert_eq!(slack["attachments"][0]["color"], "#e04f5f");
    }
}
