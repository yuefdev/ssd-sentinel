use super::ExporterSnapshot;
use crate::cli;
use serde_json::{json, Value};
use std::fmt::Write as _;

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

    let build_labels = format_labels(&[("version", env!("CARGO_PKG_VERSION"))]);
    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_build_info Build metadata for SSD Sentinel exporter (constant 1)."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_build_info gauge");
    let _ = writeln!(out, "ssd_sentinel_build_info{build_labels} 1");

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

    let safe_duration = if scrape_duration_secs.is_finite() && scrape_duration_secs >= 0.0 {
        scrape_duration_secs
    } else {
        0.0
    };
    let _ = writeln!(
        out,
        "# HELP ssd_sentinel_scrape_duration_seconds Duration in seconds of the latest telemetry collection."
    );
    let _ = writeln!(out, "# TYPE ssd_sentinel_scrape_duration_seconds gauge");
    let _ = writeln!(
        out,
        "ssd_sentinel_scrape_duration_seconds {safe_duration:.6}"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_prometheus_metrics_sanitizes_non_finite_and_negative_scrape_duration() {
        let state = json!({ "stale": false, "disks": [] });
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -2.5] {
            let snap = render_prometheus_metrics(&state, 55.0, 65.0, 50.0, bad, 100);
            assert!(
                snap.metrics_text
                    .contains("ssd_sentinel_scrape_duration_seconds 0.000000\n"),
                "failed for {bad}: {}",
                snap.metrics_text
            );
        }
    }
}
