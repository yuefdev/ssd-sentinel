use crate::{model::Disk, usb_bridge::UsbProbeTarget};
use serde_json::Value;
use std::collections::HashSet;

pub fn parse_scan_devices(scan: &Value) -> (Vec<(String, Option<String>)>, Vec<String>) {
    let mut targets: Vec<(String, Option<String>)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let Some(devices) = scan["devices"].as_array() else {
        return (targets, notes);
    };
    for device in devices.iter().take(256) {
        if let Some(err) = device["open_error"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let dev_name = device["name"].as_str().unwrap_or("?");
            notes.push(format!("{dev_name}: {err}"));
            continue;
        }
        let Some(name) = device["name"].as_str() else {
            continue;
        };
        if !name.starts_with("/dev/")
            || name.len() > 200
            || name
                .chars()
                .any(|c| c.is_ascii_whitespace() || c.is_control())
        {
            continue;
        }
        let kind = match device.get("type") {
            Some(v) if !v.is_null() => {
                let Some(k) = v.as_str() else {
                    continue;
                };
                if k.is_empty()
                    || k.starts_with('-')
                    || k.len() > 80
                    || k.chars().any(|c| c.is_ascii_whitespace() || c.is_control())
                {
                    continue;
                }
                Some(k.to_owned())
            }
            _ => None,
        };
        let pair = (name.to_owned(), kind);
        if !targets.iter().any(|existing| existing == &pair) {
            targets.push(pair);
        }
    }
    (targets, notes)
}

fn metric_u64_val(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn device_namespace(dev: &str) -> &'static str {
    if dev.starts_with("/dev/csmi") {
        "csmi"
    } else if dev.starts_with("/dev/nvme") {
        "nvme"
    } else if dev.starts_with("/dev/pd") {
        "pd"
    } else if dev.starts_with("/dev/sd") {
        "sd"
    } else {
        "other"
    }
}

fn is_same_physical_alias(a: &Disk, b: &Disk) -> bool {
    if a.id != b.id || !a.stable_identity || !b.stable_identity || a.device == b.device {
        return false;
    }
    // Matching SMART counters alone cannot prove that two controllers are aliases.
    if let (Some(left), Some(right)) = (
        crate::nvme_ioctl::nvme_controller_stem(&a.device),
        crate::nvme_ioctl::nvme_controller_stem(&b.device),
    ) {
        if left != right {
            return false;
        }
    }
    if let (Some(af), Some(bf)) = (
        a.firmware
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        b.firmware
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        if !af.eq_ignore_ascii_case(bf) {
            return false;
        }
    }
    if let (Some(ca), Some(cb)) = (
        metric_u64_val(&a.metrics["capacity_bytes"]).filter(|&c| c > 0),
        metric_u64_val(&b.metrics["capacity_bytes"]).filter(|&c| c > 0),
    ) {
        if ca != cb {
            return false;
        }
    }
    if !a.nvme_eui64.is_empty()
        && !b.nvme_eui64.is_empty()
        && !a.nvme_eui64.iter().any(|e| b.nvme_eui64.contains(e))
    {
        return false;
    }
    if !a.nvme_nguid.is_empty()
        && !b.nvme_nguid.is_empty()
        && !a.nvme_nguid.iter().any(|n| b.nvme_nguid.contains(n))
    {
        return false;
    }
    if let (Some(wa), Some(wb)) = (a.wwn.as_deref(), b.wwn.as_deref()) {
        if wa != wb {
            return false;
        }
    }
    if device_namespace(&a.device) != device_namespace(&b.device) {
        return true;
    }
    if (!a.nvme_eui64.is_empty() && a.nvme_eui64.iter().any(|e| b.nvme_eui64.contains(e)))
        || (!a.nvme_nguid.is_empty() && a.nvme_nguid.iter().any(|n| b.nvme_nguid.contains(n)))
        || (a.wwn.is_some() && a.wwn == b.wwn)
    {
        return true;
    }
    match (
        metric_u64_val(&a.metrics["power_on_hours"]),
        metric_u64_val(&b.metrics["power_on_hours"]),
        metric_u64_val(&a.metrics["power_cycles"]),
        metric_u64_val(&b.metrics["power_cycles"]),
    ) {
        (Some(ha), Some(hb), Some(ca), Some(cb)) if ha == hb && ca == cb => {
            match (
                metric_u64_val(&a.metrics["written_bytes"]),
                metric_u64_val(&b.metrics["written_bytes"]),
            ) {
                (Some(wa), Some(wb)) => wa == wb,
                _ => true,
            }
        }
        _ => false,
    }
}

fn alias_rank(d: &Disk) -> (u8, u8, usize, u8) {
    (
        u8::from(!d.read_incomplete),
        u8::from(d.health.percent.is_some()),
        d.smart.len(),
        u8::from(!d.device.starts_with("/dev/csmi")),
    )
}

pub fn deduplicate_live_aliases(pairs: Vec<(Disk, Value)>) -> Result<Vec<(Disk, Value)>, String> {
    deduplicate_live_aliases_lang(pairs, false)
}

pub fn deduplicate_live_aliases_lang(
    pairs: Vec<(Disk, Value)>,
    en: bool,
) -> Result<Vec<(Disk, Value)>, String> {
    let mut kept: Vec<(Disk, Value)> = Vec::new();
    for (disk, snapshot) in pairs {
        if let Some(idx) = kept.iter().position(|(existing, _)| existing.id == disk.id) {
            if is_same_physical_alias(&kept[idx].0, &disk) {
                if alias_rank(&disk) > alias_rank(&kept[idx].0) {
                    kept[idx] = (disk, snapshot);
                }
            } else {
                return Err(
                    crate::i18n::pick(en, "Tekrarlanan SMART disk kimliği bulundu; belirsiz ölçümler geçmişe yazılmadı.", "Duplicate SMART drive identity found; ambiguous measurements were not written to history.")
                        .into(),
                );
            }
        } else {
            kept.push((disk, snapshot));
        }
    }
    Ok(kept)
}

pub fn format_probe_failures(
    device_errors: &[(String, String)],
    scan_notes: &[String],
) -> Vec<String> {
    let mut grouped: Vec<(Vec<String>, String)> = Vec::new();
    let mut seen_errors: HashSet<&str> = HashSet::new();
    for (dev, err) in device_errors {
        seen_errors.insert(err.as_str());
        if let Some((devs, _)) = grouped.iter_mut().find(|(_, existing)| existing == err) {
            if !devs.iter().any(|d| d == dev) {
                devs.push(dev.clone());
            }
        } else {
            grouped.push((vec![dev.clone()], err.clone()));
        }
    }
    let mut out: Vec<String> = grouped
        .into_iter()
        .map(|(devs, err)| format!("{}: {err}", devs.join(", ")))
        .collect();
    for note in scan_notes {
        if !seen_errors.contains(note.as_str()) && !out.iter().any(|existing| existing == note) {
            out.push(note.clone());
        }
    }
    out
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) fn inventory_pd_targets(inventory: &Value) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for disk in inventory["disks"].as_array().into_iter().flatten() {
        if let Some(num) = disk["number"].as_u64() {
            let name = format!("/dev/pd{num}");
            if !out.iter().any(|(existing, _)| existing == &name) {
                out.push((name, None));
            }
        }
    }
    out
}

pub(super) fn usb_target_for_device(inventory: &Value, dev_name: &str) -> UsbProbeTarget {
    for disk in inventory["disks"].as_array().into_iter().flatten() {
        let matches_path = disk["device_path"].as_str() == Some(dev_name);
        let matches_pd = disk["number"]
            .as_u64()
            .is_some_and(|n| format!("/dev/pd{n}") == dev_name);
        if matches_path || matches_pd {
            return UsbProbeTarget::new(
                dev_name,
                disk["bus_type"].as_u64() == Some(7),
                disk["usb_id"].as_str(),
                disk["serial"]
                    .as_str()
                    .or_else(|| disk["nvme_serial"].as_str()),
                disk["model"]
                    .as_str()
                    .or_else(|| disk["nvme_model"].as_str()),
            );
        }
    }
    UsbProbeTarget::new(dev_name, false, None, None, None)
}

#[cfg(target_os = "linux")]
pub(super) fn append_missed_usb_targets(
    targets: &mut Vec<(String, Option<String>)>,
    inventory: &Value,
) {
    for disk in inventory["disks"].as_array().into_iter().flatten() {
        if disk["bus_type"].as_u64() != Some(7) {
            continue;
        }
        if let Some(dev_path) = disk["device_path"].as_str() {
            if !targets.iter().any(|(existing, _)| existing == dev_path) {
                targets.push((dev_path.to_owned(), None));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nvme_namespaces_do_not_collapse_or_depend_on_scan_order() {
        let pair = |name: &str| {
            let raw = json!({
                "device": {"name": name, "protocol": "NVMe"},
                "model_name": "Test model", "serial_number": "SYNTHETIC",
                "power_on_time": {"hours": 10}, "power_cycle_count": 1
            });
            (crate::model::normalise(&raw), raw)
        };
        let first = pair("/dev/nvme0n1");
        let second = pair("/dev/nvme0n2");
        assert_eq!(first.0.id, pair("/dev/nvme0").0.id);
        assert_ne!(first.0.id, second.0.id);
        assert_eq!(second.0.id, pair("/dev/nvme3n2").0.id);
        for (a, b) in [
            (first.clone(), second.clone()),
            (second.clone(), first.clone()),
        ] {
            let kept = deduplicate_live_aliases(vec![a, b]).unwrap();
            assert_eq!(kept.len(), 2);
            for (disk, raw) in kept {
                assert_eq!(disk.id, crate::model::normalise(&raw).id);
            }
        }
        assert!(deduplicate_live_aliases(vec![first, pair("/dev/nvme1n1")]).is_err());
        assert!(deduplicate_live_aliases(vec![second.clone(), second]).is_err());
    }

    #[test]
    fn parse_scan_devices_validates_paths_types_notes_and_deduplicates() {
        let scan = json!({
            "devices": [
                { "name": "/dev/sda", "type": "sat" },
                { "name": "/dev/sda", "type": "sat" },
                { "name": "/dev/nvme0", "type": null },
                { "name": "/dev/sdb", "open_error": "  Permission denied  " },
                { "name": "relative/path", "type": "sat" },
                { "name": "/dev/bad space", "type": "sat" },
                { "name": "/dev/badctrl\n", "type": "sat" },
                { "name": "/dev/sdc", "type": "-evil" },
                { "name": "/dev/sdd", "type": "bad type" },
                { "name": "/dev/sde", "type": "" }
            ]
        });
        let (targets, notes) = parse_scan_devices(&scan);
        assert_eq!(
            targets,
            vec![
                ("/dev/sda".to_owned(), Some("sat".to_owned())),
                ("/dev/nvme0".to_owned(), None),
            ]
        );
        assert_eq!(notes, vec!["/dev/sdb: Permission denied".to_owned()]);
    }

    #[test]
    fn format_probe_failures_groups_errors_and_deduplicates_notes() {
        let device_errors = vec![
            ("/dev/pd0".into(), "Access denied".into()),
            ("/dev/pd1".into(), "Access denied".into()),
            ("/dev/pd0".into(), "Access denied".into()),
            ("/dev/pd2".into(), "Timeout".into()),
        ];
        let notes = vec![
            "Access denied".into(),
            "--scan exit code 2".into(),
            "--scan exit code 2".into(),
        ];
        let out = format_probe_failures(&device_errors, &notes);
        assert_eq!(
            out,
            vec![
                "/dev/pd0, /dev/pd1: Access denied",
                "/dev/pd2: Timeout",
                "--scan exit code 2",
            ]
        );
    }
}
