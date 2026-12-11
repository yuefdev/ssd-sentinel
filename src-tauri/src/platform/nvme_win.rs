use serde_json::{json, Value};

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(super) fn clean_ascii(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b == 0 {
            break;
        }
        if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
        } else {
            out.push(' ');
        }
    }
    out.trim().to_owned()
}

pub fn format_smartctl_invalid_json_error(code: u32, stderr: &str) -> String {
    if code == 0xC000_0409 {
        return "smartctl.exe beklenmedik biçimde sonlandı (0xC0000409 / kod 3221226505); Windows Exploit Protection, güvenlik yazılımı veya depolama sürücüsü çakışması olabilir.".into();
    }
    if code >= 0x8000_0000 {
        let hex = format!("0x{code:08X}");
        return format!("smartctl.exe beklenmedik biçimde sonlandı ({hex} / kod {code}).");
    }
    let detail: String = stderr
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .unwrap_or_default()
        .chars()
        .take(160)
        .collect();
    if detail.is_empty() {
        format!("smartctl geçerli JSON döndürmedi (kod {code}).")
    } else {
        format!("smartctl geçerli JSON döndürmedi (kod {code}): {detail}")
    }
}

pub fn parse_pd_disk_number(device: &str) -> Option<u32> {
    device
        .strip_prefix("/dev/pd")
        .and_then(|s| s.parse::<u32>().ok())
}

pub(super) fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

pub(super) fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(super) fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

pub(super) fn le_u128(bytes: &[u8], offset: usize) -> Option<u128> {
    let slice: [u8; 16] = bytes.get(offset..offset + 16)?.try_into().ok()?;
    Some(u128::from_le_bytes(slice))
}

fn json_u128(val: u128) -> Value {
    u64::try_from(val).map_or_else(|_| json!(val), |n| json!(n))
}

/// Decodes raw NVMe Identify Controller/Namespace and SMART/Health Log Page (0x02) bytes
/// into the `smartctl -j` schema used by `model::normalise_with_mode`.
pub fn build_nvme_smart_snapshot(
    device_name: &str,
    ctrl: &[u8],
    ns: Option<&[u8]>,
    smart_log: &[u8],
    fallback_disk_bytes: Option<u64>,
    now_unix: i64,
) -> Option<Value> {
    if ctrl.len() < 522 || smart_log.len() < 200 {
        return None;
    }
    if smart_log[..200].iter().all(|&b| b == 0) {
        return None;
    }

    let model = clean_ascii(&ctrl[24..64]);
    if model.is_empty() {
        return None;
    }
    let serial = clean_ascii(&ctrl[4..24]);
    let firmware = clean_ascii(&ctrl[64..72]);
    let vid = le_u16(ctrl, 0)?;
    let ssvid = le_u16(ctrl, 2)?;
    let ieee_oui = u32::from(ctrl[73]) | (u32::from(ctrl[74]) << 8) | (u32::from(ctrl[75]) << 16);
    let cntlid = le_u16(ctrl, 78)?;
    let ver = le_u32(ctrl, 80)?;
    let oacs = le_u16(ctrl, 256)?;
    let wctemp_k = le_u16(ctrl, 266)?;
    let cctemp_k = le_u16(ctrl, 268)?;
    let tnvmcap = le_u128(ctrl, 280)?;
    let unvmcap = le_u128(ctrl, 296)?;
    let nn = le_u32(ctrl, 516)?;
    let oncs = le_u16(ctrl, 520)?;

    let wctemp_c = (200..=600)
        .contains(&wctemp_k)
        .then(|| i64::from(wctemp_k) - 273);
    let cctemp_c = (200..=600)
        .contains(&cctemp_k)
        .then(|| i64::from(cctemp_k) - 273);

    let mut ns_bytes: Option<u64> = None;
    let mut logical_block_size: Option<u64> = None;
    let mut namespaces = Vec::new();
    if let Some(ns) = ns.filter(|buf| buf.len() >= 192) {
        let nsze = le_u64(ns, 0)?;
        let ncap = le_u64(ns, 8)?;
        let nuse = le_u64(ns, 16)?;
        let nlbaf = usize::from(ns[25]);
        let flbas = ns[26];
        let lbaf_idx = if nlbaf >= 16 {
            usize::from((flbas & 0x0f) | ((flbas & 0x60) >> 1))
        } else {
            usize::from(flbas & 0x0f)
        };
        if let Some(lbaf) = le_u32(ns, 128 + lbaf_idx * 4) {
            let lbads = (lbaf >> 16) & 0xff;
            if (9..=20).contains(&lbads) {
                let lba = 1u64 << lbads;
                logical_block_size = Some(lba);
                ns_bytes = nsze.checked_mul(lba).filter(|&v| v > 0);
            }
        }
        let mut ns_obj = json!({
            "id": 1,
            "size": {
                "blocks": nsze,
                "bytes": logical_block_size.and_then(|b| nsze.checked_mul(b))
            },
            "capacity": {
                "blocks": ncap,
                "bytes": logical_block_size.and_then(|b| ncap.checked_mul(b))
            },
            "utilization": {
                "blocks": nuse,
                "bytes": logical_block_size.and_then(|b| nuse.checked_mul(b))
            }
        });
        if let Some(lba) = logical_block_size {
            ns_obj["formatted_lba_size"] = json!(lba);
        }
        let nguid = &ns[104..120];
        if nguid.iter().any(|&b| b != 0) {
            ns_obj["nguid"] = json!(hex_bytes(nguid));
        }
        let eui = &ns[120..128];
        if eui.iter().any(|&b| b != 0) {
            let oui = (u64::from(eui[0]) << 16) | (u64::from(eui[1]) << 8) | u64::from(eui[2]);
            let ext_id = (u64::from(eui[3]) << 32)
                | (u64::from(eui[4]) << 24)
                | (u64::from(eui[5]) << 16)
                | (u64::from(eui[6]) << 8)
                | u64::from(eui[7]);
            ns_obj["eui64"] = json!({
                "oui": oui,
                "ext_id": ext_id
            });
        }
        namespaces.push(ns_obj);
    }

    let critical_warning = smart_log[0];
    let temp_k = le_u16(smart_log, 1)?;
    let temp_c = (200..=500)
        .contains(&temp_k)
        .then(|| i64::from(temp_k) - 273);
    let available_spare = smart_log[3];
    let available_spare_threshold = smart_log[4];
    let percentage_used = smart_log[5];
    let data_units_read = le_u128(smart_log, 32)?;
    let data_units_written = le_u128(smart_log, 48)?;
    let host_reads = le_u128(smart_log, 64)?;
    let host_writes = le_u128(smart_log, 80)?;
    let controller_busy_time = le_u128(smart_log, 96)?;
    let power_cycles = le_u128(smart_log, 112)?;
    let power_on_hours = le_u128(smart_log, 128)?;
    let unsafe_shutdowns = le_u128(smart_log, 144)?;
    let media_errors = le_u128(smart_log, 160)?;
    let num_err_log_entries = le_u128(smart_log, 176)?;
    let warning_temp_time = le_u32(smart_log, 192)?;
    let critical_comp_time = le_u32(smart_log, 196)?;

    let mut temperature_sensors = Vec::new();
    for idx in 0..8 {
        if let Some(sk) = le_u16(smart_log, 200 + idx * 2) {
            if (200..=500).contains(&sk) {
                temperature_sensors.push(i64::from(sk) - 273);
            }
        }
    }

    let mut log_obj = json!({
        "nsid": -1,
        "critical_warning": critical_warning,
        "available_spare": available_spare,
        "available_spare_threshold": available_spare_threshold,
        "percentage_used": percentage_used,
        "data_units_read": json_u128(data_units_read),
        "data_units_written": json_u128(data_units_written),
        "host_reads": json_u128(host_reads),
        "host_writes": json_u128(host_writes),
        "controller_busy_time": json_u128(controller_busy_time),
        "power_cycles": json_u128(power_cycles),
        "power_on_hours": json_u128(power_on_hours),
        "unsafe_shutdowns": json_u128(unsafe_shutdowns),
        "media_errors": json_u128(media_errors),
        "num_err_log_entries": json_u128(num_err_log_entries),
        "warning_temp_time": warning_temp_time,
        "critical_comp_time": critical_comp_time
    });
    if let Some(c) = temp_c {
        log_obj["temperature"] = json!(c);
    }
    if !temperature_sensors.is_empty() {
        log_obj["temperature_sensors"] = json!(temperature_sensors);
    }

    let mut temp_obj = serde_json::Map::new();
    if let Some(c) = temp_c {
        temp_obj.insert("current".into(), json!(c));
    }
    if let Some(c) = wctemp_c {
        temp_obj.insert("op_limit_max".into(), json!(c));
    }
    if let Some(c) = cctemp_c {
        temp_obj.insert("critical_limit_max".into(), json!(c));
    }

    let capacity_bytes = ns_bytes
        .or(fallback_disk_bytes)
        .or_else(|| u64::try_from(tnvmcap).ok().filter(|&v| v > 0));

    let mut out = json!({
        "json_format_version": [1, 0],
        "smartctl": {
            "exit_status": 0,
            "native_fallback": true,
            "provider": "win32_nvme_ioctl"
        },
        "local_time": {
            "time_t": now_unix
        },
        "device": {
            "name": device_name,
            "info_name": device_name,
            "type": "nvme",
            "protocol": "NVMe"
        },
        "model_name": model,
        "nvme_pci_vendor": {
            "id": vid,
            "subsystem_id": ssvid
        },
        "nvme_ieee_oui_identifier": ieee_oui,
        "nvme_controller_id": cntlid,
        "nvme_number_of_namespaces": nn,
        "smart_support": {
            "available": true,
            "enabled": true
        },
        "nvme_optional_admin_commands": {
            "value": oacs,
            "self_test": (oacs & 0x0010) != 0
        },
        "nvme_optional_nvm_commands": {
            "value": oncs,
            "dataset_management": (oncs & 0x0004) != 0
        },
        "trim": {
            "supported": (oncs & 0x0004) != 0
        },
        "smart_status": {
            "passed": critical_warning == 0,
            "nvme": {
                "value": critical_warning
            }
        },
        "nvme_smart_health_information_log": log_obj,
        "power_cycle_count": json_u128(power_cycles),
        "power_on_time": {
            "hours": json_u128(power_on_hours)
        }
    });
    if !serial.is_empty() {
        out["serial_number"] = json!(serial);
    }
    if !firmware.is_empty() {
        out["firmware_version"] = json!(firmware);
    }
    if ver != 0 {
        let major = (ver >> 16) & 0xffff;
        let minor = (ver >> 8) & 0xff;
        let tertiary = ver & 0xff;
        let ver_str = if tertiary == 0 {
            format!("{major}.{minor}")
        } else {
            format!("{major}.{minor}.{tertiary}")
        };
        out["nvme_version"] = json!({
            "string": ver_str,
            "value": ver
        });
    }
    if !namespaces.is_empty() {
        out["nvme_namespaces"] = Value::Array(namespaces);
    }
    if let Some(cap) = capacity_bytes {
        let mut uc = json!({ "bytes": cap });
        if let Some(lba) = logical_block_size.filter(|&b| b > 0) {
            uc["blocks"] = json!(cap / lba);
        }
        out["user_capacity"] = uc;
    }
    if tnvmcap > 0 {
        out["nvme_total_capacity"] = json_u128(tnvmcap);
        out["nvme_unallocated_capacity"] = json_u128(unvmcap);
    }
    if let Some(lba) = logical_block_size {
        out["logical_block_size"] = json!(lba);
    }
    if !temp_obj.is_empty() {
        out["temperature"] = Value::Object(temp_obj);
    }
    Some(out)
}

/// Decodes raw NVMe Error Information Log (0x01) and Device Self-test Log (0x06) buffers
/// into the `smartctl -j` schema used by `Core::logs`.
pub fn build_nvme_logs_snapshot(
    error_log: Option<&[u8]>,
    self_test_log: Option<&[u8]>,
) -> Option<Value> {
    let mut out = json!({
        "smartctl": {
            "exit_status": 0,
            "native_fallback": true,
            "provider": "win32_nvme_ioctl"
        }
    });
    let mut has_any = false;

    if let Some(buf) = error_log.filter(|b| b.len() >= 64) {
        let entry_count = buf.len() / 64;
        let mut table = Vec::new();
        for i in 0..entry_count {
            let off = i * 64;
            let Some(error_count) = le_u64(buf, off) else {
                break;
            };
            if error_count == 0 {
                continue;
            }
            let sqid = le_u16(buf, off + 8).unwrap_or(0);
            let cmdid = le_u16(buf, off + 10).unwrap_or(0);
            let sf = le_u16(buf, off + 12).unwrap_or(0);
            let lba = le_u64(buf, off + 16).unwrap_or(0);
            let nsid = le_u32(buf, off + 24).unwrap_or(0);
            table.push(json!({
                "error_count": error_count,
                "error_count_s": error_count.to_string(),
                "sqid": sqid,
                "cmdid": cmdid,
                "status_field": {
                    "value": sf,
                    "string": format!("0x{sf:04x}")
                },
                "lba": {
                    "value": lba,
                    "value_s": lba.to_string()
                },
                "nsid": nsid
            }));
        }
        out["nvme_error_information_log"] = json!({
            "size": entry_count,
            "table": table
        });
        has_any = true;
    }

    if let Some(buf) = self_test_log.filter(|b| b.len() >= 4) {
        let current_op = buf[0] & 0x0f;
        let current_pct = buf[1] & 0x7f;
        let mut table = Vec::new();
        for i in 0..20 {
            let off = 4 + i * 28;
            let Some(entry) = buf.get(off..off + 28) else {
                break;
            };
            let b0 = entry[0];
            let res = b0 & 0x0f;
            if res == 0x0f {
                continue;
            }
            let code = b0 >> 4;
            let poh = le_u64(entry, 4).unwrap_or(0);
            let mut row = json!({
                "self_test_code": { "value": code },
                "self_test_result": { "value": res },
                "power_on_hours": poh
            });
            if (entry[2] & 0x02) != 0 {
                if let Some(lba) = le_u64(entry, 16) {
                    row["lba"] = json!(lba);
                }
            }
            table.push(row);
        }
        out["nvme_self_test_log"] = json!({
            "current_self_test_operation": { "value": current_op },
            "current_self_test_completion_percent": current_pct,
            "table": table
        });
        has_any = true;
    }

    has_any.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_ascii_pd_number_and_le_decoders_handle_bounds() {
        assert_eq!(hex_bytes(&[0x0a, 0xff, 0x00]), "0aff00");
        assert_eq!(clean_ascii(b"  Samsung\x01SSD\x00EXTRA"), "Samsung SSD");
        assert_eq!(parse_pd_disk_number("/dev/pd12"), Some(12));
        assert_eq!(parse_pd_disk_number("/dev/sda"), None);

        let buf = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        assert_eq!(le_u16(&buf, 0), Some(0x0201));
        assert_eq!(le_u16(&buf, 15), None);
        assert_eq!(le_u32(&buf, 0), Some(0x0403_0201));
        assert_eq!(le_u64(&buf, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(
            le_u128(&buf, 0),
            Some(0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201)
        );
    }

    #[test]
    fn format_smartctl_error_and_short_or_zero_nvme_buffers() {
        assert!(format_smartctl_invalid_json_error(0xC000_0409, "").contains("0xC0000409"));
        assert!(format_smartctl_invalid_json_error(0xC000_0005, "").contains("0xC0000005"));
        assert!(
            format_smartctl_invalid_json_error(1, "  permission denied  ")
                .contains("permission denied")
        );

        // Too-short ctrl/log or all-zero log buffers must return None rather than fabricating telemetry.
        assert!(
            build_nvme_smart_snapshot("/dev/pd0", &[0; 100], None, &[1; 200], None, 0).is_none()
        );
        assert!(
            build_nvme_smart_snapshot("/dev/pd0", &[1; 522], None, &[0; 200], None, 0).is_none()
        );
        assert!(build_nvme_logs_snapshot(None, None).is_none());
    }
}
