use super::types::{LinuxDiskMeta, NvmeSmartLog};
use serde_json::{json, Value};

pub(super) fn le_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

pub(super) fn le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

pub(super) fn le_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn le_u128(bytes: &[u8], off: usize) -> Option<u128> {
    let slice: [u8; 16] = bytes.get(off..off + 16)?.try_into().ok()?;
    Some(u128::from_le_bytes(slice))
}

fn json_u128(val: u128) -> Value {
    u64::try_from(val).map_or_else(|_| json!(val), |n| json!(n))
}

pub fn kelvin_u16_to_celsius(k: u16) -> Option<i64> {
    (200..=500).contains(&k).then(|| i64::from(k) - 273)
}

/// Validates a 512-byte NVMe SMART/Health Information Log (`Log Page 0x02`) and parses all
/// standard NVMe 1.4/2.0 fields.
pub fn parse_nvme_smart_log(buf: &[u8]) -> Result<NvmeSmartLog, String> {
    if buf.len() < 512 {
        return Err(format!(
            "NVMe SMART log buffer truncated ({} < 512 bytes).",
            buf.len()
        ));
    }
    let page = &buf[..512];
    if page[..200].iter().all(|&b| b == 0) {
        return Err("NVMe SMART log page is all zeros.".into());
    }
    let composite_temp_k = le_u16(page, 1).ok_or("Missing composite temperature.")?;
    let mut temp_sensors_c = [None; 8];
    for (idx, slot) in temp_sensors_c.iter_mut().enumerate() {
        if let Some(k) = le_u16(page, 200 + idx * 2) {
            *slot = kelvin_u16_to_celsius(k);
        }
    }

    Ok(NvmeSmartLog {
        critical_warning: page[0],
        composite_temp_k,
        composite_temp_c: kelvin_u16_to_celsius(composite_temp_k),
        available_spare: page[3],
        available_spare_threshold: page[4],
        percentage_used: page[5],
        data_units_read: le_u128(page, 32).ok_or("Missing data_units_read.")?,
        data_units_written: le_u128(page, 48).ok_or("Missing data_units_written.")?,
        host_reads: le_u128(page, 64).ok_or("Missing host_reads.")?,
        host_writes: le_u128(page, 80).ok_or("Missing host_writes.")?,
        controller_busy_time: le_u128(page, 96).ok_or("Missing controller_busy_time.")?,
        power_cycles: le_u128(page, 112).ok_or("Missing power_cycles.")?,
        power_on_hours: le_u128(page, 128).ok_or("Missing power_on_hours.")?,
        unsafe_shutdowns: le_u128(page, 144).ok_or("Missing unsafe_shutdowns.")?,
        media_errors: le_u128(page, 160).ok_or("Missing media_errors.")?,
        num_err_log_entries: le_u128(page, 176).ok_or("Missing num_err_log_entries.")?,
        warning_temp_time: le_u32(page, 192).ok_or("Missing warning_temp_time.")?,
        critical_temp_time: le_u32(page, 196).ok_or("Missing critical_temp_time.")?,
        temp_sensors_c,
    })
}

pub(super) fn has_valid_dev_prefix(dev: &str) -> Option<&str> {
    if !dev.starts_with("/dev/") || dev.len() > 128 || dev.contains('\0') {
        return None;
    }
    let rest = &dev["/dev/".len()..];
    if rest.is_empty()
        || rest.contains('/')
        || rest == "."
        || rest == ".."
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    if matches!(
        rest,
        "mem"
            | "kmem"
            | "port"
            | "null"
            | "zero"
            | "full"
            | "random"
            | "urandom"
            | "shm"
            | "fd"
            | "pts"
            | "stdin"
            | "stdout"
            | "stderr"
    ) || rest.starts_with("tty")
    {
        return None;
    }
    Some(rest)
}

/// Strictly validates `/dev/nvme<digits>n<digits>` whole-namespace block device paths.
pub fn validate_nvme_block_device_path(dev: &str) -> bool {
    let Some(name) = has_valid_dev_prefix(dev) else {
        return false;
    };
    let Some(tail) = name.strip_prefix("nvme") else {
        return false;
    };
    let Some((ctrl_idx, ns_idx)) = tail.split_once('n') else {
        return false;
    };
    !ctrl_idx.is_empty()
        && ctrl_idx.bytes().all(|b| b.is_ascii_digit())
        && !ns_idx.is_empty()
        && ns_idx.bytes().all(|b| b.is_ascii_digit())
}

/// Returns the NVMe controller node stem for a whole namespace path (`/dev/nvme0n1` -> `/dev/nvme0`).
pub fn nvme_controller_stem(dev: &str) -> Option<&str> {
    if !validate_nvme_block_device_path(dev) {
        return None;
    }
    let tail = &dev["/dev/nvme".len()..];
    let n_pos = tail.find('n')?;
    Some(&dev[.."/dev/nvme".len() + n_pos])
}

/// Builds a `smartctl -j`-compatible NVMe snapshot using parsed `NvmeSmartLog` and sysfs
/// fallback metadata (used when full Identify Controller 4K buffers are unavailable).
pub fn build_nvme_smart_snapshot_from_log(
    device_name: &str,
    log: &NvmeSmartLog,
    meta: &LinuxDiskMeta,
    now_unix: i64,
) -> Value {
    let model = meta
        .model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("NVMe SSD");
    let mut log_obj = json!({
        "nsid": -1,
        "critical_warning": log.critical_warning,
        "available_spare": log.available_spare,
        "available_spare_threshold": log.available_spare_threshold,
        "percentage_used": log.percentage_used,
        "data_units_read": json_u128(log.data_units_read),
        "data_units_written": json_u128(log.data_units_written),
        "host_reads": json_u128(log.host_reads),
        "host_writes": json_u128(log.host_writes),
        "controller_busy_time": json_u128(log.controller_busy_time),
        "power_cycles": json_u128(log.power_cycles),
        "power_on_hours": json_u128(log.power_on_hours),
        "unsafe_shutdowns": json_u128(log.unsafe_shutdowns),
        "media_errors": json_u128(log.media_errors),
        "num_err_log_entries": json_u128(log.num_err_log_entries),
        "warning_temp_time": log.warning_temp_time,
        "critical_comp_time": log.critical_temp_time
    });
    if let Some(c) = log.composite_temp_c {
        log_obj["temperature"] = json!(c);
    }
    let active_sensors = log.active_temp_sensors_c();
    if !active_sensors.is_empty() {
        log_obj["temperature_sensors"] = json!(active_sensors);
    }

    let mut out = json!({
        "json_format_version": [1, 0],
        "smartctl": {
            "exit_status": 0,
            "native_ioctl": true,
            "provider": "linux_nvme_ioctl"
        },
        "local_time": { "time_t": now_unix },
        "device": {
            "name": device_name,
            "info_name": device_name,
            "type": "nvme",
            "protocol": "NVMe"
        },
        "model_name": model,
        "rotation_rate": 0,
        "smart_support": { "available": true, "enabled": true },
        "smart_status": {
            "passed": log.critical_warning == 0,
            "nvme": { "value": log.critical_warning }
        },
        "nvme_smart_health_information_log": log_obj,
        "power_cycle_count": json_u128(log.power_cycles),
        "power_on_time": { "hours": json_u128(log.power_on_hours) },
        "trim": { "supported": true }
    });
    if let Some(sn) = meta
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out["serial_number"] = json!(sn);
    }
    if let Some(fw) = meta
        .firmware
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out["firmware_version"] = json!(fw);
    }
    if let Some(bytes) = meta.disk_bytes.filter(|&b| b > 0) {
        out["user_capacity"] = json!({ "bytes": bytes });
    }
    if let Some(c) = log.composite_temp_c {
        out["temperature"] = json!({ "current": c });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kelvin_conversion_rejects_out_of_range_values() {
        assert_eq!(kelvin_u16_to_celsius(199), None);
        assert_eq!(kelvin_u16_to_celsius(273), Some(0));
        assert_eq!(kelvin_u16_to_celsius(313), Some(40));
        assert_eq!(kelvin_u16_to_celsius(501), None);
    }

    #[test]
    fn parse_nvme_smart_log_rejects_truncated_and_zeroed_pages() {
        assert!(parse_nvme_smart_log(&[1u8; 511]).is_err());
        let mut zeros = vec![0u8; 512];
        assert!(parse_nvme_smart_log(&zeros).is_err());

        zeros[0] = 0x04; // reliability_degraded
        zeros[1..3].copy_from_slice(&310u16.to_le_bytes());
        zeros[3] = 95;
        zeros[4] = 10;
        zeros[5] = 12;
        zeros[200..202].copy_from_slice(&315u16.to_le_bytes());
        let parsed = parse_nvme_smart_log(&zeros).expect("valid log page");
        assert_eq!(parsed.composite_temp_c, Some(37));
        assert_eq!(parsed.temp_sensors_1_to_4_c(), [Some(42), None, None, None]);
        assert!(parsed.critical_warning_flags().reliability_degraded);
    }

    #[test]
    fn nvme_path_validation_and_stem_reject_partitions_char_nodes_and_specials() {
        assert!(validate_nvme_block_device_path("/dev/nvme0n1"));
        assert!(!validate_nvme_block_device_path("/dev/nvme0"));
        assert!(!validate_nvme_block_device_path("/dev/nvme0n1p1"));
        assert!(!validate_nvme_block_device_path("/dev/mem"));
        assert_eq!(nvme_controller_stem("/dev/nvme1n2"), Some("/dev/nvme1"));
        assert_eq!(nvme_controller_stem("/dev/sda"), None);
    }
}
