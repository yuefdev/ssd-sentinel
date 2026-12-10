//! Native Linux read-only NVMe (`NVME_IOCTL_ADMIN_CMD`) & ATA (`SG_IO`) SMART telemetry.
//!
//! Safety guarantees:
//! - Strictly read-only (`OpenOptions::read(true)` / `O_RDONLY`, Read Data / Get Log Page / Identify only).
//! - Rejects non-`/dev/` paths, traversal, special device nodes (`/dev/mem`, `/dev/kmem`,
//!   `/dev/port`, `/dev/tty*`, `/dev/null`, ...), char devices (`/dev/nvme0`), and partitions
//!   before issuing any system call, and enforces post-open `fstat` `S_IFBLK` on the opened fd.
//! - Retains automatic fallback to `smartctl` (and `usb_bridge`) for USB bridges, RAID HBAs,
//!   unprivileged sessions (`EACCES`/`EPERM`), unsupported ioctls (`ENOTTY`/`EINVAL`), or
//!   malformed/checksum-invalid SMART payloads.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartBlockKind {
    Nvme,
    Ata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeFallbackReason {
    InvalidDevice,
    NotBlockDevice,
    PermissionDenied,
    UnsupportedIoctl,
    InvalidPayload,
    BridgeRequiresSmartctl,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeFailure {
    pub reason: NativeFallbackReason,
    pub detail: String,
}

impl NativeFailure {
    pub fn new(reason: NativeFallbackReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum NativeSmartProbe {
    Snapshot(Value),
    Fallback(NativeFailure),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LinuxDiskMeta {
    pub device_path: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub disk_bytes: Option<u64>,
    pub rotational: Option<u64>,
    pub bus_type: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CriticalWarningFlags {
    pub raw: u8,
    pub available_spare_below_threshold: bool,
    pub temperature_exceeded: bool,
    pub reliability_degraded: bool,
    pub read_only_mode: bool,
    pub volatile_memory_backup_failed: bool,
}

impl CriticalWarningFlags {
    pub fn from_byte(raw: u8) -> Self {
        Self {
            raw,
            available_spare_below_threshold: (raw & 0x01) != 0,
            temperature_exceeded: (raw & 0x02) != 0,
            reliability_degraded: (raw & 0x04) != 0,
            read_only_mode: (raw & 0x08) != 0,
            volatile_memory_backup_failed: (raw & 0x10) != 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvmeSmartLog {
    pub critical_warning: u8,
    pub composite_temp_k: u16,
    pub composite_temp_c: Option<i64>,
    pub available_spare: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    pub data_units_read: u128,
    pub data_units_written: u128,
    pub host_reads: u128,
    pub host_writes: u128,
    pub controller_busy_time: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
    pub num_err_log_entries: u128,
    pub warning_temp_time: u32,
    pub critical_temp_time: u32,
    pub temp_sensors_c: [Option<i64>; 8],
}

impl NvmeSmartLog {
    pub fn critical_warning_flags(&self) -> CriticalWarningFlags {
        CriticalWarningFlags::from_byte(self.critical_warning)
    }

    pub fn data_units_read_bytes(&self) -> Option<u128> {
        self.data_units_read.checked_mul(512_000)
    }

    pub fn data_units_written_bytes(&self) -> Option<u128> {
        self.data_units_written.checked_mul(512_000)
    }

    pub fn temp_sensors_1_to_4_c(&self) -> [Option<i64>; 4] {
        [
            self.temp_sensors_c[0],
            self.temp_sensors_c[1],
            self.temp_sensors_c[2],
            self.temp_sensors_c[3],
        ]
    }

    pub fn active_temp_sensors_c(&self) -> Vec<i64> {
        self.temp_sensors_c.iter().flatten().copied().collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtaSmartAttribute {
    pub id: u8,
    pub name: &'static str,
    pub flags: u16,
    pub value: u8,
    pub worst: u8,
    pub thresh: u8,
    pub raw_bytes: [u8; 6],
    pub raw_u48: u64,
    pub when_failed: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtaSmartData {
    pub revision: u16,
    pub attributes: Vec<AtaSmartAttribute>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtaIdentifyInfo {
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub smart_supported: bool,
    pub smart_enabled: bool,
    pub trim_supported: bool,
    pub rotation_rate: Option<u64>,
    pub user_capacity_bytes: Option<u64>,
    pub wwn_hex: Option<String>,
}

fn le_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn le_u64(bytes: &[u8], off: usize) -> Option<u64> {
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

/// Validates an ATA-8 512-byte SMART Data or Thresholds sector checksum (sum mod 256 == 0).
pub fn verify_ata_smart_checksum(buf: &[u8]) -> bool {
    let Some(page) = buf.get(..512) else {
        return false;
    };
    page.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

pub fn ata_attribute_name(id: u8) -> &'static str {
    match id {
        1 => "Raw_Read_Error_Rate",
        2 => "Throughput_Performance",
        3 => "Spin_Up_Time",
        4 => "Start_Stop_Count",
        5 => "Reallocated_Sector_Ct",
        7 => "Seek_Error_Rate",
        8 => "Seek_Time_Performance",
        9 => "Power_On_Hours",
        10 => "Spin_Retry_Count",
        12 => "Power_Cycle_Count",
        169 => "Remaining_Lifetime_Perc",
        173 => "Wear_Leveling_Count",
        177 => "Wear_Leveling_Count",
        184 => "End-to-End_Error",
        187 => "Reported_Uncorrect",
        188 => "Command_Time_Out",
        190 => "Airflow_Temperature_Cel",
        191 => "G-Sense_Error_Rate",
        192 => "Power-Off_Retract_Count",
        193 => "Load_Cycle_Count",
        194 => "Temperature_Celsius",
        196 => "Reallocated_Event_Count",
        197 => "Current_Pending_Sector",
        198 => "Offline_Uncorrectable",
        199 => "UDMA_CRC_Error_Count",
        202 => "Percent_Lifetime_Remain",
        231 => "SSD_Life_Left",
        233 => "Media_Wearout_Indicator",
        241 => "Total_LBAs_Written",
        242 => "Total_LBAs_Read",
        _ => "Vendor_Specific",
    }
}

/// Parses 512-byte ATA SMART Read Data (`0xB0`/`0xD0`) and optional SMART Read Thresholds
/// (`0xB0`/`0xD1`), enforcing checksum validity on every supplied page.
pub fn parse_ata_smart_data(
    data_512: &[u8],
    thresholds_512: Option<&[u8]>,
) -> Result<AtaSmartData, String> {
    if data_512.len() < 512 {
        return Err(format!(
            "ATA SMART data sector truncated ({} < 512 bytes).",
            data_512.len()
        ));
    }
    if !verify_ata_smart_checksum(data_512) {
        return Err("ATA SMART data sector checksum mismatch.".into());
    }
    if data_512[..362].iter().all(|&b| b == 0) {
        return Err("ATA SMART data sector contains no telemetry.".into());
    }

    let mut thresh_map: HashMap<u8, u8> = HashMap::new();
    if let Some(th) = thresholds_512 {
        if th.len() < 512 {
            return Err(format!(
                "ATA SMART thresholds sector truncated ({} < 512 bytes).",
                th.len()
            ));
        }
        if !verify_ata_smart_checksum(th) {
            return Err("ATA SMART thresholds sector checksum mismatch.".into());
        }
        for i in 0..30 {
            let off = 2 + i * 12;
            let id = th[off];
            if id != 0 {
                thresh_map.insert(id, th[off + 1]);
            }
        }
    }

    let revision = le_u16(data_512, 0).unwrap_or(0);
    let mut attributes = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        let id = data_512[off];
        if id == 0 {
            continue;
        }
        let flags = le_u16(data_512, off + 1).unwrap_or(0);
        let value = data_512[off + 3];
        let worst = data_512[off + 4];
        let raw_bytes = [
            data_512[off + 5],
            data_512[off + 6],
            data_512[off + 7],
            data_512[off + 8],
            data_512[off + 9],
            data_512[off + 10],
        ];
        let raw_u48 = u64::from_le_bytes([
            raw_bytes[0],
            raw_bytes[1],
            raw_bytes[2],
            raw_bytes[3],
            raw_bytes[4],
            raw_bytes[5],
            0,
            0,
        ]);
        let thresh = thresh_map.get(&id).copied().unwrap_or(0);
        let when_failed = if thresh > 0 && thresh <= 253 && value <= thresh {
            "now"
        } else {
            ""
        };
        attributes.push(AtaSmartAttribute {
            id,
            name: ata_attribute_name(id),
            flags,
            value,
            worst,
            thresh,
            raw_bytes,
            raw_u48,
            when_failed,
        });
    }

    if attributes.is_empty() {
        return Err("ATA SMART attribute table is empty.".into());
    }

    Ok(AtaSmartData {
        revision,
        attributes,
    })
}

fn decode_ata_swapped_ascii(bytes: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(bytes.len());
    for pair in bytes.as_chunks::<2>().0 {
        let a = pair[1];
        let b = pair[0];
        if (0x20..=0x7e).contains(&a) {
            out.push(a);
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b);
        }
    }
    let s = String::from_utf8(out).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Decodes a 512-byte ATA IDENTIFY DEVICE (`0xEC`) response.
pub fn parse_ata_identify(buf: &[u8]) -> Option<AtaIdentifyInfo> {
    if buf.len() < 512 || buf[..512].iter().all(|&b| b == 0) {
        return None;
    }
    let serial = decode_ata_swapped_ascii(&buf[20..40]);
    let firmware = decode_ata_swapped_ascii(&buf[46..54]);
    let model = decode_ata_swapped_ascii(&buf[54..94]);
    let w82 = le_u16(buf, 164).unwrap_or(0);
    let w83 = le_u16(buf, 166).unwrap_or(0);
    let w85 = le_u16(buf, 170).unwrap_or(0);
    let w169 = le_u16(buf, 338).unwrap_or(0);
    let w217 = le_u16(buf, 434).unwrap_or(0);

    let lba48_supported = (w83 & (1 << 10)) != 0;
    let max_lba = if lba48_supported {
        le_u64(buf, 200).map(|v| v & 0x0000_FFFF_FFFF_FFFF)
    } else {
        le_u32(buf, 120).map(u64::from)
    };
    let user_capacity_bytes = max_lba.filter(|&s| s > 0).and_then(|s| s.checked_mul(512));

    let rotation_rate = match w217 {
        1 => Some(0),
        0x0401..=0xFFFE => Some(u64::from(w217)),
        _ => None,
    };

    let w108 = le_u16(buf, 216).unwrap_or(0);
    let wwn_hex = if (w108 >> 12) == 0b0101 {
        let w109 = le_u16(buf, 218).unwrap_or(0);
        let w110 = le_u16(buf, 220).unwrap_or(0);
        let w111 = le_u16(buf, 222).unwrap_or(0);
        Some(format!("{w108:04x}{w109:04x}{w110:04x}{w111:04x}"))
    } else {
        None
    };

    Some(AtaIdentifyInfo {
        model,
        serial,
        firmware,
        smart_supported: (w82 & 1) != 0,
        smart_enabled: (w85 & 1) != 0,
        trim_supported: (w169 & 1) != 0,
        rotation_rate,
        user_capacity_bytes,
        wwn_hex,
    })
}

/// Decodes an ATA Status Return descriptor (`0x09`) inside SCSI Descriptor Format Sense Data
/// (`0x72` / `0x73`) returned from `SMART RETURN STATUS` (`0xB0`/`0xDA`).
pub fn parse_ata_return_status_sense(sense: &[u8]) -> Option<bool> {
    if sense.len() < 8 {
        return None;
    }
    let response_code = sense[0] & 0x7f;
    if response_code != 0x72 && response_code != 0x73 {
        return None;
    }
    let add_len = usize::from(sense[7]);
    let limit = (8 + add_len).min(sense.len());
    let mut off = 8usize;
    while off + 2 <= limit {
        let desc_code = sense[off];
        let desc_add_len = usize::from(sense[off + 1]);
        let desc_total = 2 + desc_add_len;
        if off + desc_total > limit {
            break;
        }
        if desc_code == 0x09 && desc_total >= 14 {
            let lba_mid = sense[off + 9];
            let lba_high = sense[off + 11];
            if lba_mid == 0x4F && lba_high == 0xC2 {
                return Some(true);
            }
            if lba_mid == 0xF4 && lba_high == 0x2C {
                return Some(false);
            }
            return None;
        }
        if desc_total == 0 {
            break;
        }
        off += desc_total;
    }
    None
}

fn has_valid_dev_prefix(dev: &str) -> Option<&str> {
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

/// Strictly validates `/dev/sd<letters>` whole-disk ATA/SCSI block device paths.
pub fn validate_ata_block_device_path(dev: &str) -> bool {
    let Some(name) = has_valid_dev_prefix(dev) else {
        return false;
    };
    let Some(letters) = name.strip_prefix("sd") else {
        return false;
    };
    (1..=4).contains(&letters.len()) && letters.bytes().all(|b| b.is_ascii_lowercase())
}

/// Classifies a Linux whole-disk block device allowed for native read-only SMART ioctls.
pub fn validate_smart_block_device_path(dev: &str) -> Option<SmartBlockKind> {
    if validate_nvme_block_device_path(dev) {
        Some(SmartBlockKind::Nvme)
    } else if validate_ata_block_device_path(dev) {
        Some(SmartBlockKind::Ata)
    } else {
        None
    }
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

/// Converts parsed `AtaSmartData` + optional `AtaIdentifyInfo` and kernel inventory metadata
/// into the canonical `smartctl -j` JSON schema consumed by `model::normalise_with_mode`.
pub fn build_ata_smart_snapshot(
    device_name: &str,
    data: &AtaSmartData,
    identify: Option<&AtaIdentifyInfo>,
    return_status_passed: Option<bool>,
    meta: &LinuxDiskMeta,
    now_unix: i64,
) -> Value {
    let model = identify
        .and_then(|id| id.model.as_deref())
        .or(meta.model.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ATA Block Device");
    let serial = identify
        .and_then(|id| id.serial.as_deref())
        .or(meta.serial.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let firmware = identify
        .and_then(|id| id.firmware.as_deref())
        .or(meta.firmware.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rotation_rate = identify
        .and_then(|id| id.rotation_rate)
        .or(match meta.rotational {
            Some(0) => Some(0),
            Some(1) => Some(7200),
            _ => None,
        });
    let capacity_bytes = identify
        .and_then(|id| id.user_capacity_bytes)
        .or(meta.disk_bytes);

    let mut temp_c: Option<i64> = None;
    let mut poh_hours: Option<u64> = None;
    let mut cycles: Option<u64> = None;
    let mut table = Vec::with_capacity(data.attributes.len());

    for attr in &data.attributes {
        if matches!(attr.id, 190 | 194) {
            let candidate = attr.raw_bytes[0];
            if (1..=125).contains(&candidate) && (attr.id == 194 || temp_c.is_none()) {
                temp_c = Some(i64::from(candidate));
            }
        }
        if attr.id == 9 {
            let hours = if attr.raw_u48 > 1_000_000 {
                u64::from(u32::from_le_bytes([
                    attr.raw_bytes[0],
                    attr.raw_bytes[1],
                    attr.raw_bytes[2],
                    attr.raw_bytes[3],
                ]))
            } else {
                attr.raw_u48
            };
            poh_hours = Some(hours);
        }
        if attr.id == 12 {
            cycles = Some(attr.raw_u48);
        }

        let (raw_value_json, raw_string) = if matches!(attr.id, 190 | 194)
            && (1..=125).contains(&attr.raw_bytes[0])
            && attr.raw_u48 > 255
        {
            (u64::from(attr.raw_bytes[0]), attr.raw_bytes[0].to_string())
        } else {
            (attr.raw_u48, attr.raw_u48.to_string())
        };

        table.push(json!({
            "id": attr.id,
            "name": attr.name,
            "value": attr.value,
            "worst": attr.worst,
            "thresh": attr.thresh,
            "flags": {
                "value": attr.flags,
                "prefailure": (attr.flags & 0x01) != 0
            },
            "when_failed": attr.when_failed,
            "raw": {
                "value": raw_value_json,
                "string": raw_string
            }
        }));
    }

    let threshold_failed = data.attributes.iter().any(|a| a.when_failed == "now");
    let passed = return_status_passed.unwrap_or(!threshold_failed) && !threshold_failed;

    let mut out = json!({
        "json_format_version": [1, 0],
        "smartctl": {
            "exit_status": 0,
            "native_ioctl": true,
            "provider": "linux_sg_ata_ioctl"
        },
        "local_time": { "time_t": now_unix },
        "device": {
            "name": device_name,
            "info_name": device_name,
            "type": "sat",
            "protocol": "ATA"
        },
        "model_name": model,
        "smart_support": {
            "available": identify.is_none_or(|id| id.smart_supported),
            "enabled": identify.is_none_or(|id| id.smart_enabled)
        },
        "smart_status": { "passed": passed },
        "ata_smart_data": {
            "revision": data.revision
        },
        "ata_smart_attributes": {
            "revision": data.revision,
            "table": table
        }
    });
    if let Some(sn) = serial {
        out["serial_number"] = json!(sn);
    }
    if let Some(fw) = firmware {
        out["firmware_version"] = json!(fw);
    }
    if let Some(rr) = rotation_rate {
        out["rotation_rate"] = json!(rr);
    }
    if let Some(bytes) = capacity_bytes.filter(|&b| b > 0) {
        out["user_capacity"] = json!({ "bytes": bytes });
    }
    if let Some(t) = temp_c {
        out["temperature"] = json!({ "current": t });
    }
    if let Some(h) = poh_hours {
        out["power_on_time"] = json!({ "hours": h });
    }
    if let Some(c) = cycles {
        out["power_cycle_count"] = json!(c);
    }
    if let Some(id) = identify {
        out["trim"] = json!({ "supported": id.trim_supported });
        if let Some(wwn) = &id.wwn_hex {
            out["wwn_hex"] = json!(wwn);
        }
    }
    out
}

/// Abstracted session handle over an already validated block device node (`S_IFBLK`).
pub trait NativeSmartSession {
    fn read_nvme_identify_ctrl(&mut self) -> Result<Vec<u8>, NativeFailure>;
    fn read_nvme_namespace_id(&mut self) -> u32;
    fn read_nvme_identify_ns(&mut self, nsid: u32) -> Option<Vec<u8>>;
    fn read_nvme_log_page(
        &mut self,
        log_id: u8,
        nsid: u32,
        len: usize,
    ) -> Result<Vec<u8>, NativeFailure>;
    fn read_ata_identify(&mut self) -> Option<Vec<u8>>;
    fn read_ata_smart_data(&mut self) -> Result<Vec<u8>, NativeFailure>;
    fn read_ata_smart_thresholds(&mut self) -> Result<Option<Vec<u8>>, NativeFailure>;
    fn read_ata_smart_return_status(&mut self) -> Option<bool>;
}

pub trait NativeIoctlOpener {
    fn open_session(
        &self,
        device: &str,
        kind: SmartBlockKind,
    ) -> Result<Box<dyn NativeSmartSession>, NativeFailure>;
}

pub fn probe_native_smart_with_opener(
    device: &str,
    explicit_kind: Option<&str>,
    meta: &LinuxDiskMeta,
    include_nvme_logs: bool,
    opener: &dyn NativeIoctlOpener,
) -> NativeSmartProbe {
    if meta.bus_type == Some(7) || meta.bus_type == Some(8) {
        return NativeSmartProbe::Fallback(NativeFailure::new(
            NativeFallbackReason::BridgeRequiresSmartctl,
            "USB/RAID bridge requires smartctl.",
        ));
    }
    if let Some(k) = explicit_kind {
        let lower = k.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "auto" | "nvme" | "sat" | "ata" | "scsi") {
            return NativeSmartProbe::Fallback(NativeFailure::new(
                NativeFallbackReason::BridgeRequiresSmartctl,
                format!("Explicit bridge/RAID device type '{k}' uses smartctl."),
            ));
        }
    }

    let Some(block_kind) = validate_smart_block_device_path(device) else {
        return NativeSmartProbe::Fallback(NativeFailure::new(
            NativeFallbackReason::InvalidDevice,
            format!("Device '{device}' is not a direct /dev/nvme*n* or /dev/sd* whole-disk node."),
        ));
    };

    let mut session = match opener.open_session(device, block_kind) {
        Ok(sess) => sess,
        Err(fail) => return NativeSmartProbe::Fallback(fail),
    };

    let now = chrono::Utc::now().timestamp();
    match block_kind {
        SmartBlockKind::Nvme => {
            let nsid = session.read_nvme_namespace_id();
            let mut smart_log = Err(NativeFailure::new(
                NativeFallbackReason::UnsupportedIoctl,
                "NVMe Log Page 0x02 not queried.",
            ));
            for try_nsid in [0xFFFF_FFFFu32, nsid, 0u32] {
                let res = session.read_nvme_log_page(0x02, try_nsid, 512);
                let retry_on_invalid = matches!(
                    &res,
                    Err(NativeFailure {
                        reason: NativeFallbackReason::UnsupportedIoctl,
                        ..
                    })
                );
                smart_log = res;
                if smart_log.is_ok() || !retry_on_invalid {
                    break;
                }
            }
            let log_buf = match smart_log {
                Ok(buf) => buf,
                Err(fail) => return NativeSmartProbe::Fallback(fail),
            };
            let parsed_log = match parse_nvme_smart_log(&log_buf) {
                Ok(parsed) => parsed,
                Err(detail) => {
                    return NativeSmartProbe::Fallback(NativeFailure::new(
                        NativeFallbackReason::InvalidPayload,
                        detail,
                    ));
                }
            };

            let ctrl = session.read_nvme_identify_ctrl().ok();
            let ns = session.read_nvme_identify_ns(nsid);
            let mut snap = if let Some(ctrl_buf) = ctrl.as_deref() {
                crate::platform::build_nvme_smart_snapshot(
                    device,
                    ctrl_buf,
                    ns.as_deref(),
                    &log_buf,
                    meta.disk_bytes,
                    now,
                )
                .unwrap_or_else(|| {
                    build_nvme_smart_snapshot_from_log(device, &parsed_log, meta, now)
                })
            } else {
                build_nvme_smart_snapshot_from_log(device, &parsed_log, meta, now)
            };

            snap["smartctl"]["native_fallback"] = json!(false);
            snap["smartctl"]["native_ioctl"] = json!(true);
            snap["smartctl"]["provider"] = json!("linux_nvme_ioctl");
            if snap["serial_number"]
                .as_str()
                .is_none_or(|s| s.trim().is_empty())
            {
                if let Some(sn) = meta
                    .serial
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    snap["serial_number"] = json!(sn);
                }
            }

            if include_nvme_logs {
                let error_log = session.read_nvme_log_page(0x01, 0xFFFF_FFFF, 1024).ok();
                let self_test_log = session.read_nvme_log_page(0x06, 0xFFFF_FFFF, 564).ok();
                if let Some(logs_val) = crate::platform::build_nvme_logs_snapshot(
                    error_log.as_deref(),
                    self_test_log.as_deref(),
                ) {
                    if let Some(el) = logs_val.get("nvme_error_information_log") {
                        snap["nvme_error_information_log"] = el.clone();
                    }
                    if let Some(st) = logs_val.get("nvme_self_test_log") {
                        snap["nvme_self_test_log"] = st.clone();
                    }
                }
            }

            NativeSmartProbe::Snapshot(snap)
        }
        SmartBlockKind::Ata => {
            let data_buf = match session.read_ata_smart_data() {
                Ok(buf) => buf,
                Err(fail) => return NativeSmartProbe::Fallback(fail),
            };
            let thresholds_buf = match session.read_ata_smart_thresholds() {
                Ok(th) => th,
                Err(NativeFailure {
                    reason: NativeFallbackReason::PermissionDenied,
                    detail,
                }) => {
                    return NativeSmartProbe::Fallback(NativeFailure::new(
                        NativeFallbackReason::PermissionDenied,
                        detail,
                    ));
                }
                Err(_) => None,
            };
            let parsed_data = match parse_ata_smart_data(&data_buf, thresholds_buf.as_deref()) {
                Ok(parsed) => parsed,
                Err(detail) => {
                    return NativeSmartProbe::Fallback(NativeFailure::new(
                        NativeFallbackReason::InvalidPayload,
                        detail,
                    ));
                }
            };
            let identify = session
                .read_ata_identify()
                .and_then(|raw| parse_ata_identify(&raw));
            let return_status_passed = session.read_ata_smart_return_status();
            let snap = build_ata_smart_snapshot(
                device,
                &parsed_data,
                identify.as_ref(),
                return_status_passed,
                meta,
                now,
            );
            NativeSmartProbe::Snapshot(snap)
        }
    }
}

/// Attempts native ioctl telemetry first and cleanly invokes `fallback_smartctl` whenever the
/// native path declines (invalid/non-block path, `EPERM`/`EACCES`, `ENOTTY`, USB/RAID bridge, or
/// invalid checksum).
pub fn probe_or_fallback_smart<F>(
    device: &str,
    explicit_kind: Option<&str>,
    meta: &LinuxDiskMeta,
    opener: &dyn NativeIoctlOpener,
    fallback_smartctl: F,
) -> Result<Value, String>
where
    F: FnOnce(&NativeFailure) -> Result<Value, String>,
{
    match probe_native_smart_with_opener(device, explicit_kind, meta, false, opener) {
        NativeSmartProbe::Snapshot(snap) => Ok(snap),
        NativeSmartProbe::Fallback(reason) => fallback_smartctl(&reason),
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::unix::io::AsRawFd;

    // `_IO('N', 0x40)` from <linux/nvme_ioctl.h>
    const NVME_IOCTL_ID: libc::c_ulong = 0x0000_4E40;
    // `_IOWR('N', 0x41, struct nvme_passthru_cmd)` (72 bytes) from <linux/nvme_ioctl.h>
    pub(super) const NVME_IOCTL_ADMIN_CMD: libc::c_ulong = 0xC048_4E41;
    // `SG_IO` (`0x2285`) from <scsi/sg.h>
    const SG_IO_IOCTL: libc::c_ulong = 0x2285;
    const SG_DXFER_FROM_DEV: libc::c_int = -3;
    const SG_DXFER_NONE: libc::c_int = -1;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct NvmePassthruCmd {
        pub opcode: u8,
        pub flags: u8,
        pub rsvd1: u16,
        pub nsid: u32,
        pub cdw2: u32,
        pub cdw3: u32,
        pub metadata: u64,
        pub addr: u64,
        pub metadata_len: u32,
        pub data_len: u32,
        pub cdw10: u32,
        pub cdw11: u32,
        pub cdw12: u32,
        pub cdw13: u32,
        pub cdw14: u32,
        pub cdw15: u32,
        pub timeout_ms: u32,
        pub result: u32,
    }

    #[repr(C)]
    pub(super) struct SgIoHdr {
        interface_id: libc::c_int,
        dxfer_direction: libc::c_int,
        cmd_len: libc::c_uchar,
        mx_sb_len: libc::c_uchar,
        iovec_count: libc::c_ushort,
        dxfer_len: libc::c_uint,
        dxferp: *mut libc::c_void,
        cmdp: *mut libc::c_uchar,
        sbp: *mut libc::c_uchar,
        timeout: libc::c_uint,
        flags: libc::c_uint,
        pack_id: libc::c_int,
        usr_ptr: *mut libc::c_void,
        status: libc::c_uchar,
        masked_status: libc::c_uchar,
        msg_status: libc::c_uchar,
        sb_len_wr: libc::c_uchar,
        host_status: libc::c_ushort,
        driver_status: libc::c_ushort,
        resid: libc::c_int,
        duration: libc::c_uint,
        info: libc::c_uint,
    }

    fn classify_os_error(err: &std::io::Error, ctx: &str) -> NativeFailure {
        let code = err.raw_os_error().unwrap_or(0);
        let reason = match code {
            libc::EACCES | libc::EPERM => NativeFallbackReason::PermissionDenied,
            _ => NativeFallbackReason::UnsupportedIoctl,
        };
        NativeFailure::new(reason, format!("{ctx}: {err}"))
    }

    struct LinuxDeviceSession {
        file: File,
    }

    impl LinuxDeviceSession {
        fn nvme_admin_cmd_read(
            &self,
            opcode: u8,
            nsid: u32,
            cdw10: u32,
            len: usize,
        ) -> Result<Vec<u8>, NativeFailure> {
            let mut buf = vec![0u8; len];
            let mut cmd = NvmePassthruCmd {
                opcode,
                nsid,
                addr: buf.as_mut_ptr() as usize as u64,
                data_len: len as u32,
                cdw10,
                timeout_ms: 5_000,
                ..Default::default()
            };
            let rc = loop {
                let r = unsafe {
                    libc::ioctl(self.file.as_raw_fd(), NVME_IOCTL_ADMIN_CMD as _, &mut cmd)
                };
                if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r;
            };
            if rc < 0 {
                return Err(classify_os_error(
                    &std::io::Error::last_os_error(),
                    "NVME_IOCTL_ADMIN_CMD failed",
                ));
            }
            if rc > 0 {
                return Err(NativeFailure::new(
                    NativeFallbackReason::UnsupportedIoctl,
                    format!("NVME_IOCTL_ADMIN_CMD returned NVMe status 0x{rc:x}."),
                ));
            }
            Ok(buf)
        }

        fn sg_io_ata16_pio_in(
            &self,
            feature: u8,
            lba_mid: u8,
            lba_high: u8,
            command: u8,
        ) -> Result<Vec<u8>, NativeFailure> {
            let mut buf = vec![0u8; 512];
            let mut sense = [0u8; 32];
            // SAT ATA PASS-THROUGH(16): PIO Data-In (protocol=4), T_DIR=1 | BYT_BLOK=1 | T_LENGTH=2
            let mut cdb: [u8; 16] = [
                0x85,
                4 << 1,
                0x0E,
                0,
                feature,
                0,
                1,
                0,
                0,
                0,
                lba_mid,
                0,
                lba_high,
                0,
                command,
                0,
            ];
            let mut hdr = SgIoHdr {
                interface_id: i32::from(b'S'),
                dxfer_direction: SG_DXFER_FROM_DEV,
                cmd_len: 16,
                mx_sb_len: sense.len() as u8,
                iovec_count: 0,
                dxfer_len: buf.len() as u32,
                dxferp: buf.as_mut_ptr().cast(),
                cmdp: cdb.as_mut_ptr(),
                sbp: sense.as_mut_ptr(),
                timeout: 5_000,
                flags: 0,
                pack_id: 0,
                usr_ptr: std::ptr::null_mut(),
                status: 0,
                masked_status: 0,
                msg_status: 0,
                sb_len_wr: 0,
                host_status: 0,
                driver_status: 0,
                resid: 0,
                duration: 0,
                info: 0,
            };
            let rc = loop {
                let r = unsafe { libc::ioctl(self.file.as_raw_fd(), SG_IO_IOCTL as _, &mut hdr) };
                if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break r;
            };
            if rc != 0 {
                return Err(classify_os_error(
                    &std::io::Error::last_os_error(),
                    "SG_IO ATA PASS-THROUGH failed",
                ));
            }
            if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 || hdr.resid > 0 {
                return Err(NativeFailure::new(
                    NativeFallbackReason::UnsupportedIoctl,
                    format!(
                        "SG_IO ATA PASS-THROUGH completion error (status={}, host={}, driver={}, resid={}).",
                        hdr.status, hdr.host_status, hdr.driver_status, hdr.resid
                    ),
                ));
            }
            Ok(buf)
        }
    }

    impl NativeSmartSession for LinuxDeviceSession {
        fn read_nvme_identify_ctrl(&mut self) -> Result<Vec<u8>, NativeFailure> {
            self.nvme_admin_cmd_read(0x06, 0, 1, 4096)
        }

        fn read_nvme_namespace_id(&mut self) -> u32 {
            let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), NVME_IOCTL_ID as _) };
            if rc > 0 {
                rc as u32
            } else {
                1
            }
        }

        fn read_nvme_identify_ns(&mut self, nsid: u32) -> Option<Vec<u8>> {
            self.nvme_admin_cmd_read(0x06, nsid.max(1), 0, 4096).ok()
        }

        fn read_nvme_log_page(
            &mut self,
            log_id: u8,
            nsid: u32,
            len: usize,
        ) -> Result<Vec<u8>, NativeFailure> {
            let numdl = ((len / 4).saturating_sub(1) as u32) << 16;
            let cdw10 = numdl | u32::from(log_id);
            self.nvme_admin_cmd_read(0x02, nsid, cdw10, len)
        }

        fn read_ata_identify(&mut self) -> Option<Vec<u8>> {
            self.sg_io_ata16_pio_in(0, 0, 0, 0xEC).ok()
        }

        fn read_ata_smart_data(&mut self) -> Result<Vec<u8>, NativeFailure> {
            self.sg_io_ata16_pio_in(0xD0, 0x4F, 0xC2, 0xB0)
        }

        fn read_ata_smart_thresholds(&mut self) -> Result<Option<Vec<u8>>, NativeFailure> {
            self.sg_io_ata16_pio_in(0xD1, 0x4F, 0xC2, 0xB0).map(Some)
        }

        fn read_ata_smart_return_status(&mut self) -> Option<bool> {
            let mut sense = [0u8; 32];
            // Non-Data SMART RETURN STATUS (protocol=3 << 1 = 0x06, CK_COND=1 = 0x20)
            let mut cdb: [u8; 16] = [
                0x85,
                3 << 1,
                0x20,
                0,
                0xDA,
                0,
                0,
                0,
                0,
                0,
                0x4F,
                0,
                0xC2,
                0,
                0xB0,
                0,
            ];
            let mut hdr = SgIoHdr {
                interface_id: i32::from(b'S'),
                dxfer_direction: SG_DXFER_NONE,
                cmd_len: 16,
                mx_sb_len: sense.len() as u8,
                iovec_count: 0,
                dxfer_len: 0,
                dxferp: std::ptr::null_mut(),
                cmdp: cdb.as_mut_ptr(),
                sbp: sense.as_mut_ptr(),
                timeout: 5_000,
                flags: 0,
                pack_id: 0,
                usr_ptr: std::ptr::null_mut(),
                status: 0,
                masked_status: 0,
                msg_status: 0,
                sb_len_wr: 0,
                host_status: 0,
                driver_status: 0,
                resid: 0,
                duration: 0,
                info: 0,
            };
            let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), SG_IO_IOCTL as _, &mut hdr) };
            if rc != 0 || hdr.host_status != 0 {
                return None;
            }
            let sb_len = usize::from(hdr.sb_len_wr).min(sense.len());
            parse_ata_return_status_sense(&sense[..sb_len])
        }
    }

    pub struct LinuxKernelIoctlOpener;

    impl NativeIoctlOpener for LinuxKernelIoctlOpener {
        fn open_session(
            &self,
            device: &str,
            _kind: SmartBlockKind,
        ) -> Result<Box<dyn NativeSmartSession>, NativeFailure> {
            if !crate::linux_priv::is_valid_block_dev_path(device)
                || validate_smart_block_device_path(device).is_none()
            {
                return Err(NativeFailure::new(
                    NativeFallbackReason::InvalidDevice,
                    format!("Rejected unsafe or non-SMART block path: {device}"),
                ));
            }
            let file = OpenOptions::new().read(true).open(device).map_err(|e| {
                classify_os_error(&e, &format!("Failed read-only open of {device}"))
            })?;
            crate::linux_priv::ensure_fd_is_block_device(&file, device).map_err(|detail| {
                NativeFailure::new(NativeFallbackReason::NotBlockDevice, detail)
            })?;
            Ok(Box::new(LinuxDeviceSession { file }))
        }
    }

    /// Executes native Linux SMART `ioctl` telemetry directly in-process (requires root or
    /// user block device permissions; performs `S_IFBLK` and path safety checks).
    pub fn query_native_smart_direct(
        device: &str,
        explicit_kind: Option<&str>,
        meta: &LinuxDiskMeta,
        include_nvme_logs: bool,
    ) -> NativeSmartProbe {
        probe_native_smart_with_opener(
            device,
            explicit_kind,
            meta,
            include_nvme_logs,
            &LinuxKernelIoctlOpener,
        )
    }

    /// Queries native Linux NVMe Log Pages `0x01` (Error Info) & `0x06` (Self-Test) directly.
    pub fn query_native_nvme_logs_direct(device: &str) -> Result<Value, String> {
        if !validate_nvme_block_device_path(device) {
            return Err(format!("Invalid NVMe block device path: {device}"));
        }
        let opener = LinuxKernelIoctlOpener;
        let mut sess = opener
            .open_session(device, SmartBlockKind::Nvme)
            .map_err(|f| f.detail)?;
        let err_log = sess.read_nvme_log_page(0x01, 0xFFFF_FFFF, 1024).ok();
        let st_log = sess.read_nvme_log_page(0x06, 0xFFFF_FFFF, 564).ok();
        let mut snap =
            crate::platform::build_nvme_logs_snapshot(err_log.as_deref(), st_log.as_deref())
                .ok_or_else(|| "Native NVMe logs unavailable.".to_string())?;
        snap["smartctl"]["native_fallback"] = json!(false);
        snap["smartctl"]["native_ioctl"] = json!(true);
        snap["smartctl"]["provider"] = json!("linux_nvme_ioctl");
        Ok(snap)
    }

    /// Queries native Linux SMART telemetry using either direct block access or the already
    /// authenticated Polkit `--privileged-helper`, cleanly returning `Fallback` if unavailable.
    pub fn query_native_smart(
        device: &str,
        explicit_kind: Option<&str>,
        meta: &LinuxDiskMeta,
        include_nvme_logs: bool,
    ) -> NativeSmartProbe {
        if validate_smart_block_device_path(device).is_none() {
            return NativeSmartProbe::Fallback(NativeFailure::new(
                NativeFallbackReason::InvalidDevice,
                format!("Device '{device}' is outside /dev/nvme*n* / /dev/sd* allowlist."),
            ));
        }
        if crate::linux_priv::has_direct_device_access(device) {
            return query_native_smart_direct(device, explicit_kind, meta, include_nvme_logs);
        }
        if crate::linux_priv::is_helper_active() {
            match crate::linux_priv::call(crate::linux_priv::HelperOp::NativeSmartQuery {
                device: device.to_owned(),
                kind: explicit_kind.map(str::to_owned),
                meta: serde_json::to_value(meta).ok(),
                include_logs: include_nvme_logs,
            }) {
                Ok(val) => return NativeSmartProbe::Snapshot(val),
                Err(detail) => {
                    return NativeSmartProbe::Fallback(NativeFailure::new(
                        NativeFallbackReason::UnsupportedIoctl,
                        detail,
                    ));
                }
            }
        }
        NativeSmartProbe::Fallback(NativeFailure::new(
            NativeFallbackReason::PermissionDenied,
            format!("No direct read permission on {device} and Polkit helper is inactive."),
        ))
    }

    pub fn query_native_nvme_logs(device: &str) -> Result<Value, String> {
        if !validate_nvme_block_device_path(device) {
            return Err(format!("Invalid NVMe block device path: {device}"));
        }
        if crate::linux_priv::has_direct_device_access(device) {
            return query_native_nvme_logs_direct(device);
        }
        if crate::linux_priv::is_helper_active() {
            return crate::linux_priv::call(crate::linux_priv::HelperOp::NativeNvmeLogsQuery {
                device: device.to_owned(),
            });
        }
        Err(format!(
            "No direct read permission on {device} and Polkit helper is inactive."
        ))
    }

    #[cfg(test)]
    pub(super) fn linux_abi_layout_check() {
        assert_eq!(std::mem::size_of::<NvmePassthruCmd>(), 72);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<SgIoHdr>(), 88);
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    query_native_nvme_logs, query_native_nvme_logs_direct, query_native_smart,
    query_native_smart_direct, LinuxKernelIoctlOpener,
};

#[cfg(not(target_os = "linux"))]
pub fn query_native_smart_direct(
    _device: &str,
    _explicit_kind: Option<&str>,
    _meta: &LinuxDiskMeta,
    _include_nvme_logs: bool,
) -> NativeSmartProbe {
    NativeSmartProbe::Fallback(NativeFailure::new(
        NativeFallbackReason::UnsupportedIoctl,
        "Native Linux SMART ioctls are only supported on Linux.",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn query_native_smart(
    _device: &str,
    _explicit_kind: Option<&str>,
    _meta: &LinuxDiskMeta,
    _include_nvme_logs: bool,
) -> NativeSmartProbe {
    NativeSmartProbe::Fallback(NativeFailure::new(
        NativeFallbackReason::UnsupportedIoctl,
        "Native Linux SMART ioctls are only supported on Linux.",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn query_native_nvme_logs(_device: &str) -> Result<Value, String> {
    Err("Native Linux NVMe logs ioctl is only supported on Linux.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model;
    use std::cell::RefCell;

    fn make_ata_512_sector(revision: u16, entries: &[(u8, u16, u8, u8, u64)]) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0..2].copy_from_slice(&revision.to_le_bytes());
        for (idx, &(id, flags, val, worst, raw48)) in entries.iter().enumerate() {
            let off = 2 + idx * 12;
            buf[off] = id;
            buf[off + 1..off + 3].copy_from_slice(&flags.to_le_bytes());
            buf[off + 3] = val;
            buf[off + 4] = worst;
            let raw_le = raw48.to_le_bytes();
            buf[off + 5..off + 11].copy_from_slice(&raw_le[..6]);
        }
        let sum = buf[..511].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[511] = 0u8.wrapping_sub(sum);
        buf
    }

    fn make_ata_thresholds_512(entries: &[(u8, u8)]) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0] = 1;
        for (idx, &(id, thresh)) in entries.iter().enumerate() {
            let off = 2 + idx * 12;
            buf[off] = id;
            buf[off + 1] = thresh;
        }
        let sum = buf[..511].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[511] = 0u8.wrapping_sub(sum);
        buf
    }

    fn encode_ata_swapped_field(dst: &mut [u8], text: &str) {
        dst.fill(b' ');
        let bytes = text.as_bytes();
        for (i, chunk) in dst.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let c0 = *bytes.get(i * 2).unwrap_or(&b' ');
            let c1 = *bytes.get(i * 2 + 1).unwrap_or(&b' ');
            chunk[0] = c1;
            chunk[1] = c0;
        }
    }

    fn make_ata_identify_512(
        model: &str,
        serial: &str,
        fw: &str,
        rotation_word: u16,
        sectors_48: u64,
    ) -> [u8; 512] {
        let mut buf = [0u8; 512];
        encode_ata_swapped_field(&mut buf[20..40], serial);
        encode_ata_swapped_field(&mut buf[46..54], fw);
        encode_ata_swapped_field(&mut buf[54..94], model);
        buf[164..166].copy_from_slice(&1u16.to_le_bytes()); // w82: SMART supported
        buf[166..168].copy_from_slice(&(1u16 << 10).to_le_bytes()); // w83: LBA48 supported
        buf[170..172].copy_from_slice(&1u16.to_le_bytes()); // w85: SMART enabled
        buf[200..208].copy_from_slice(&sectors_48.to_le_bytes()); // w100..103: max LBA48
        buf[338..340].copy_from_slice(&1u16.to_le_bytes()); // w169: TRIM supported
        buf[434..436].copy_from_slice(&rotation_word.to_le_bytes());
        buf
    }

    fn make_nvme_smart_512(
        critical: u8,
        temp_k: u16,
        spare: u8,
        spare_thresh: u8,
        used: u8,
        sensors_k: [u16; 8],
    ) -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0] = critical;
        buf[1..3].copy_from_slice(&temp_k.to_le_bytes());
        buf[3] = spare;
        buf[4] = spare_thresh;
        buf[5] = used;
        let units_r: u128 = 1_234_567;
        let units_w: u128 = 98_765_432;
        let h_reads: u128 = 44_000_111;
        let h_writes: u128 = 88_222_333;
        let busy: u128 = 4_200;
        let cycles: u128 = 185;
        let poh: u128 = 1_540;
        let unsafe_sd: u128 = 12;
        let media_err: u128 = 2;
        let err_entries: u128 = 5;
        buf[32..48].copy_from_slice(&units_r.to_le_bytes());
        buf[48..64].copy_from_slice(&units_w.to_le_bytes());
        buf[64..80].copy_from_slice(&h_reads.to_le_bytes());
        buf[80..96].copy_from_slice(&h_writes.to_le_bytes());
        buf[96..112].copy_from_slice(&busy.to_le_bytes());
        buf[112..128].copy_from_slice(&cycles.to_le_bytes());
        buf[128..144].copy_from_slice(&poh.to_le_bytes());
        buf[144..160].copy_from_slice(&unsafe_sd.to_le_bytes());
        buf[160..176].copy_from_slice(&media_err.to_le_bytes());
        buf[176..192].copy_from_slice(&err_entries.to_le_bytes());
        buf[192..196].copy_from_slice(&17u32.to_le_bytes()); // warning_temp_time
        buf[196..200].copy_from_slice(&3u32.to_le_bytes()); // critical_temp_time
        for (i, &sk) in sensors_k.iter().enumerate() {
            buf[200 + i * 2..202 + i * 2].copy_from_slice(&sk.to_le_bytes());
        }
        buf
    }

    #[test]
    fn nvme_smart_log_parser_extracts_all_fields_sensors_and_multi_tb_counters() {
        let huge_units_w: u128 = 4_000_000_000; // > 2 PB written (> 32-bit byte count)
        let mut buf = make_nvme_smart_512(
            0x0B, // spare + temp + read_only
            316,  // 43 °C
            88,
            10,
            14,
            [314, 320, 0, 298, 0, 0, 0, 0],
        );
        buf[48..64].copy_from_slice(&huge_units_w.to_le_bytes());

        let parsed = parse_nvme_smart_log(&buf).expect("valid 512B NVMe SMART log");
        let flags = parsed.critical_warning_flags();
        assert_eq!(parsed.critical_warning, 0x0B);
        assert!(flags.available_spare_below_threshold);
        assert!(flags.temperature_exceeded);
        assert!(!flags.reliability_degraded);
        assert!(flags.read_only_mode);
        assert!(!flags.volatile_memory_backup_failed);
        assert_eq!(parsed.composite_temp_c, Some(43));
        assert_eq!(parsed.available_spare, 88);
        assert_eq!(parsed.available_spare_threshold, 10);
        assert_eq!(parsed.percentage_used, 14);
        assert_eq!(parsed.data_units_read, 1_234_567);
        assert_eq!(parsed.data_units_read_bytes(), Some(1_234_567 * 512_000));
        assert_eq!(parsed.data_units_written, huge_units_w);
        assert_eq!(
            parsed.data_units_written_bytes(),
            huge_units_w.checked_mul(512_000)
        );
        assert_eq!(parsed.host_reads, 44_000_111);
        assert_eq!(parsed.host_writes, 88_222_333);
        assert_eq!(parsed.controller_busy_time, 4_200);
        assert_eq!(parsed.power_cycles, 185);
        assert_eq!(parsed.power_on_hours, 1_540);
        assert_eq!(parsed.unsafe_shutdowns, 12);
        assert_eq!(parsed.media_errors, 2);
        assert_eq!(parsed.num_err_log_entries, 5);
        assert_eq!(parsed.warning_temp_time, 17);
        assert_eq!(parsed.critical_temp_time, 3);
        assert_eq!(
            parsed.temp_sensors_1_to_4_c(),
            [Some(41), Some(47), None, Some(25)]
        );
        assert_eq!(parsed.active_temp_sensors_c(), vec![41, 47, 25]);
    }

    #[test]
    fn nvme_smart_log_kelvin_bounds_and_normalise_health_scoring() {
        assert_eq!(kelvin_u16_to_celsius(0), None);
        assert_eq!(kelvin_u16_to_celsius(199), None);
        assert_eq!(kelvin_u16_to_celsius(273), Some(0));
        assert_eq!(kelvin_u16_to_celsius(312), Some(39));
        assert_eq!(kelvin_u16_to_celsius(500), Some(227));
        assert_eq!(kelvin_u16_to_celsius(501), None);

        assert!(parse_nvme_smart_log(&[0u8; 511]).is_err());
        assert!(parse_nvme_smart_log(&[0u8; 512]).is_err());

        let mut healthy_buf = make_nvme_smart_512(0, 311, 100, 10, 7, [311, 0, 0, 0, 0, 0, 0, 0]);
        // Zero media errors / error entries for clean "ok" status
        healthy_buf[160..176].copy_from_slice(&0u128.to_le_bytes());
        healthy_buf[176..192].copy_from_slice(&0u128.to_le_bytes());
        let parsed = parse_nvme_smart_log(&healthy_buf).unwrap();
        let meta = LinuxDiskMeta {
            device_path: "/dev/nvme0n1".into(),
            model: Some("Samsung SSD 990 PRO 2TB".into()),
            serial: Some("S69ENX0T123456".into()),
            firmware: Some("4B2QJXD7".into()),
            disk_bytes: Some(2_000_398_934_016),
            rotational: Some(0),
            bus_type: Some(17),
        };
        let snap =
            build_nvme_smart_snapshot_from_log("/dev/nvme0n1", &parsed, &meta, 1_700_000_000);
        let disk = model::normalise_with_mode(&snap, false);
        assert_eq!(disk.kind, "NVMe SSD");
        assert!(!disk.read_incomplete);
        assert_eq!(disk.health.percent, Some(93));
        assert_eq!(disk.health.status, "ok");
        assert_eq!(disk.metrics["temperature_c"], 38);
        assert_eq!(disk.metrics["power_on_hours"], 1_540);
    }

    #[test]
    fn ata_smart_checksum_parser_and_identify_decode_cleanly() {
        let mut data = make_ata_512_sector(
            16,
            &[
                (5, 0x0033, 100, 100, 0),
                (9, 0x0032, 99, 99, 1_250),
                (12, 0x0032, 99, 99, 88),
                (177, 0x0013, 94, 94, 6),
                (187, 0x0032, 100, 100, 0),
                (194, 0x0022, 63, 55, 0x002D_0015_0025), // 37 C low byte + min/max
                (197, 0x0012, 100, 100, 0),
                (198, 0x0010, 100, 100, 0),
                (241, 0x0032, 99, 99, 2_000_000),
                (242, 0x0032, 99, 99, 1_000_000),
            ],
        );
        let thresholds = make_ata_thresholds_512(&[(5, 10), (177, 10), (194, 0)]);

        assert!(verify_ata_smart_checksum(&data));
        assert!(verify_ata_smart_checksum(&thresholds));

        let parsed = parse_ata_smart_data(&data, Some(&thresholds)).expect("valid ATA SMART");
        assert_eq!(parsed.revision, 16);
        assert_eq!(parsed.attributes.len(), 10);
        assert_eq!(parsed.attributes[3].id, 177);
        assert_eq!(parsed.attributes[3].thresh, 10);
        assert_eq!(parsed.attributes[3].when_failed, "");

        let id_raw = make_ata_identify_512(
            "Samsung SSD 870 EVO 1TB",
            "S625NJ0R00001",
            "SVT02B6Q",
            1, // SSD
            1_953_525_168,
        );
        let identify = parse_ata_identify(&id_raw).expect("valid IDENTIFY");
        assert_eq!(identify.model.as_deref(), Some("Samsung SSD 870 EVO 1TB"));
        assert_eq!(identify.serial.as_deref(), Some("S625NJ0R00001"));
        assert_eq!(identify.rotation_rate, Some(0));
        assert!(identify.trim_supported);

        let snap = build_ata_smart_snapshot(
            "/dev/sda",
            &parsed,
            Some(&identify),
            Some(true),
            &LinuxDiskMeta::default(),
            1_700_000_000,
        );
        let disk = model::normalise_with_mode(&snap, false);
        assert_eq!(disk.kind, "SATA SSD");
        assert_eq!(disk.health.percent, Some(94));
        assert_eq!(disk.health.status, "ok");
        assert_eq!(disk.metrics["temperature_c"], 37);
        assert_eq!(disk.metrics["power_on_hours"], 1_250);
        assert_eq!(
            disk.metrics["written_bytes"],
            (2_000_000u64 * 512).to_string()
        );

        // Single-bit checksum corruption must reject the sector cleanly
        data[10] ^= 0x01;
        assert!(!verify_ata_smart_checksum(&data));
        assert!(parse_ata_smart_data(&data, Some(&thresholds)).is_err());

        // Corrupted threshold checksum also rejects cleanly
        let mut bad_th = thresholds;
        bad_th[5] ^= 0x80;
        let good_data = make_ata_512_sector(16, &[(5, 0x0033, 100, 100, 0)]);
        assert!(parse_ata_smart_data(&good_data, Some(&bad_th)).is_err());
    }

    #[test]
    fn ata_return_status_sense_parser_decodes_good_and_exceeded_descriptors() {
        let mut good_sense = [0u8; 24];
        good_sense[0] = 0x72;
        good_sense[7] = 14;
        good_sense[8] = 0x09;
        good_sense[9] = 0x0C;
        good_sense[17] = 0x4F;
        good_sense[19] = 0xC2;
        assert_eq!(parse_ata_return_status_sense(&good_sense), Some(true));

        let mut fail_sense = good_sense;
        fail_sense[17] = 0xF4;
        fail_sense[19] = 0x2C;
        assert_eq!(parse_ata_return_status_sense(&fail_sense), Some(false));

        assert_eq!(parse_ata_return_status_sense(&[0x70, 0, 0]), None);
    }

    struct MockSession {
        fail_nvme: Option<NativeFailure>,
        fail_ata: Option<NativeFailure>,
        nvme_log: Option<Vec<u8>>,
        ata_data: Option<Vec<u8>>,
        ata_th: Option<Vec<u8>>,
        ata_id: Option<Vec<u8>>,
    }

    impl NativeSmartSession for MockSession {
        fn read_nvme_identify_ctrl(&mut self) -> Result<Vec<u8>, NativeFailure> {
            Err(NativeFailure::new(
                NativeFallbackReason::UnsupportedIoctl,
                "omit ctrl",
            ))
        }
        fn read_nvme_namespace_id(&mut self) -> u32 {
            1
        }
        fn read_nvme_identify_ns(&mut self, _nsid: u32) -> Option<Vec<u8>> {
            None
        }
        fn read_nvme_log_page(
            &mut self,
            _log_id: u8,
            _nsid: u32,
            _len: usize,
        ) -> Result<Vec<u8>, NativeFailure> {
            if let Some(err) = &self.fail_nvme {
                return Err(err.clone());
            }
            self.nvme_log.clone().ok_or_else(|| {
                NativeFailure::new(NativeFallbackReason::UnsupportedIoctl, "no mock log")
            })
        }
        fn read_ata_identify(&mut self) -> Option<Vec<u8>> {
            self.ata_id.clone()
        }
        fn read_ata_smart_data(&mut self) -> Result<Vec<u8>, NativeFailure> {
            if let Some(err) = &self.fail_ata {
                return Err(err.clone());
            }
            self.ata_data.clone().ok_or_else(|| {
                NativeFailure::new(NativeFallbackReason::UnsupportedIoctl, "no ata data")
            })
        }
        fn read_ata_smart_thresholds(&mut self) -> Result<Option<Vec<u8>>, NativeFailure> {
            Ok(self.ata_th.clone())
        }
        fn read_ata_smart_return_status(&mut self) -> Option<bool> {
            Some(true)
        }
    }

    struct MockOpener {
        open_result: RefCell<Option<Result<MockSession, NativeFailure>>>,
    }

    impl NativeIoctlOpener for MockOpener {
        fn open_session(
            &self,
            _device: &str,
            _kind: SmartBlockKind,
        ) -> Result<Box<dyn NativeSmartSession>, NativeFailure> {
            match self.open_result.borrow_mut().take().expect("mock opener") {
                Ok(sess) => Ok(Box::new(sess)),
                Err(fail) => Err(fail),
            }
        }
    }

    #[test]
    fn safe_device_path_validation_blocks_dangerous_nodes_and_falls_back_cleanly() {
        for bad in [
            "/dev/mem",
            "/dev/kmem",
            "/dev/port",
            "/dev/tty0",
            "/dev/ttyS0",
            "/dev/null",
            "/dev/nvme0",
            "/dev/nvme0n1p1",
            "/dev/sda1",
            "/dev/../etc/passwd",
            "/tmp/fake_disk",
            "",
        ] {
            assert_eq!(
                validate_smart_block_device_path(bad),
                None,
                "expected '{bad}' to be rejected"
            );
        }
        assert_eq!(
            validate_smart_block_device_path("/dev/nvme0n1"),
            Some(SmartBlockKind::Nvme)
        );
        assert_eq!(
            validate_smart_block_device_path("/dev/sda"),
            Some(SmartBlockKind::Ata)
        );
        assert_eq!(nvme_controller_stem("/dev/nvme0n1"), Some("/dev/nvme0"));

        // Mock ENOTTY / EPERM cleanly falls back to smartctl without error
        for reason in [
            NativeFallbackReason::PermissionDenied,
            NativeFallbackReason::UnsupportedIoctl,
        ] {
            let opener = MockOpener {
                open_result: RefCell::new(Some(Err(NativeFailure::new(reason, "mock errno")))),
            };
            let mut fell_back = false;
            let res = probe_or_fallback_smart(
                "/dev/nvme0n1",
                None,
                &LinuxDiskMeta::default(),
                &opener,
                |_why| {
                    fell_back = true;
                    Ok(json!({ "smartctl": { "exit_status": 0 }, "source": "smartctl_fallback" }))
                },
            )
            .expect("fallback succeeds");
            assert!(fell_back);
            assert_eq!(res["source"], "smartctl_fallback");
        }

        // Native NVMe ioctl succeeds with zero smartctl fallback calls
        let smart_buf = make_nvme_smart_512(0, 305, 100, 10, 2, [0; 8]);
        let opener = MockOpener {
            open_result: RefCell::new(Some(Ok(MockSession {
                fail_nvme: None,
                fail_ata: None,
                nvme_log: Some(smart_buf.to_vec()),
                ata_data: None,
                ata_th: None,
                ata_id: None,
            }))),
        };
        let mut called_fallback = false;
        let meta = LinuxDiskMeta {
            device_path: "/dev/nvme0n1".into(),
            model: Some("Mock NVMe 1TB".into()),
            ..Default::default()
        };
        let snap = probe_or_fallback_smart("/dev/nvme0n1", None, &meta, &opener, |_| {
            called_fallback = true;
            Err("unexpected fallback".into())
        })
        .expect("native path succeeds");
        assert!(!called_fallback);
        assert_eq!(snap["smartctl"]["provider"], "linux_nvme_ioctl");
        assert_eq!(snap["smartctl"]["native_ioctl"], true);
    }

    #[test]
    fn nvme_critical_warning_and_spare_threshold_trigger_critical_health() {
        let mut crit_buf = make_nvme_smart_512(0x04, 320, 100, 10, 15, [0; 8]);
        crit_buf[160..176].copy_from_slice(&0u128.to_le_bytes());
        crit_buf[176..192].copy_from_slice(&0u128.to_le_bytes());
        let parsed_crit = parse_nvme_smart_log(&crit_buf).unwrap();
        assert!(parsed_crit.critical_warning_flags().reliability_degraded);
        let snap_crit = build_nvme_smart_snapshot_from_log(
            "/dev/nvme0n1",
            &parsed_crit,
            &LinuxDiskMeta::default(),
            1_700_000_000,
        );
        assert_eq!(model::normalise(&snap_crit).health.status, "critical");

        let mut spare_buf = make_nvme_smart_512(0x00, 310, 8, 10, 20, [0; 8]);
        spare_buf[160..176].copy_from_slice(&0u128.to_le_bytes());
        spare_buf[176..192].copy_from_slice(&0u128.to_le_bytes());
        let parsed_spare = parse_nvme_smart_log(&spare_buf).unwrap();
        let snap_spare = build_nvme_smart_snapshot_from_log(
            "/dev/nvme0n1",
            &parsed_spare,
            &LinuxDiskMeta::default(),
            1_700_000_000,
        );
        assert_eq!(model::normalise(&snap_spare).health.status, "critical");
    }

    #[test]
    fn hdd_ata_smart_attributes_score_with_normalise() {
        let data = make_ata_512_sector(
            16,
            &[
                (5, 0x0033, 100, 100, 0),
                (7, 0x000f, 95, 90, 0),
                (9, 0x0032, 92, 92, 8_400),
                (10, 0x0013, 100, 100, 0),
                (12, 0x0032, 99, 99, 312),
                (194, 0x0022, 66, 55, 34),
                (196, 0x0032, 100, 100, 0),
                (197, 0x0012, 100, 100, 0),
                (198, 0x0010, 100, 100, 0),
            ],
        );
        let th = make_ata_thresholds_512(&[(5, 36), (10, 97), (197, 0), (198, 0)]);
        let parsed = parse_ata_smart_data(&data, Some(&th)).unwrap();
        let identify = parse_ata_identify(&make_ata_identify_512(
            "WDC WD20EZBX-00AYRA0",
            "WD-WMC1234567",
            "01.01A01",
            7200,
            3_907_029_168,
        ))
        .unwrap();
        assert_eq!(identify.rotation_rate, Some(7200));

        let snap = build_ata_smart_snapshot(
            "/dev/sdb",
            &parsed,
            Some(&identify),
            Some(true),
            &LinuxDiskMeta::default(),
            1_700_000_000,
        );
        let disk = model::normalise(&snap);
        assert_eq!(disk.kind, "HDD");
        assert_eq!(disk.health.percent, Some(100));
        assert_eq!(disk.health.status, "ok");
        assert_eq!(disk.metrics["temperature_c"], 34);
    }

    #[test]
    fn usb_and_raid_bridges_and_corrupt_ata_checksum_fall_back_cleanly() {
        // USB (bus_type=7) & RAID (bus_type=8) bypass native ioctls immediately without opening
        for bus in [7u64, 8u64] {
            let meta = LinuxDiskMeta {
                device_path: "/dev/sdb".into(),
                bus_type: Some(bus),
                ..Default::default()
            };
            let opener = MockOpener {
                open_result: RefCell::new(None),
            };
            let mut fell_back = false;
            let res = probe_or_fallback_smart("/dev/sdb", None, &meta, &opener, |why| {
                fell_back = true;
                assert_eq!(why.reason, NativeFallbackReason::BridgeRequiresSmartctl);
                Ok(json!({ "source": "smartctl_bridge" }))
            })
            .unwrap();
            assert!(fell_back);
            assert_eq!(res["source"], "smartctl_bridge");
        }

        // Explicit `-d sntjmicron` / `-d megaraid,0` declines native ioctl in favor of smartctl
        let opener = MockOpener {
            open_result: RefCell::new(None),
        };
        let mut fell_back = false;
        let _ = probe_or_fallback_smart(
            "/dev/sdb",
            Some("sntjmicron"),
            &LinuxDiskMeta::default(),
            &opener,
            |why| {
                fell_back = true;
                assert_eq!(why.reason, NativeFallbackReason::BridgeRequiresSmartctl);
                Ok(json!({ "ok": true }))
            },
        )
        .unwrap();
        assert!(fell_back);

        // Corrupted ATA SMART checksum mid-session cleanly triggers smartctl fallback
        let mut bad_ata = make_ata_512_sector(16, &[(5, 0x0033, 100, 100, 0)]);
        bad_ata[511] ^= 0xff;
        let opener = MockOpener {
            open_result: RefCell::new(Some(Ok(MockSession {
                fail_nvme: None,
                fail_ata: None,
                nvme_log: None,
                ata_data: Some(bad_ata.to_vec()),
                ata_th: None,
                ata_id: None,
            }))),
        };
        let mut fell_back_corrupt = false;
        let out = probe_or_fallback_smart(
            "/dev/sda",
            None,
            &LinuxDiskMeta::default(),
            &opener,
            |why| {
                fell_back_corrupt = true;
                assert_eq!(why.reason, NativeFallbackReason::InvalidPayload);
                Ok(json!({ "source": "smartctl_checksum_fallback" }))
            },
        )
        .unwrap();
        assert!(fell_back_corrupt);
        assert_eq!(out["source"], "smartctl_checksum_fallback");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_opener_enforces_s_ifblk_and_kernel_struct_layout() {
        linux_impl::linux_abi_layout_check();
        let opener = LinuxKernelIoctlOpener;
        // Regular file in tempdir must fail validate_smart_block_device_path immediately
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let err = opener
            .open_session(&tmp.path().to_string_lossy(), SmartBlockKind::Nvme)
            .err()
            .expect("regular file rejected");
        assert_eq!(err.reason, NativeFallbackReason::InvalidDevice);

        // Existing non-block /dev/null must also fail before or at S_IFBLK
        let devnull_err = opener
            .open_session("/dev/null", SmartBlockKind::Ata)
            .err()
            .expect("/dev/null rejected");
        assert_eq!(devnull_err.reason, NativeFallbackReason::InvalidDevice);

        // Even ensure_fd_is_block_device alone rejects non-block fds (char dev & regular file)
        assert!(
            crate::linux_priv::ensure_fd_is_block_device(tmp.as_file(), "/dev/nvme0n1").is_err()
        );
        if let Ok(null_f) = std::fs::File::open("/dev/null") {
            assert!(crate::linux_priv::ensure_fd_is_block_device(&null_f, "/dev/null").is_err());
        }
    }
}
