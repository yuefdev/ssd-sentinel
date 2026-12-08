use crate::{
    model::{Alert, Disk},
    process,
};
use serde_json::{json, Value};
#[cfg(windows)]
use std::sync::atomic::Ordering;
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};

pub fn system_executable(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join("System32")
        .join(name)
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux_priv::is_elevated()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

pub fn is_valid_volume_id(id: &str) -> bool {
    #[cfg(windows)]
    {
        id.len() == 1 && id.as_bytes()[0].is_ascii_uppercase()
    }
    #[cfg(not(windows))]
    {
        (id.len() == 1 && id.as_bytes()[0].is_ascii_uppercase())
            || (id.starts_with('/') && !id.contains('\0') && !id.split('/').any(|c| c == ".."))
    }
}

pub fn normalize_volume_id(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('/') {
        let stripped = t.trim_end_matches('/');
        if stripped.is_empty() {
            "/".to_owned()
        } else {
            stripped.to_owned()
        }
    } else {
        t.trim_end_matches(':').to_ascii_uppercase()
    }
}

pub fn powershell(
    mode: &str,
    args: &[String],
    cancel: &AtomicBool,
    seconds: u64,
) -> Result<Value, String> {
    if !matches!(mode, "Inventory" | "Performance" | "ReTrim") {
        return Err("Geçersiz Windows sorgusu.".into());
    }
    let mut file = tempfile::Builder::new()
        .suffix(".ps1")
        .tempfile()
        .map_err(|e| e.to_string())?;
    file.write_all(include_bytes!("../../tools/windows_metrics.ps1"))
        .map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;
    let mut command: Vec<String> = [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    command.extend([
        file.path().to_string_lossy().into_owned(),
        "-Mode".into(),
        mode.into(),
    ]);
    command.extend_from_slice(args);
    let result = process::run(
        &system_executable("WindowsPowerShell/v1.0/powershell.exe"),
        &command,
        Duration::from_secs(seconds),
        cancel,
    )?;
    if result.code != 0 {
        return Err(result.stderr.chars().take(1200).collect());
    }
    let mut value: Value = serde_json::from_str(result.stdout.trim())
        .map_err(|e| format!("Windows çıktısı okunamadı: {e}"))?;
    if mode == "Inventory" {
        let output = value["trim_output"].as_str().unwrap_or("");
        value["trim_enabled"] = output
            .lines()
            .find(|s| s.contains("NTFS DisableDeleteNotify"))
            .and_then(|s| s.split('=').nth(1))
            .and_then(|s| s.trim().chars().next())
            .filter(|c| matches!(c, '0' | '1'))
            .map(|c| json!(c == '0'))
            .unwrap_or(Value::Null);
    }
    Ok(value)
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn clean_ascii(bytes: &[u8]) -> String {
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

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn le_u128(bytes: &[u8], offset: usize) -> Option<u128> {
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

pub fn smart(exe: &Path, args: &[String], cancel: &AtomicBool) -> Result<Value, String> {
    let mut command = vec!["-j".into()];
    command.extend_from_slice(args);
    let direct = process::run(exe, &command, Duration::from_secs(45), cancel);
    #[cfg(target_os = "linux")]
    let direct = {
        let needs_helper = match &direct {
            Err(e) if e != process::CANCELLED => crate::linux_priv::is_helper_active(),
            Ok(out) => {
                if let Ok(val) = serde_json::from_str::<Value>(out.stdout.trim()) {
                    let exit = out.code;
                    (exit & 2 != 0
                        || val
                            .pointer("/smartctl/messages")
                            .and_then(Value::as_array)
                            .is_some_and(|m| {
                                m.iter().any(|x| {
                                    x["string"].as_str().is_some_and(|s| {
                                        s.contains("Permission denied")
                                            || s.contains("Operation not permitted")
                                    })
                                })
                            }))
                        && crate::linux_priv::is_helper_active()
                } else {
                    crate::linux_priv::is_helper_active()
                }
            }
            _ => false,
        };
        if needs_helper {
            if let Some(op) = smart_args_to_helper_op(args) {
                return crate::linux_priv::call(op);
            }
        }
        direct
    };
    let output = direct?;
    let mut value: Value = serde_json::from_str(output.stdout.trim())
        .map_err(|_| format_smartctl_invalid_json_error(output.code, &output.stderr))?;
    if !value.is_object() {
        return Err("SMART çıktısı nesne değil.".into());
    }
    if !value["smartctl"].is_object() {
        value["smartctl"] = json!({});
    }
    value["smartctl"]["exit_status"] = json!(output.code);
    Ok(value)
}

#[cfg(target_os = "linux")]
fn smart_args_to_helper_op(args: &[String]) -> Option<crate::linux_priv::HelperOp> {
    use crate::linux_priv::HelperOp;
    if args.iter().any(|a| a == "--scan-open") {
        return Some(HelperOp::SmartScan { open: true });
    }
    if args.iter().any(|a| a == "--scan") {
        return Some(HelperOp::SmartScan { open: false });
    }
    let device = args.last()?.clone();
    if !device.starts_with("/dev/") {
        return None;
    }
    let device_type = args.windows(2).find(|w| w[0] == "-d").map(|w| w[1].clone());
    if args.iter().any(|a| a == "-X") {
        return Some(HelperOp::SmartSelfTest {
            device,
            device_type,
            mode: "abort".into(),
        });
    }
    if let Some(t_arg) = args
        .windows(2)
        .find(|w| w[0] == "-t")
        .map(|w| w[1].as_str())
    {
        return Some(HelperOp::SmartSelfTest {
            device,
            device_type,
            mode: t_arg.to_owned(),
        });
    }
    if let Some(s_arg) = args
        .windows(2)
        .find(|w| w[0] == "-s")
        .map(|w| w[1].as_str())
    {
        if let Some(lvl_str) = s_arg.strip_prefix("apm,") {
            if let Ok(level) = lvl_str.parse::<u8>() {
                return Some(HelperOp::SmartApm {
                    device,
                    device_type,
                    level,
                });
            }
        }
    }
    let mode = if args.iter().any(|a| a == "-a") {
        "all"
    } else if args.iter().any(|a| a == "-H" || a == "-A") {
        "health"
    } else {
        "info"
    };
    Some(HelperOp::SmartQuery {
        device,
        device_type,
        mode: mode.into(),
    })
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_PropertyW, CM_Get_Parent, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA,
    };
    use windows_sys::Win32::Devices::Properties::DEVPROP_TYPE_UINT32;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, DEVPROPKEY, ERROR_MORE_DATA, GENERIC_READ, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
        FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        NVMeDataTypeIdentify, NVMeDataTypeLogPage, ProtocolTypeNvme,
        StorageAdapterProtocolSpecificProperty, StorageDeviceIdProperty,
        StorageDeviceProtocolSpecificProperty, StorageIdAssocDevice, StorageIdCodeSetAscii,
        StorageIdCodeSetBinary, StorageIdCodeSetUtf8, StorageIdTypeEUI64, StorageIdTypeFCPHName,
        StorageIdTypeScsiNameString, DISK_EXTENT, DISK_PERFORMANCE, DRIVE_LAYOUT_INFORMATION_EX,
        GUID_DEVINTERFACE_DISK, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_PERFORMANCE,
        IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_DEVICE_ID_DESCRIPTOR, STORAGE_DEVICE_NUMBER,
        STORAGE_IDENTIFIER, STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_DATA_DESCRIPTOR,
        STORAGE_PROTOCOL_SPECIFIC_DATA, STORAGE_WRITE_CACHE_PROPERTY, VOLUME_DISK_EXTENTS,
    };
    use windows_sys::Win32::System::Power::{
        GetPwrCapabilities, PowerGetActiveScheme, PowerReadACValueIndex, SYSTEM_POWER_CAPABILITIES,
    };
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FILE_DEVICE_DISK: u32 = 7;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub struct OwnedHandle(pub HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedDevInfo(HDEVINFO);
    impl Drop for OwnedDevInfo {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != -1isize {
                unsafe {
                    SetupDiDestroyDeviceInfoList(self.0);
                }
            }
        }
    }

    struct OwnedService(SC_HANDLE);
    impl Drop for OwnedService {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    pub fn open_device(path: &str, access: u32) -> Option<OwnedHandle> {
        let w = wide(path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            None
        } else {
            Some(OwnedHandle(h))
        }
    }

    fn utf16_z(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn c_str(buf: &[u8], offset: u32) -> String {
        let off = offset as usize;
        if off == 0 || off >= buf.len() {
            return String::new();
        }
        let end = buf[off..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| off + p)
            .unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[off..end]).trim().to_owned()
    }

    fn read_reg_dword(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        sub: &str,
        name: &str,
    ) -> Option<u32> {
        let sub_w = wide(sub);
        let name_w = wide(name);
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                hkey,
                sub_w.as_ptr(),
                name_w.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut val as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(val)
    }

    fn reg_sz_exists(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        sub: &str,
        name: &str,
    ) -> bool {
        read_reg_sz(hkey, sub, name).is_some()
    }

    fn read_reg_sz(
        hkey: windows_sys::Win32::System::Registry::HKEY,
        sub: &str,
        name: &str,
    ) -> Option<String> {
        let sub_w = wide(sub);
        let name_w = wide(name);
        let mut buf = [0u16; 512];
        let mut size: u32 = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                hkey,
                sub_w.as_ptr(),
                name_w.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc != 0 || size <= 2 {
            return None;
        }
        let chars = (size as usize / 2).min(buf.len());
        let text = utf16_z(&buf[..chars]);
        (!text.is_empty()).then_some(text)
    }

    fn service_running(name: &str) -> Option<bool> {
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return None;
        }
        let _scm = OwnedService(scm);
        let name_w = wide(name);
        let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            return None;
        }
        let _svc = OwnedService(svc);
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        let ok = unsafe { QueryServiceStatus(svc, &mut status) };
        (ok != 0).then_some(status.dwCurrentState == SERVICE_RUNNING)
    }

    fn read_aspm_ac() -> Option<u32> {
        let mut scheme: *mut GUID = null_mut();
        if unsafe { PowerGetActiveScheme(null_mut(), &mut scheme) } != 0 || scheme.is_null() {
            return None;
        }
        let sub_pcie = GUID::from_u128(0x501a4d13_42af_4429_9fd1_a8218c268e20);
        let aspm = GUID::from_u128(0xee12f906_d277_404b_b6da_e5fa1a576df5);
        let mut val: u32 = 0;
        let rc = unsafe { PowerReadACValueIndex(null_mut(), scheme, &sub_pcie, &aspm, &mut val) };
        unsafe {
            LocalFree(scheme.cast());
        }
        (rc == 0).then_some(val)
    }

    fn devnode_u32(inst: u32, pid: u32) -> Option<u32> {
        let key = DEVPROPKEY {
            fmtid: GUID::from_u128(0x3AB22E31_8264_4B4E_9AF5_A8D2D8E33E62),
            pid,
        };
        let mut ptype = 0u32;
        let mut buf = [0u8; 4];
        let mut len = 4u32;
        let rc = unsafe {
            CM_Get_DevNode_PropertyW(inst, &key, &mut ptype, buf.as_mut_ptr(), &mut len, 0)
        };
        (rc == 0 && ptype == DEVPROP_TYPE_UINT32 && len == 4).then(|| u32::from_ne_bytes(buf))
    }

    fn query_pcie_parent(dev_inst: u32) -> Option<Value> {
        let mut current = dev_inst;
        for _ in 0..3 {
            let mut parent = 0u32;
            if unsafe { CM_Get_Parent(&mut parent, current, 0) } != 0 {
                return None;
            }
            if let (Some(cg), Some(cw), Some(mg), Some(mw)) = (
                devnode_u32(parent, 9),
                devnode_u32(parent, 10),
                devnode_u32(parent, 11),
                devnode_u32(parent, 12),
            ) {
                if cg > 0 && cw > 0 && mg > 0 && mw > 0 {
                    return Some(json!({
                        "current_gen": cg,
                        "current_width": cw,
                        "max_gen": mg,
                        "max_width": mw
                    }));
                }
            }
            current = parent;
        }
        None
    }

    fn query_write_cache(h: HANDLE) -> Value {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: 4, // StorageDeviceWriteCacheProperty
            QueryType: 0,
            AdditionalParameters: [0],
        };
        let mut buf = [0u8; 64];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_WRITE_CACHE_PROPERTY>() {
            return Value::Null;
        }
        let prop: STORAGE_WRITE_CACHE_PROPERTY =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
        let cache_type = match prop.WriteCacheType {
            1 => "none",
            2 => "write_back",
            3 => "write_through",
            _ => "unknown",
        };
        let enabled = match prop.WriteCacheEnabled {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        };
        let changeable = prop.WriteCacheChangeable == 2;
        json!({
            "type": cache_type,
            "enabled": enabled,
            "changeable": changeable,
            "flush_supported": prop.FlushCacheSupported
        })
    }

    fn query_layout(h: HANDLE) -> Value {
        let mut buf = vec![0u8; 16384];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                null(),
                0,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        let header_size = std::mem::offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
        if ok == 0 || (ret as usize) < header_size {
            return Value::Null;
        }
        let style = u32::from_ne_bytes(buf[0..4].try_into().unwrap_or([0; 4]));
        let count = u32::from_ne_bytes(buf[4..8].try_into().unwrap_or([0; 4])) as usize;
        let entry_size = std::mem::size_of::<PARTITION_INFORMATION_EX>();
        let mut allocated_bytes: u64 = 0;
        let mut misaligned_partitions: u64 = 0;
        let mut active_partitions: u64 = 0;
        for i in 0..count {
            let off = header_size + i * entry_size;
            if off + entry_size > ret as usize {
                break;
            }
            let part: PARTITION_INFORMATION_EX =
                unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
            if part.PartitionLength <= 0 {
                continue;
            }
            let is_active = if style == 1 {
                let gpt = unsafe { part.Anonymous.Gpt };
                gpt.PartitionType.data1 != 0
                    || gpt.PartitionType.data2 != 0
                    || gpt.PartitionType.data3 != 0
                    || gpt.PartitionType.data4 != [0; 8]
            } else if style == 0 {
                part.PartitionNumber > 0
            } else {
                false
            };
            if !is_active {
                continue;
            }
            active_partitions += 1;
            allocated_bytes = allocated_bytes.saturating_add(part.PartitionLength as u64);
            if part.StartingOffset < 0 || !(part.StartingOffset as u64).is_multiple_of(4096) {
                misaligned_partitions += 1;
            }
        }
        json!({
            "style": match style { 0 => "MBR", 1 => "GPT", _ => "RAW" },
            "partition_count": active_partitions,
            "allocated_bytes": allocated_bytes,
            "misaligned_partitions": misaligned_partitions
        })
    }

    fn push_unique_id(out: &mut Vec<String>, id: String) {
        if !out.iter().any(|existing| existing == &id) {
            out.push(id);
        }
    }

    fn query_device_ids(h: HANDLE) -> Vec<String> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceIdProperty,
            QueryType: 0,
            AdditionalParameters: [0],
        };
        let mut buf = vec![0u8; 4096];
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_DEVICE_ID_DESCRIPTOR>() {
            return Vec::new();
        }
        let desc: STORAGE_DEVICE_ID_DESCRIPTOR =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
        let usable = (ret as usize).min(desc.Size as usize).min(buf.len());
        let mut offset = std::mem::offset_of!(STORAGE_DEVICE_ID_DESCRIPTOR, Identifiers);
        let hdr_sz = std::mem::size_of::<STORAGE_IDENTIFIER>();
        let id_field_off = std::mem::offset_of!(STORAGE_IDENTIFIER, Identifier);
        let mut ids = Vec::new();
        for _ in 0..desc.NumberOfIdentifiers.min(64) {
            if offset + hdr_sz > usable {
                break;
            }
            let id: STORAGE_IDENTIFIER =
                unsafe { std::ptr::read_unaligned(buf[offset..].as_ptr().cast()) };
            let id_start = offset + id_field_off;
            let id_len = id.IdentifierSize as usize;
            if id_start.saturating_add(id_len) > usable {
                break;
            }
            let slice = &buf[id_start..id_start + id_len];
            if id.Association == StorageIdAssocDevice {
                if id.CodeSet == StorageIdCodeSetBinary
                    && (id.Type == StorageIdTypeEUI64 || id.Type == StorageIdTypeFCPHName)
                    && matches!(id_len, 8 | 16)
                {
                    if slice.iter().any(|&b| b != 0) {
                        push_unique_id(&mut ids, hex_bytes(slice));
                    }
                } else if (id.CodeSet == StorageIdCodeSetAscii
                    || id.CodeSet == StorageIdCodeSetUtf8)
                    && id.Type == StorageIdTypeScsiNameString
                {
                    if let Ok(text) = std::str::from_utf8(slice) {
                        let low = text
                            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
                            .to_ascii_lowercase();
                        let stripped = low
                            .strip_prefix("eui.")
                            .or_else(|| low.strip_prefix("naa."))
                            .or_else(|| low.strip_prefix("nguid."))
                            .unwrap_or(&low);
                        let hex: String = stripped
                            .chars()
                            .filter(|c| !matches!(c, '_' | '-' | '.') && !c.is_ascii_whitespace())
                            .collect();
                        if matches!(hex.len(), 16 | 32)
                            && hex.bytes().all(|b| b.is_ascii_hexdigit())
                            && hex.bytes().any(|b| b != b'0')
                        {
                            push_unique_id(&mut ids, hex);
                        }
                    }
                }
            }
            if id.NextOffset == 0 {
                break;
            }
            offset = offset.saturating_add(id.NextOffset as usize);
        }
        ids
    }

    fn query_nvme_protocol_data(
        h: HANDLE,
        data_type: u32,
        req_value: u32,
        sub_value: u32,
        data_len: u32,
        min_len: usize,
        reject_all_zero: bool,
    ) -> Option<Vec<u8>> {
        let hdr_off = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
        let proto_size = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        let total_size = hdr_off + proto_size + data_len as usize;
        let desc_off = std::mem::offset_of!(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
        for prop_id in [
            StorageAdapterProtocolSpecificProperty,
            StorageDeviceProtocolSpecificProperty,
        ] {
            let mut in_buf = vec![0u8; total_size];
            in_buf[0..4].copy_from_slice(&prop_id.to_ne_bytes());
            in_buf[4..8].copy_from_slice(&0i32.to_ne_bytes());
            let spec = STORAGE_PROTOCOL_SPECIFIC_DATA {
                ProtocolType: ProtocolTypeNvme,
                DataType: data_type,
                ProtocolDataRequestValue: req_value,
                ProtocolDataRequestSubValue: sub_value,
                ProtocolDataOffset: proto_size as u32,
                ProtocolDataLength: data_len,
                FixedProtocolReturnData: 0,
                ProtocolDataRequestSubValue2: 0,
                ProtocolDataRequestSubValue3: 0,
                ProtocolDataRequestSubValue4: 0,
            };
            unsafe {
                std::ptr::write_unaligned(in_buf[hdr_off..].as_mut_ptr().cast(), spec);
            }
            let mut out_buf = vec![0u8; total_size];
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    in_buf.as_ptr().cast(),
                    in_buf.len() as u32,
                    out_buf.as_mut_ptr().cast(),
                    out_buf.len() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            if ok == 0 || (ret as usize) < std::mem::size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>() {
                continue;
            }
            let desc: STORAGE_PROTOCOL_DATA_DESCRIPTOR =
                unsafe { std::ptr::read_unaligned(out_buf.as_ptr().cast()) };
            let pd = desc.ProtocolSpecificData;
            if pd.ProtocolDataOffset < proto_size as u32
                || (pd.ProtocolDataLength as usize) < min_len
            {
                continue;
            }
            let data_start = desc_off.saturating_add(pd.ProtocolDataOffset as usize);
            let data_end = data_start.saturating_add(pd.ProtocolDataLength as usize);
            if data_end <= (ret as usize).min(out_buf.len()) {
                let slice = &out_buf[data_start..data_end];
                if reject_all_zero && slice.iter().all(|&b| b == 0) {
                    continue;
                }
                return Some(slice.to_vec());
            }
        }
        None
    }

    fn query_nvme_identify_raw(h: HANDLE, cns: u32, nsid: u32) -> Option<Vec<u8>> {
        query_nvme_protocol_data(h, NVMeDataTypeIdentify as u32, cns, nsid, 4096, 128, false)
    }

    fn query_nvme_log_page_raw(
        h: HANDLE,
        log_id: u32,
        data_len: u32,
        min_len: usize,
        reject_all_zero: bool,
    ) -> Option<Vec<u8>> {
        for sub_value in [0u32, 0xFFFF_FFFFu32, 1u32] {
            if let Some(data) = query_nvme_protocol_data(
                h,
                NVMeDataTypeLogPage as u32,
                log_id,
                sub_value,
                data_len,
                min_len,
                reject_all_zero,
            ) {
                return Some(data);
            }
        }
        None
    }

    fn query_bus_type(h: HANDLE) -> Option<u32> {
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: 0, // StorageDeviceProperty
            QueryType: 0,
            AdditionalParameters: [0],
        };
        let mut desc_buf = vec![0u8; 2048];
        let mut desc_ret = 0u32;
        let desc_ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                desc_buf.as_mut_ptr().cast(),
                desc_buf.len() as u32,
                &mut desc_ret,
                null_mut(),
            )
        };
        if desc_ok == 0 || (desc_ret as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            return None;
        }
        let desc: STORAGE_DEVICE_DESCRIPTOR =
            unsafe { std::ptr::read_unaligned(desc_buf.as_ptr().cast()) };
        Some(desc.BusType as u32)
    }

    fn query_ro_with_fallback<T>(
        h0: Option<&OwnedHandle>,
        dev_path: &str,
        h_read: &mut Option<OwnedHandle>,
        mut f: impl FnMut(HANDLE) -> Option<T>,
    ) -> Option<T> {
        if let Some(h) = h0 {
            if let Some(val) = f(h.0) {
                return Some(val);
            }
        }
        if h_read.is_none() {
            *h_read = open_device(dev_path, GENERIC_READ);
        }
        h_read.as_ref().and_then(|h| f(h.0))
    }

    pub fn read_nvme_smart_snapshot(disk_number: u32, device_name: &str) -> Option<Value> {
        let dev_path = format!("\\\\.\\PhysicalDrive{disk_number}");
        let h0 = open_device(&dev_path, 0);
        let mut h_read: Option<OwnedHandle> = None;
        let bus = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_bus_type);
        if !matches!(bus, Some(17 | 8 | 1 | 7)) {
            return None;
        }
        let ctrl = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
            query_nvme_identify_raw(h, 1, 0)
        })?;
        let smart_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
            query_nvme_log_page_raw(h, 0x02, 512, 200, true)
        })?;
        let ns = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
            query_nvme_identify_raw(h, 0, 1)
        });
        let disk_bytes =
            query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_length_bytes);
        build_nvme_smart_snapshot(
            device_name,
            &ctrl,
            ns.as_deref(),
            &smart_log,
            disk_bytes,
            chrono::Utc::now().timestamp(),
        )
    }

    pub fn read_nvme_logs_snapshot(disk_number: u32) -> Option<Value> {
        let dev_path = format!("\\\\.\\PhysicalDrive{disk_number}");
        let h0 = open_device(&dev_path, 0);
        let mut h_read: Option<OwnedHandle> = None;
        let bus = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, query_bus_type);
        if !matches!(bus, Some(17 | 8 | 1 | 7)) {
            return None;
        }
        let error_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
            query_nvme_log_page_raw(h, 0x01, 1024, 64, false)
        });
        let self_test_log = query_ro_with_fallback(h0.as_ref(), &dev_path, &mut h_read, |h| {
            query_nvme_log_page_raw(h, 0x06, 564, 4, false)
        });
        build_nvme_logs_snapshot(error_log.as_deref(), self_test_log.as_deref())
    }

    fn query_nvme_identify(h: HANDLE) -> (Option<String>, Option<String>, Vec<String>) {
        let mut nvme_serial = None;
        let mut nvme_model = None;
        let mut extra_ids = Vec::new();
        if let Some(ctrl) = query_nvme_identify_raw(h, 1, 0) {
            if ctrl.len() >= 64 {
                let sn = clean_ascii(&ctrl[4..24]);
                if !sn.is_empty() {
                    nvme_serial = Some(sn);
                }
                let mn = clean_ascii(&ctrl[24..64]);
                if !mn.is_empty() {
                    nvme_model = Some(mn);
                }
            }
        }
        if let Some(ns) = query_nvme_identify_raw(h, 0, 1) {
            if ns.len() >= 128 {
                let nguid = &ns[104..120];
                if nguid.iter().any(|&b| b != 0) {
                    push_unique_id(&mut extra_ids, hex_bytes(nguid));
                }
                let eui64 = &ns[120..128];
                if eui64.iter().any(|&b| b != 0) {
                    push_unique_id(&mut extra_ids, hex_bytes(eui64));
                }
            }
        }
        (nvme_serial, nvme_model, extra_ids)
    }

    fn query_volume_disk_extents(h: HANDLE) -> Option<(u32, bool)> {
        let hdr_sz = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
        let ext_sz = std::mem::size_of::<DISK_EXTENT>();
        for attempt in 0..2 {
            let cap = if attempt == 0 {
                512
            } else {
                hdr_sz + 64 * ext_sz
            };
            let mut buf = vec![0u8; cap];
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                    null(),
                    0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            if ok == 0 {
                if attempt == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA {
                    continue;
                }
                return None;
            }
            if (ret as usize) < hdr_sz {
                return None;
            }
            let count = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
            if count == 0 {
                return None;
            }
            let mut disk_num: Option<u32> = None;
            for i in 0..count {
                let off = hdr_sz + i * ext_sz;
                if off + ext_sz > ret as usize {
                    return None;
                }
                let ext: DISK_EXTENT =
                    unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
                match disk_num {
                    None => disk_num = Some(ext.DiskNumber),
                    Some(d) if d != ext.DiskNumber => return None,
                    Some(_) => {}
                }
            }
            return disk_num.map(|d| (d, count > 1));
        }
        None
    }

    fn query_length_bytes(h: HANDLE) -> Option<u64> {
        let mut len_val: i64 = 0;
        let mut len_ret = 0u32;
        if unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_GET_LENGTH_INFO,
                null(),
                0,
                (&mut len_val as *mut i64).cast(),
                std::mem::size_of::<i64>() as u32,
                &mut len_ret,
                null_mut(),
            )
        } != 0
            && len_val > 0
        {
            Some(len_val as u64)
        } else {
            None
        }
    }

    fn inspect_disk_device(
        dev_path: &str,
        dev_inst: Option<u32>,
        volumes_by_disk: &mut BTreeMap<u32, Vec<Value>>,
    ) -> Option<(u32, Value)> {
        let dh = open_device(dev_path, 0)?;
        let mut sdn: STORAGE_DEVICE_NUMBER = unsafe { std::mem::zeroed() };
        let mut ret = 0u32;
        let sdn_ok = unsafe {
            DeviceIoControl(
                dh.0,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                null(),
                0,
                (&mut sdn as *mut STORAGE_DEVICE_NUMBER).cast(),
                std::mem::size_of::<STORAGE_DEVICE_NUMBER>() as u32,
                &mut ret,
                null_mut(),
            )
        };
        if sdn_ok == 0 || sdn.DeviceType != FILE_DEVICE_DISK {
            return None;
        }
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: 0, // StorageDeviceProperty
            QueryType: 0,
            AdditionalParameters: [0],
        };
        let mut desc_buf = vec![0u8; 2048];
        let mut desc_ret = 0u32;
        let desc_ok = unsafe {
            DeviceIoControl(
                dh.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                desc_buf.as_mut_ptr().cast(),
                desc_buf.len() as u32,
                &mut desc_ret,
                null_mut(),
            )
        };
        if desc_ok == 0 || (desc_ret as usize) < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
            return None;
        }
        let desc: STORAGE_DEVICE_DESCRIPTOR =
            unsafe { std::ptr::read_unaligned(desc_buf.as_ptr().cast()) };
        let desc_slice = &desc_buf[..desc_ret as usize];
        let vendor = c_str(desc_slice, desc.VendorIdOffset);
        let product = c_str(desc_slice, desc.ProductIdOffset);
        let serial = c_str(desc_slice, desc.SerialNumberOffset);
        let model = if !vendor.is_empty()
            && !product
                .to_ascii_lowercase()
                .starts_with(&vendor.to_ascii_lowercase())
        {
            format!("{vendor} {product}")
        } else {
            product
        }
        .trim()
        .to_owned();
        let bus_type = desc.BusType;
        let mut disk_bytes = query_length_bytes(dh.0);
        let mut layout = query_layout(dh.0);
        let write_cache = query_write_cache(dh.0);
        let mut unique_ids = query_device_ids(dh.0);
        let probe_nvme = matches!(bus_type, 17 | 8 | 1 | 7);
        let (mut nvme_serial, mut nvme_model, nvme_ids) = if probe_nvme {
            query_nvme_identify(dh.0)
        } else {
            (None, None, Vec::new())
        };
        for id in nvme_ids {
            push_unique_id(&mut unique_ids, id);
        }
        let need_read_retry = disk_bytes.is_none()
            || layout.is_null()
            || (probe_nvme && nvme_serial.is_none() && nvme_model.is_none());
        if need_read_retry {
            if let Some(rh) = open_device(dev_path, GENERIC_READ) {
                if disk_bytes.is_none() {
                    disk_bytes = query_length_bytes(rh.0);
                }
                if layout.is_null() {
                    layout = query_layout(rh.0);
                }
                if probe_nvme && nvme_serial.is_none() && nvme_model.is_none() {
                    let (sn, mn, ids) = query_nvme_identify(rh.0);
                    nvme_serial = sn;
                    nvme_model = mn;
                    for id in ids {
                        push_unique_id(&mut unique_ids, id);
                    }
                }
            }
        }
        let pcie = if bus_type == 17 {
            dev_inst.and_then(query_pcie_parent).unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        let vols = volumes_by_disk
            .remove(&sdn.DeviceNumber)
            .unwrap_or_default();
        let entry = json!({
            "number": sdn.DeviceNumber,
            "serial": serial,
            "model": model,
            "nvme_serial": nvme_serial,
            "nvme_model": nvme_model,
            "unique_ids": unique_ids,
            "bus_type": bus_type,
            "disk_bytes": disk_bytes,
            "volumes": vols,
            "pcie": pcie,
            "write_cache": write_cache,
            "layout": layout
        });
        Some((sdn.DeviceNumber, entry))
    }

    pub fn inventory(cancel: &AtomicBool) -> Result<Value, String> {
        if cancel.load(Ordering::SeqCst) {
            return Err(process::CANCELLED.into());
        }
        let mut volumes_by_disk: BTreeMap<u32, Vec<Value>> = BTreeMap::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = ((b'A' + i as u8) as char).to_string();
            let root_w = wide(&format!("{letter}:\\"));
            if !matches!(unsafe { GetDriveTypeW(root_w.as_ptr()) }, 2 | 3) {
                continue;
            }
            let mut label_buf = [0u16; 256];
            let mut fs_buf = [0u16; 64];
            let vol_ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    label_buf.as_mut_ptr(),
                    label_buf.len() as u32,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            };
            let label = if vol_ok != 0 {
                let s = utf16_z(&label_buf);
                if s.is_empty() {
                    Value::Null
                } else {
                    json!(s)
                }
            } else {
                Value::Null
            };
            let filesystem = if vol_ok != 0 {
                utf16_z(&fs_buf)
            } else {
                String::new()
            };
            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let sp_ok = unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                )
            };
            let Some(vh) = open_device(&format!("\\\\.\\{letter}:"), 0) else {
                continue;
            };
            let Some((disk_num, _)) = query_volume_disk_extents(vh.0) else {
                continue;
            };
            volumes_by_disk.entry(disk_num).or_default().push(json!({
                "letter": letter,
                "label": label,
                "filesystem": filesystem,
                "size_bytes": if sp_ok != 0 { json!(total_bytes) } else { Value::Null },
                "free_bytes": if sp_ok != 0 { json!(total_free) } else { Value::Null }
            }));
        }

        let dev_info = unsafe {
            SetupDiGetClassDevsW(
                &GUID_DEVINTERFACE_DISK,
                null(),
                null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if dev_info == -1isize || dev_info == 0 {
            return Err("Fiziksel disk arayüzleri listelenemedi.".into());
        }
        let _dev_info = OwnedDevInfo(dev_info);
        let mut disks = Vec::new();
        let mut seen_numbers = HashSet::new();
        let mut index = 0u32;
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(process::CANCELLED.into());
            }
            let mut if_data: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
            if_data.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
            if unsafe {
                SetupDiEnumDeviceInterfaces(
                    dev_info,
                    null(),
                    &GUID_DEVINTERFACE_DISK,
                    index,
                    &mut if_data,
                )
            } == 0
            {
                break;
            }
            index += 1;
            let mut req_size = 0u32;
            unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    dev_info,
                    &if_data,
                    null_mut(),
                    0,
                    &mut req_size,
                    null_mut(),
                );
            }
            if req_size < std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 {
                continue;
            }
            let mut detail_buf = vec![0u8; req_size as usize];
            let cb_size = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
            detail_buf[0..4].copy_from_slice(&cb_size.to_ne_bytes());
            let mut dev_data: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
            dev_data.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
            if unsafe {
                SetupDiGetDeviceInterfaceDetailW(
                    dev_info,
                    &if_data,
                    detail_buf.as_mut_ptr().cast(),
                    req_size,
                    null_mut(),
                    &mut dev_data,
                )
            } == 0
            {
                continue;
            }
            let path_off = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
            let u16_slice: Vec<u16> = detail_buf[path_off..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_ne_bytes(*c))
                .take_while(|&ch| ch != 0)
                .collect();
            let dev_path = String::from_utf16_lossy(&u16_slice);
            if let Some((num, entry)) =
                inspect_disk_device(&dev_path, Some(dev_data.DevInst), &mut volumes_by_disk)
            {
                if seen_numbers.insert(num) {
                    disks.push(entry);
                }
            }
        }
        for n in 0..32u32 {
            if cancel.load(Ordering::SeqCst) {
                return Err(process::CANCELLED.into());
            }
            if seen_numbers.contains(&n) {
                continue;
            }
            if let Some((num, entry)) = inspect_disk_device(
                &format!("\\\\.\\PhysicalDrive{n}"),
                None,
                &mut volumes_by_disk,
            ) {
                if seen_numbers.insert(num) {
                    disks.push(entry);
                }
            }
        }
        disks.sort_by_key(|d| d["number"].as_u64().unwrap_or(u64::MAX));

        let trim_val = read_reg_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            "DisableDeleteNotification",
        )
        .or_else(|| {
            read_reg_dword(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
                "DisableDeleteNotify",
            )
        });
        let trim_enabled = trim_val.map(|v| v == 0);
        let mut pwr_caps: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
        let hiber_cap = unsafe { GetPwrCapabilities(&mut pwr_caps) };
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let hiber_path = PathBuf::from(format!("{sys_drive}\\hiberfil.sys"));
        let hiber_bytes = std::fs::metadata(&hiber_path).ok().map(|m| m.len());
        let hibernate_enabled = if hiber_cap {
            Some(pwr_caps.HiberFilePresent || hiber_bytes.is_some())
        } else {
            hiber_bytes.map(|_| true)
        };
        let sysmain_running = service_running("SysMain");
        let wsearch_running = service_running("WSearch");
        let pcie_aspm = read_aspm_ac();
        let autostart_enabled = reg_sz_exists(
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "SSDSentinel",
        );
        let long_paths_enabled = read_reg_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            "LongPathsEnabled",
        )
        .map(|v| v != 0);
        let ntfs_8dot3_creation = read_reg_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\FileSystem",
            "NtfsDisable8dot3NameCreation",
        );
        let dev_drive_supported = read_reg_sz(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            "CurrentBuildNumber",
        )
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map(|build| build >= 22621);

        Ok(json!({
            "disks": disks,
            "trim_enabled": trim_enabled,
            "system_tuning": {
                "trim_enabled": trim_enabled,
                "hibernate_enabled": hibernate_enabled,
                "hiberfil_bytes": hiber_bytes,
                "sysmain_running": sysmain_running,
                "wsearch_running": wsearch_running,
                "pcie_aspm": pcie_aspm,
                "autostart_enabled": autostart_enabled,
                "long_paths_enabled": long_paths_enabled,
                "ntfs_8dot3_creation": ntfs_8dot3_creation,
                "dev_drive_supported": dev_drive_supported
            },
            "error": null
        }))
    }

    pub fn performance(previous: &mut Value, cancel: &AtomicBool) -> Result<Value, String> {
        if cancel.load(Ordering::SeqCst) {
            return Err(process::CANCELLED.into());
        }
        let mut raw_disks = Vec::new();
        let mut out_disks = Vec::new();
        for n in 0..32u32 {
            let Some(h) = open_device(&format!("\\\\.\\PhysicalDrive{n}"), 0) else {
                continue;
            };
            let mut perf: DISK_PERFORMANCE = unsafe { std::mem::zeroed() };
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    h.0,
                    IOCTL_DISK_PERFORMANCE,
                    null(),
                    0,
                    (&mut perf as *mut DISK_PERFORMANCE).cast(),
                    std::mem::size_of::<DISK_PERFORMANCE>() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            if ok == 0 || (ret as usize) < std::mem::size_of::<DISK_PERFORMANCE>() {
                continue;
            }
            let name = format!("{n}");
            let read_timer = json!({
                "ticks": perf.ReadTime.max(0).to_string(),
                "operations": perf.ReadCount.to_string(),
                "frequency": "10000000"
            });
            let write_timer = json!({
                "ticks": perf.WriteTime.max(0).to_string(),
                "operations": perf.WriteCount.to_string(),
                "frequency": "10000000"
            });
            let curr_raw = json!({
                "number": n,
                "name": name,
                "bytes_read": perf.BytesRead.max(0),
                "bytes_written": perf.BytesWritten.max(0),
                "read_count": perf.ReadCount,
                "write_count": perf.WriteCount,
                "idle_time": perf.IdleTime.max(0),
                "query_time": perf.QueryTime.max(0),
                "queue_length": perf.QueueDepth,
                "read_timer": read_timer,
                "write_timer": write_timer
            });
            let old = previous["disks"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["number"] == n);
            let (read_bps, write_bps, read_iops, write_iops, busy_percent, read_lat, write_lat) =
                if let Some(old) = old {
                    let dq = perf
                        .QueryTime
                        .saturating_sub(old["query_time"].as_i64().unwrap_or(0));
                    if dq > 0 {
                        let dt = dq as f64 / 10_000_000.0;
                        let dr = (perf.BytesRead as u64)
                            .saturating_sub(old["bytes_read"].as_u64().unwrap_or(0));
                        let dw = (perf.BytesWritten as u64)
                            .saturating_sub(old["bytes_written"].as_u64().unwrap_or(0));
                        let drc = perf
                            .ReadCount
                            .saturating_sub(old["read_count"].as_u64().unwrap_or(0) as u32);
                        let dwc = perf
                            .WriteCount
                            .saturating_sub(old["write_count"].as_u64().unwrap_or(0) as u32);
                        let di = (perf.IdleTime as u64)
                            .checked_sub(old["idle_time"].as_u64().unwrap_or(0))
                            .unwrap_or(dq as u64);
                        let busy = ((1.0 - (di as f64 / dq as f64)) * 100.0).clamp(0.0, 100.0);
                        (
                            dr as f64 / dt,
                            dw as f64 / dt,
                            f64::from(drc) / dt,
                            f64::from(dwc) / dt,
                            busy,
                            latency_ms(&old["read_timer"], &curr_raw["read_timer"]),
                            latency_ms(&old["write_timer"], &curr_raw["write_timer"]),
                        )
                    } else {
                        (0.0, 0.0, 0.0, 0.0, 0.0, None, None)
                    }
                } else {
                    (0.0, 0.0, 0.0, 0.0, 0.0, None, None)
                };
            raw_disks.push(curr_raw);
            out_disks.push(json!({
                "number": n,
                "name": name,
                "read_bps": read_bps,
                "write_bps": write_bps,
                "read_iops": read_iops,
                "write_iops": write_iops,
                "read_latency_ms": read_lat,
                "write_latency_ms": write_lat,
                "busy_percent": busy_percent,
                "queue_length": perf.QueueDepth
            }));
        }
        *previous = json!({ "disks": raw_disks });
        Ok(json!({ "disks": out_disks, "error": null }))
    }
}

pub fn native_nvme_smart_snapshot(disk_number: u32, device_name: &str) -> Option<Value> {
    #[cfg(windows)]
    {
        win32::read_nvme_smart_snapshot(disk_number, device_name)
    }
    #[cfg(not(windows))]
    {
        let _ = (disk_number, device_name);
        None
    }
}

pub fn native_nvme_logs_snapshot(disk_number: u32) -> Option<Value> {
    #[cfg(windows)]
    {
        win32::read_nvme_logs_snapshot(disk_number)
    }
    #[cfg(not(windows))]
    {
        let _ = disk_number;
        None
    }
}

pub fn native_nvme_smart_snapshot_for_disk(disk: &Disk) -> Option<Value> {
    if disk.protocol.as_deref() != Some("NVMe") {
        return None;
    }
    let disk_number = disk
        .os_disk_number
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| parse_pd_disk_number(&disk.device))?;
    native_nvme_smart_snapshot(disk_number, &disk.device)
}

pub fn native_nvme_logs_snapshot_for_disk(disk: &Disk) -> Option<Value> {
    if disk.protocol.as_deref() != Some("NVMe") {
        return None;
    }
    let disk_number = disk
        .os_disk_number
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| parse_pd_disk_number(&disk.device))?;
    native_nvme_logs_snapshot(disk_number)
}

pub fn inventory(cancel: &AtomicBool) -> Result<Value, String> {
    #[cfg(windows)]
    {
        win32::inventory(cancel)
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform_linux::inventory(cancel)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = cancel;
        Ok(
            json!({"disks":[],"trim_enabled":null,"system_tuning":{},"error":"Desteklenmeyen işletim sistemi."}),
        )
    }
}

fn canonical(text: &str) -> String {
    text.trim().to_lowercase()
}

fn normalize_model(s: &str) -> String {
    let mut cur: String = s
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    loop {
        let mut changed = false;
        for prefix in [
            "nvme ", "ata ", "scsi ", "sata ", "usb ", "raid ", "nvme-", "ata-",
        ] {
            if let Some(rest) = cur.strip_prefix(prefix) {
                cur = rest.trim().to_owned();
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }
        for suffix in [
            " scsi disk device",
            " ata device",
            " usb device",
            " disk device",
        ] {
            if let Some(rest) = cur.strip_suffix(suffix) {
                cur = rest.trim().to_owned();
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    cur
}

fn compact_alnum(s: &str) -> String {
    normalize_model(s)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

fn model_strings_compatible(a: &str, b: &str) -> bool {
    let na = normalize_model(a);
    let nb = normalize_model(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let ca = compact_alnum(&na);
    let cb = compact_alnum(&nb);
    if ca.is_empty() || cb.is_empty() {
        return false;
    }
    if ca == cb {
        return true;
    }
    let (short, long) = if ca.len() <= cb.len() {
        (&ca, &cb)
    } else {
        (&cb, &ca)
    };
    short.len() >= 8 && (long.starts_with(short.as_str()) || long.ends_with(short.as_str()))
}

fn models_compatible(disk: &Disk, item: &Value) -> bool {
    item["nvme_model"]
        .as_str()
        .is_some_and(|m| model_strings_compatible(&disk.model, m))
        || item["model"]
            .as_str()
            .is_some_and(|m| model_strings_compatible(&disk.model, m))
}

fn swap_byte_pairs(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes.chunks(2) {
        if chunk.len() == 2 {
            out.push(chunk[1]);
            out.push(chunk[0]);
        } else {
            out.push(chunk[0]);
        }
    }
    out
}

fn bytes_to_clean_ascii(bs: &[u8]) -> Option<String> {
    if !bs.iter().all(|&b| b == 0 || (0x20..=0x7E).contains(&b)) {
        return None;
    }
    let text: String = bs.iter().filter(|&&b| b != 0).map(|&b| b as char).collect();
    let trimmed = text.trim().to_owned();
    (trimmed.len() >= 4 && trimmed.chars().any(|c| c.is_ascii_alphanumeric())).then_some(trimmed)
}

fn push_unique_str(out: &mut Vec<String>, val: String) {
    if !val.is_empty() && !out.iter().any(|existing| existing == &val) {
        out.push(val);
    }
}

fn decode_serial_variants(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = vec![trimmed.to_owned()];
    let no_ws: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if (12..=80).contains(&no_ws.len())
        && no_ws.len().is_multiple_of(2)
        && no_ws.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut raw_bytes = Vec::with_capacity(no_ws.len() / 2);
        let bytes = no_ws.as_bytes();
        let mut valid = true;
        for pair in bytes.as_chunks::<2>().0 {
            let Ok(s) = std::str::from_utf8(pair) else {
                valid = false;
                break;
            };
            let Ok(b) = u8::from_str_radix(s, 16) else {
                valid = false;
                break;
            };
            raw_bytes.push(b);
        }
        if valid {
            if let Some(s) = bytes_to_clean_ascii(&raw_bytes) {
                push_unique_str(&mut out, s);
            }
            if let Some(s) = bytes_to_clean_ascii(&swap_byte_pairs(&raw_bytes)) {
                push_unique_str(&mut out, s);
            }
        }
    }
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        if trimmed.len().is_multiple_of(2) {
            let swapped = String::from_utf8_lossy(&swap_byte_pairs(trimmed.as_bytes()))
                .trim()
                .to_owned();
            push_unique_str(&mut out, swapped);
        } else {
            for padded in [format!("{trimmed} "), format!(" {trimmed}")] {
                let swapped = String::from_utf8_lossy(&swap_byte_pairs(padded.as_bytes()))
                    .trim()
                    .to_owned();
                push_unique_str(&mut out, swapped);
            }
        }
    }
    out
}

fn canon_serial_forms(s: &str) -> Vec<String> {
    let low = canonical(s);
    let base = low.trim_end_matches('.').trim();
    if base.is_empty() {
        return Vec::new();
    }
    let mut forms = vec![base.to_owned()];
    let compact: String = base
        .chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-' | '.'))
        .collect();
    push_unique_str(&mut forms, compact);
    if let Some(rest) = base.strip_prefix("wd-") {
        if rest.len() >= 8 {
            push_unique_str(&mut forms, rest.to_owned());
            let rest_compact: String = rest
                .chars()
                .filter(|c| !matches!(c, ' ' | '_' | '-' | '.'))
                .collect();
            push_unique_str(&mut forms, rest_compact);
        }
    }
    forms
}

fn serials_match(disk_serial: &str, os_raw: &str) -> bool {
    if disk_serial.trim().is_empty() || os_raw.trim().is_empty() {
        return false;
    }
    let disk_forms = canon_serial_forms(disk_serial);
    if disk_forms.is_empty() {
        return false;
    }
    for variant in decode_serial_variants(os_raw) {
        for vf in canon_serial_forms(&variant) {
            if vf.len() >= 4 && disk_forms.iter().any(|df| df == &vf) {
                return true;
            }
        }
    }
    false
}

fn normalize_hex_id(raw: &str) -> Option<String> {
    let low = raw.trim().to_ascii_lowercase();
    let stripped = low
        .strip_prefix("eui.")
        .or_else(|| low.strip_prefix("naa."))
        .or_else(|| low.strip_prefix("nguid."))
        .unwrap_or(&low);
    let hex: String = stripped
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.') && !c.is_ascii_whitespace())
        .collect();
    (matches!(hex.len(), 16 | 32)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.bytes().any(|b| b != b'0'))
    .then_some(hex)
}

fn disk_unique_ids(disk: &Disk) -> Vec<String> {
    let mut ids = Vec::new();
    for raw in disk
        .nvme_eui64
        .iter()
        .chain(disk.nvme_nguid.iter())
        .chain(disk.wwn.iter())
    {
        if let Some(id) = normalize_hex_id(raw) {
            push_unique_str(&mut ids, id);
        }
    }
    ids
}

fn os_unique_ids(item: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    for raw in item["unique_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(item["serial"].as_str())
    {
        if let Some(id) = normalize_hex_id(raw) {
            push_unique_str(&mut ids, id);
        }
    }
    ids
}

fn unique_id_matches(disk: &Disk, item: &Value) -> bool {
    if !models_compatible(disk, item) {
        return false;
    }
    let d_ids = disk_unique_ids(disk);
    if d_ids.is_empty() {
        return false;
    }
    let o_ids = os_unique_ids(item);
    d_ids.iter().any(|d| o_ids.iter().any(|o| o == d))
}

fn tier1_matches(disk: &Disk, item: &Value) -> bool {
    if !models_compatible(disk, item) {
        return false;
    }
    let disk_serial = disk.serial.as_deref().unwrap_or("");
    item["nvme_serial"]
        .as_str()
        .is_some_and(|s| serials_match(disk_serial, s))
        || item["serial"]
            .as_str()
            .is_some_and(|s| serials_match(disk_serial, s))
}

fn looks_like_synthesized_os_id(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || normalize_hex_id(t).is_some() {
        return true;
    }
    let stripped: String = t
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .collect();
    !stripped.is_empty() && stripped.bytes().all(|b| b == b'0')
}

fn tier3_compatible(disk: &Disk, item: &Value) -> bool {
    if !disk.stable_identity || !models_compatible(disk, item) {
        return false;
    }
    let has_os_id = item["serial"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty())
        || item["nvme_serial"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
        || item["unique_ids"].as_array().is_some_and(|a| !a.is_empty());
    if !has_os_id {
        return false;
    }
    let disk_serial = disk.serial.as_deref().unwrap_or("");
    if let Some(nvme_ser) = item["nvme_serial"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        if !serials_match(disk_serial, nvme_ser) {
            return false;
        }
    }
    if let Some(os_ser) = item["serial"].as_str().filter(|s| !s.trim().is_empty()) {
        if !looks_like_synthesized_os_id(os_ser) && !serials_match(disk_serial, os_ser) {
            return false;
        }
    }
    let Some(d_cap) = metric_u64(&disk.metrics["capacity_bytes"]).filter(|&c| c > 0) else {
        return false;
    };
    let Some(o_cap) = item["disk_bytes"].as_u64().filter(|&c| c > 0) else {
        return false;
    };
    if d_cap != o_cap {
        return false;
    }
    if let Some(bt) = item["bus_type"].as_u64() {
        if disk.protocol.as_deref() == Some("NVMe") && matches!(bt, 3 | 11) {
            return false;
        }
        if disk.protocol.as_deref() == Some("ATA") && bt == 17 {
            return false;
        }
    }
    true
}

fn pcie_ceiling_mb_s(gen: u64, width: u64) -> Option<u64> {
    let per_lane: u64 = match gen {
        1 => 250,
        2 => 500,
        3 => 985,
        4 => 1969,
        5 => 3938,
        _ => return None,
    };
    Some(per_lane.saturating_mul(width))
}

fn metric_u64(val: &Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
}

pub fn attach_volumes(disks: &mut [Disk], inventory: &Value) {
    let os: Vec<&Value> = inventory["disks"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let unique_serial_ok: Vec<bool> = disks
        .iter()
        .map(|disk| {
            let ser = canonical(disk.serial.as_deref().unwrap_or(""));
            disk.stable_identity
                && !ser.is_empty()
                && disks
                    .iter()
                    .filter(|d| canonical(d.serial.as_deref().unwrap_or("")) == ser)
                    .count()
                    == 1
        })
        .collect();
    let mut mappings: Vec<Option<usize>> = vec![None; disks.len()];
    let mut used_os = vec![false; os.len()];

    let tier1_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| tier1_matches(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            (disks.iter().filter(|d| tier1_matches(d, os[oi])).count() == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier1_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    let tier2_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| mappings[di].is_none() && unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| !used_os[oi] && unique_id_matches(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            let disk_hits = (0..disks.len())
                .filter(|&k| mappings[k].is_none() && unique_id_matches(&disks[k], os[oi]))
                .count();
            (disk_hits == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier2_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    let tier3_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| mappings[di].is_none() && unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| !used_os[oi] && tier3_compatible(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            let d_cap = metric_u64(&disks[di].metrics["capacity_bytes"]).filter(|&c| c > 0)?;
            let o_cap = os[oi]["disk_bytes"].as_u64().filter(|&c| c > 0)?;
            let os_model_cap_hits = os
                .iter()
                .filter(|item| {
                    models_compatible(&disks[di], item)
                        && item["disk_bytes"].as_u64() == Some(d_cap)
                })
                .count();
            let disk_model_cap_hits = disks
                .iter()
                .filter(|d| {
                    models_compatible(d, os[oi])
                        && metric_u64(&d.metrics["capacity_bytes"]) == Some(o_cap)
                })
                .count();
            (os_model_cap_hits == 1 && disk_model_cap_hits == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier3_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    #[cfg(target_os = "linux")]
    {
        for di in 0..disks.len() {
            if mappings[di].is_some() {
                continue;
            }
            let d_dev = disks[di].device.trim();
            if d_dev.is_empty() {
                continue;
            }
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| {
                    !used_os[oi] && os[oi]["device_path"].as_str().is_some_and(|p| p == d_dev)
                })
                .collect();
            if cands.len() == 1 {
                let oi = cands[0];
                mappings[di] = Some(oi);
                used_os[oi] = true;
            }
        }
    }

    for (disk, index) in disks.iter_mut().zip(mappings) {
        disk.alerts.retain(|a| {
            !a.code.starts_with("space-")
                && a.code != "pcie-link-bottleneck"
                && a.code != "alignment-4k"
        });
        disk.os_disk_number = None;
        disk.os_serial = None;
        disk.os_model = None;
        disk.volumes.clear();
        disk.optimization = Value::Null;
        if disk.protocol.as_deref() == Some("NVMe") {
            disk.bus_link = Value::Null;
        }
        if let Some(index) = index {
            let item = os[index];
            disk.os_disk_number = item["number"].as_u64();
            disk.os_serial = item["serial"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    item["nvme_serial"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| {
                    item["unique_ids"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                })
                .map(str::to_owned);
            disk.os_model = item["model"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| item["nvme_model"].as_str().filter(|s| !s.trim().is_empty()))
                .map(str::to_owned);
            disk.volumes = item["volumes"].as_array().cloned().unwrap_or_default();
            for volume in &disk.volumes {
                if let (Some(size), Some(free)) =
                    (volume["size_bytes"].as_f64(), volume["free_bytes"].as_f64())
                {
                    if size > 0.0 && free / size < 0.1 {
                        disk.alerts.push(Alert {
                            code: format!("space-{}", volume["letter"].as_str().unwrap_or("?")),
                            level: "warning".into(),
                            title: format!(
                                "{}: boş alanı %10'un altında",
                                volume["letter"].as_str().unwrap_or("?")
                            ),
                            detail: "Büyük dosyaları taşıyın veya Windows depolama ayarlarını inceleyin.".into(),
                        });
                    }
                }
            }
            if disk.protocol.as_deref() == Some("NVMe") && item["pcie"].is_object() {
                let pcie = &item["pcie"];
                let cg = pcie["current_gen"].as_u64().unwrap_or(0);
                let mg = pcie["max_gen"].as_u64().unwrap_or(0);
                let cw = pcie["current_width"].as_u64().unwrap_or(0);
                let mw = pcie["max_width"].as_u64().unwrap_or(0);
                if cg > 0 && cw > 0 && mg > 0 && mw > 0 {
                    let bottleneck = cg < mg || cw < mw;
                    disk.bus_link = json!({
                        "kind": "PCIe",
                        "current": format!("PCIe {cg}.0 x{cw}"),
                        "max": format!("PCIe {mg}.0 x{mw}"),
                        "current_gen": cg,
                        "max_gen": mg,
                        "current_width": cw,
                        "max_width": mw,
                        "ceiling_mb_s": pcie_ceiling_mb_s(cg, cw),
                        "bottleneck": bottleneck
                    });
                    if bottleneck {
                        disk.alerts.push(Alert {
                            code: "pcie-link-bottleneck".into(),
                            level: "warning".into(),
                            title: "PCIe hat hızı darboğazı".into(),
                            detail: format!("NVMe sürücü şu an PCIe {cg}.0 x{cw} hattında çalışıyor; desteklenen tepe hat PCIe {mg}.0 x{mw}. M.2 yuvasını veya BIOS ayarlarını kontrol edin."),
                        });
                    }
                }
            }
            let cap =
                metric_u64(&disk.metrics["capacity_bytes"]).or_else(|| item["disk_bytes"].as_u64());
            let allocated = item["layout"]["allocated_bytes"].as_u64();
            let unallocated = cap.and_then(|c| allocated.map(|a| c.saturating_sub(a)));
            let op_pct = cap
                .zip(unallocated)
                .filter(|(c, _)| *c > 0)
                .map(|(c, u)| (u as f64 / c as f64) * 100.0);
            let misaligned = item["layout"]["misaligned_partitions"].as_u64();
            let aligned_4k = misaligned.map(|m| m == 0);
            if !item["write_cache"].is_null()
                || !item["layout"].is_null()
                || !item["io_scheduler"].is_null()
            {
                disk.optimization = json!({
                    "write_cache": item["write_cache"],
                    "io_scheduler": item["io_scheduler"],
                    "aligned_4k": aligned_4k,
                    "misaligned_partitions": misaligned,
                    "allocated_bytes": allocated,
                    "unallocated_bytes": unallocated,
                    "over_provisioning_percent": op_pct
                });
            }
            if misaligned.is_some_and(|m| m > 0) {
                disk.alerts.push(Alert {
                    code: "alignment-4k".into(),
                    level: "warning".into(),
                    title: "4K bölüm hizalaması bozuk".into(),
                    detail: "En az bir bölüm 4096 bayt sınırına hizalanmamış; rastgele yazma hızı düşebilir.".into(),
                });
            }
        }
    }
}

pub fn verify_disk_mapping(
    disks: &[Disk],
    expected: &Disk,
    inventory: &Value,
) -> Result<Disk, String> {
    let mut current = disks.to_vec();
    attach_volumes(&mut current, inventory);
    let matches: Vec<_> = current
        .into_iter()
        .filter(|disk| disk.id == expected.id)
        .collect();
    if matches.len() != 1 {
        return Err("Disk kimliği benzersiz değil.".into());
    }
    let mapped = &matches[0];
    if expected.os_disk_number.is_none()
        || expected.os_serial.is_none()
        || expected.os_model.is_none()
        || mapped.os_disk_number != expected.os_disk_number
        || mapped.os_serial != expected.os_serial
        || mapped.os_model != expected.os_model
    {
        return Err("Güncel işletim sistemi disk kimliği değişti veya eşleme belirsiz.".into());
    }
    Ok(mapped.clone())
}
pub fn check_filesystem(volume: &Value, ntfs_only: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if ntfs_only && volume["filesystem"] != "NTFS" {
            return Err("chkdsk /scan yalnız güncel NTFS bölümünde sunulur.".into());
        }
        if !matches!(volume["filesystem"].as_str(), Some("NTFS" | "ReFS")) {
            return Err("Yalnız NTFS / ReFS destekleniyor.".into());
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let fs = volume["filesystem"]
            .as_str()
            .unwrap_or("")
            .to_ascii_uppercase();
        if ntfs_only && !matches!(fs.as_str(), "NTFS" | "NTFS3" | "FUSEBLK") {
            return Err("Bu işlem yalnızca NTFS bölümü gerektirir.".into());
        }
        if !matches!(
            fs.as_str(),
            "EXT4"
                | "EXT3"
                | "EXT2"
                | "BTRFS"
                | "XFS"
                | "F2FS"
                | "ZFS"
                | "BCACHEFS"
                | "NTFS"
                | "NTFS3"
                | "FUSEBLK"
                | "REFS"
                | "VFAT"
                | "EXFAT"
                | "FAT32"
        ) {
            return Err(format!("Desteklenmeyen dosya sistemi: {fs}"));
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (volume, ntfs_only);
        Err("Desteklenmeyen platform.".into())
    }
}

pub fn pin_directory(path: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .access_mode(windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES)
            .share_mode(3)
            .custom_flags(0x02000000 | 0x00200000);
    }
    options.open(path).map_err(|e| e.to_string())
}

pub fn delete_owned(path: &Path, identity: &same_file::Handle) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
            FILE_READ_ATTRIBUTES,
        };
        let file = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES)
            .share_mode(3)
            .custom_flags(0x02000000 | 0x00200000)
            .open(path)
            .map_err(|e| e.to_string())?;
        if same_file::Handle::from_file(file.try_clone().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
            != *identity
        {
            return Err("Silinecek dosyanın gerçek kimliği değişti; silme reddedildi.".into());
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if same_file::Handle::from_path(path).map_err(|e| e.to_string())? != *identity {
            return Err("Dosya kimliği değişti.".into());
        }
        if path.is_dir() {
            std::fs::remove_dir(path)
        } else {
            std::fs::remove_file(path)
        }
        .map_err(|e| e.to_string())
    }
}

pub fn latency_ms(before: &Value, after: &Value) -> Option<f64> {
    let number = |v: &Value, key: &str| -> Option<u128> { v[key].as_str()?.parse().ok() };
    let frequency = number(after, "frequency")?;
    if frequency == 0 || frequency != number(before, "frequency")? {
        return None;
    }
    let ticks = number(after, "ticks")?.checked_sub(number(before, "ticks")?)?;
    let operations = number(after, "operations")?.checked_sub(number(before, "operations")?)?;
    if operations == 0 {
        return None;
    }
    let value = ticks as f64 / frequency as f64 / operations as f64 * 1000.0;
    value.is_finite().then_some(value)
}

pub fn performance(previous: &mut Value, cancel: &AtomicBool) -> Result<Value, String> {
    #[cfg(windows)]
    {
        win32::performance(previous, cancel)
    }
    #[cfg(target_os = "linux")]
    {
        crate::platform_linux::performance(previous, cancel)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (previous, cancel);
        Ok(json!({"disks":[],"error":"Desteklenmeyen işletim sistemi."}))
    }
}

pub fn volume_root(letter: &str) -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if letter.len() != 1 || !letter.as_bytes()[0].is_ascii_uppercase() {
            return Err("Geçersiz bölüm harfi.".into());
        }
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        if !matches!(
            unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(wide.as_ptr()) },
            2 | 3
        ) {
            return Err("Yalnız yerel disk bölümleri test edilebilir.".into());
        }
        Ok(root.into())
    }
    #[cfg(target_os = "linux")]
    {
        if !letter.starts_with('/') || letter.contains('\0') || letter.split('/').any(|c| c == "..")
        {
            return Err("Geçersiz Linux bağlama noktası.".into());
        }
        let pb = PathBuf::from(letter);
        if !pb.is_dir() {
            return Err(format!("Bağlama noktası bulunamadı: {letter}"));
        }
        Ok(pb)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = letter;
        Err("Bu işlem bu platformda desteklenmiyor.".into())
    }
}

pub fn reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return true;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub fn file_within(file: &std::fs::File, root: &Path) -> Result<(), String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let actual = {
        use std::os::windows::io::AsRawHandle;
        let mut text = vec![0u16; 32768];
        let n = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                text.as_mut_ptr(),
                text.len() as u32,
                0,
            )
        } as usize;
        if n == 0 || n >= text.len() {
            return Err("Dosyanın gerçek hedefi doğrulanamadı.".into());
        }
        PathBuf::from(String::from_utf16(&text[..n]).map_err(|e| e.to_string())?)
    };
    #[cfg(not(windows))]
    let actual = {
        use std::os::unix::io::AsRawFd;
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|e| e.to_string())?
    };
    if actual.starts_with(root) {
        Ok(())
    } else {
        Err("Açılan dosya doğrulanan bölümün dışında.".into())
    }
}

/// Discovers `smartctl` on the host platform.
pub fn discover_smartctl() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        crate::platform_linux::discover_smartctl()
    }
    #[cfg(windows)]
    {
        if let Some(sibling) = std::env::current_exe().ok().and_then(|exe| {
            exe.parent().map(|dir| {
                let raw = dir.join("smartmontools/bin/smartctl.exe");
                PathBuf::from(raw.to_string_lossy().trim_start_matches("\\\\?\\"))
            })
        }) {
            if sibling.is_file() {
                return sibling;
            }
        }
        system_executable("smartctl.exe")
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        system_executable("smartctl.exe")
    }
}

/// Maps a Win32 `LANGID` (`GetUserDefaultUILanguage`) to `"tr"` or `"en"`.
///
/// Only Turkish primary language (`0x1f`) maps to `"tr"`; every other language
/// defaults to `"en"` so international Windows systems fall back to English.
pub fn language_from_win32_lang_id(lang_id: u16) -> &'static str {
    const LANG_TURKISH: u16 = 0x1f;
    if (lang_id & 0x03ff) == LANG_TURKISH {
        "tr"
    } else {
        "en"
    }
}

/// Detects the operating system UI language (`"tr"` or `"en"`).
pub fn detect_system_language() -> &'static str {
    #[cfg(windows)]
    {
        let lang_id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
        language_from_win32_lang_id(lang_id)
    }
    #[cfg(not(windows))]
    {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                let norm = val.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    continue;
                }
                return if norm == "tr" || norm.starts_with("tr_") || norm.starts_with("tr-") {
                    "tr"
                } else {
                    "en"
                };
            }
        }
        "en"
    }
}

#[cfg(test)]
mod tests {
    use super::language_from_win32_lang_id;

    #[test]
    fn win32_lang_id_maps_turkish_to_tr_and_others_to_en() {
        assert_eq!(language_from_win32_lang_id(0x041F), "tr");
        assert_eq!(language_from_win32_lang_id(0x0409), "en");
        assert_eq!(language_from_win32_lang_id(0x0809), "en");
        assert_eq!(language_from_win32_lang_id(0x0407), "en");
        assert_eq!(language_from_win32_lang_id(0), "en");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_helper_map_tests {
    use super::*;
    use crate::linux_priv::HelperOp;

    fn vecs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn smart_args_to_helper_op_maps_all_supported_smartctl_invocations() {
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["--scan"])),
            Some(HelperOp::SmartScan { open: false })
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["--scan-open"])),
            Some(HelperOp::SmartScan { open: true })
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["-d", "nvme", "-t", "short", "/dev/nvme0"])),
            Some(HelperOp::SmartSelfTest { ref device, ref device_type, ref mode })
            if device == "/dev/nvme0" && device_type.as_deref() == Some("nvme") && mode == "short"
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["-X", "/dev/sda"])),
            Some(HelperOp::SmartSelfTest { ref mode, .. }) if mode == "abort"
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["-d", "sat", "-s", "apm,128", "/dev/sda"])),
            Some(HelperOp::SmartApm { ref device, ref device_type, level: 128 })
            if device == "/dev/sda" && device_type.as_deref() == Some("sat")
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["-a", "/dev/sda"])),
            Some(HelperOp::SmartQuery { ref mode, .. }) if mode == "all"
        ));
        assert!(matches!(
            smart_args_to_helper_op(&vecs(&["-i", "-H", "-A", "/dev/sda"])),
            Some(HelperOp::SmartQuery { ref mode, .. }) if mode == "health"
        ));
        assert!(smart_args_to_helper_op(&vecs(&["-a", "/etc/passwd"])).is_none());
    }
}
