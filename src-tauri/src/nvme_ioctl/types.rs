use serde::{Deserialize, Serialize};
use serde_json::Value;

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
