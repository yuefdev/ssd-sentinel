use std::collections::HashMap;

pub(super) const WINDOWS_EPOCH_OFFSET_100NS: i64 = 116_444_736_000_000_000;
pub(super) const MIN_VALID_UNIX_SEC: i64 = 1_104_537_600; // 2005-01-01
pub(super) const MAX_VALID_UNIX_SEC: i64 = 2_208_988_800; // 2040-01-01
pub(super) const MAX_FORENSIC_APPS: usize = 160;

#[derive(Clone, Debug)]
pub struct ForensicAppTrace {
    pub exe_path: String,
    pub name: String,
    pub publisher: Option<String>,
    pub sources: Vec<String>,
    pub run_count: Option<u32>,
    pub last_run_at: Option<String>,
    pub vss_path: Option<String>,
    pub drive_letter: String,
    pub is_game: bool,
    pub install_dir: Option<String>,
    pub appdata_paths: Vec<String>,
    pub leftover_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct VssSnapshotFile {
    pub original_path: String,
    pub vss_path: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
    pub drive_letter: String,
}

#[derive(Clone, Debug)]
pub struct CachedMsiFile {
    pub msi_path: String,
    pub product_name: String,
    pub publisher: Option<String>,
    pub size_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct AppDataEntry {
    pub folder_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub scope: String,
    pub is_installed: bool,
    pub has_registry_key: bool,
    pub modified_at: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DownloadsInstaller {
    pub path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
    pub drive_letter: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedPrefetch {
    pub exe_name: String,
    pub full_path: Option<String>,
    pub run_count: u32,
    pub last_run_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedGameConfig {
    pub exe_path: String,
    pub title: Option<String>,
    pub is_game: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UsnDeletedRecord {
    pub file_ref: u64,
    pub parent_ref: u64,
    pub file_name: String,
    pub deleted_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndxGhostEntry {
    pub parent_ref: u64,
    pub file_name: String,
    pub real_size: u64,
    pub modified_at: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct VolumeMap {
    /// Lowercased `\device\harddiskvolume3` -> `"C:"` (sorted longest-first).
    pub device_to_drive: Vec<(String, String)>,
    /// Lowercased volume GUID `"{xxxxxxxx-xxxx-...}"` -> `"C:"`.
    pub guid_to_drive: HashMap<String, String>,
    /// Volume serial number (32-bit NTFS serial) -> `"C:"`.
    pub serial_to_drive: HashMap<u32, String>,
    /// System drive prefix, e.g. `"C:"`.
    pub system_drive: String,
}

#[derive(Clone, Debug, Default)]
pub struct ForensicSweep {
    pub traces: Vec<ForensicAppTrace>,
    pub vss_shadows_found: usize,
    pub vss_files: Vec<VssSnapshotFile>,
    pub cached_msis: Vec<CachedMsiFile>,
    pub source_counts: HashMap<String, usize>,
    pub appdata_entries: Vec<AppDataEntry>,
    pub downloads_installers: Vec<DownloadsInstaller>,
}
