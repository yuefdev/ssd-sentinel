use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const WINDOWS_EPOCH_OFFSET_100NS: i64 = 116_444_736_000_000_000;
pub(super) const MAX_RESULTS: usize = 800;
pub(super) const RESERVED_PROJECT_RESULTS: usize = 64;
pub(super) const MAX_MFT_COLLECT: usize = 8_000;
pub(super) const MAX_MFT_PROBE: usize = 800;
pub(super) const MAX_MFT_DIRS: usize = 250_000;
pub(super) const MAX_CARVED_ITEMS: usize = 500;
pub(super) const MAX_SYSTEM_CARVED: usize = 40;
pub(super) const MAX_APPS: usize = 100;
pub(super) const MAX_RESTORE_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const MAX_MEDIA_REPAIR_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const MAX_MEDIA_INSPECT_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_PREVIEW_IMAGE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PREVIEW_TEXT_BYTES: usize = 16 * 1024;
pub(super) const FULL_SCAN_CAP_BYTES: u64 = 512 * 1024 * 1024 * 1024;

fn default_openable() -> bool {
    true
}

fn default_app_category() -> String {
    "Uygulama".into()
}

fn default_recovery_status() -> String {
    "reinstall_only".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveredItem {
    pub id: String,
    pub name: String,
    pub original_path: String,
    pub extension: String,
    pub category: String,
    #[serde(default)]
    pub sub_type: String,
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    pub size_bytes: u64,
    pub deleted_at: Option<String>,
    pub source: String,
    pub confidence: u32,
    pub status_label: String,
    pub entropy: f64,
    pub trim_zeroed: bool,
    pub ai_summary: String,
    pub source_letter: String,
    pub locator: Value,
    #[serde(default)]
    pub media_status: Option<String>,
    #[serde(default = "default_openable")]
    pub openable: bool,
    #[serde(default)]
    pub repair_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeletedAppBundle {
    pub name: String,
    pub publisher: Option<String>,
    pub exe_path: String,
    pub installer_found: bool,
    pub recoverable_item_id: Option<String>,
    pub appdata_paths: Vec<String>,
    pub winget_hint: String,
    pub confidence: u32,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub run_count: Option<u32>,
    #[serde(default)]
    pub last_run_at: Option<String>,
    #[serde(default)]
    pub vss_recoverable: bool,
    #[serde(default = "default_app_category")]
    pub category: String,
    #[serde(default = "default_recovery_status")]
    pub recovery_status: String,
    #[serde(default)]
    pub leftover_bytes: u64,
    #[serde(default)]
    pub install_dir: Option<String>,
    #[serde(default)]
    pub drive_letter: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedMftDeleted {
    pub record_index: u64,
    pub parent_record: u64,
    pub name: String,
    pub real_size: u64,
    pub deleted_at: Option<String>,
    pub resident_bytes: Option<Vec<u8>>,
    pub runs: Vec<(i64, u64)>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MftEntry {
    Directory {
        record_index: u64,
        parent_record: u64,
        name: String,
    },
    DeletedFile(ParsedMftDeleted),
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeIntelligence {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub subsystem: u16,
    pub estimated_size: u64,
    pub rsrc_offset: Option<(u64, u64)>,
    pub installer_kind: Option<String>,
    pub product_name: Option<String>,
    pub original_filename: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CarvedSignature {
    pub ext: &'static str,
    pub category: &'static str,
    pub sub_type: String,
    pub estimated_size: u64,
    pub product_name: Option<String>,
    pub publisher: Option<String>,
    pub suggested_name: Option<String>,
    pub rsrc_offset: Option<(u64, u64)>,
}
