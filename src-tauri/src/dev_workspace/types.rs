use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const MIB: u64 = 1024 * 1024;
pub(super) const GIB: u64 = 1024 * 1024 * 1024;
pub const DEV_SCAN_TIME_BUDGET: Duration = Duration::from_millis(4500);
pub const DEV_CACHE_TIME_BUDGET: Duration = Duration::from_millis(3000);
pub(super) const DEV_MAX_DIRS: usize = 20_000;
pub(super) const DEV_MAX_SIZE_ENTRIES: usize = 600_000;
pub(super) const DEV_MAX_DEPTH: usize = 4;
pub(super) const STALE_DAYS: u64 = 14;
pub(super) const MIN_CACHE_BYTES: u64 = 10 * MIB;
pub(super) const HDD_TARGET_MIN_FREE: u64 = 10 * GIB;
pub(super) const SSD_TARGET_MIN_FREE: u64 = 20 * GIB;
pub(super) const MAX_CLEAN_DEPTH: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevArtifact {
    pub id: String,
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub clean_token: String,
    #[serde(default)]
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub hardlinked_files: u64,
    #[serde(default)]
    pub crosses_subvolume: bool,
    #[serde(default)]
    pub cow_warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevProject {
    pub id: String,
    pub name: String,
    pub path: String,
    pub stack: String,
    pub days_untouched: u64,
    pub stale: bool,
    pub has_git: bool,
    pub has_env: bool,
    pub recent_git_edit: bool,
    pub artifact_bytes: u64,
    pub artifacts: Vec<DevArtifact>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevCacheItem {
    pub id: String,
    pub name: String,
    pub name_en: String,
    pub kind: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub days_untouched: u64,
    pub is_junction: bool,
    pub can_offload: bool,
    pub can_clean: bool,
    pub clean_token: Option<String>,
    pub note_tr: String,
    pub note_en: String,
    #[serde(default)]
    pub reclaimable_bytes: u64,
    #[serde(default)]
    pub hardlinked_files: u64,
    #[serde(default)]
    pub crosses_subvolume: bool,
    #[serde(default)]
    pub cow_warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WslVhdxItem {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub path: String,
    pub drive_letter: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevWorkspaceAnalysis {
    pub disk_id: String,
    pub letter: String,
    pub replay: bool,
    pub scanned_roots: Vec<String>,
    pub scan_ms: u64,
    pub truncated: bool,
    pub total_artifact_bytes: u64,
    pub stale_artifact_bytes: u64,
    pub total_cache_bytes: u64,
    pub total_vhdx_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub offload_target: Option<Value>,
    pub projects: Vec<DevProject>,
    pub global_caches: Vec<DevCacheItem>,
    pub vhdx_files: Vec<WslVhdxItem>,
    pub summary_tr: String,
    pub summary_en: String,
}

pub struct ScanConfig<'a> {
    pub roots: Vec<PathBuf>,
    pub profile_dirs: Vec<PathBuf>,
    pub vhdx: Vec<(PathBuf, &'static str)>,
    pub min_cache_bytes: u64,
    pub project_budget: Duration,
    pub cache_budget: Duration,
    pub forbidden: &'a dyn Fn(&Path) -> bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanKind {
    ProjectArtifact,
    PackageCache,
}
