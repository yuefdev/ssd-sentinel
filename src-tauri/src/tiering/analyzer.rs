use super::firewall::{has_forbidden_components, is_existing_reparse};
use super::scoring::{compute_slc_health, is_ssd_disk, score_unchecked};
#[cfg(windows)]
use super::win;
#[cfg(any(windows, target_os = "linux"))]
use super::SSD_EXTENT_THRESHOLD;
use super::{GIB, MIB};
use crate::{cow_fs, model::Disk, platform};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

const SSD_COMPANION_MIN_FREE_BYTES: u64 = 20 * GIB;
const ANALYZE_MAX_ENTRIES: usize = 12_000;
const ANALYZE_TIME_BUDGET: Duration = Duration::from_millis(3500);
const ANALYZE_TOP_CANDIDATES: usize = 25;
#[cfg(any(windows, target_os = "linux"))]
const ANALYZE_EXTENT_SAMPLE_LIMIT: usize = 400;

const USER_SUBLOCATIONS: &[&str] = &[
    "Downloads",
    "Videos",
    "Documents",
    "Desktop",
    "Music",
    "Pictures",
];

const CONTAINER_DIR_NAMES: &[&str] = &[
    "games",
    "oyunlar",
    "steamlibrary",
    "downloads",
    "videos",
    "documents",
    "desktop",
    "music",
    "pictures",
];

pub(super) fn volume_id_eq(a: &str, b: &str) -> bool {
    if a.starts_with('/') || b.starts_with('/') {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn volume_supports_tiering(vol: &Value) -> bool {
    let fs = vol["filesystem"].as_str().unwrap_or("");
    if cfg!(windows) {
        fs == "NTFS"
    } else {
        !fs.trim().is_empty()
    }
}

fn find_companion(disks: &[Disk], selected: &Disk, letter: &str) -> (Option<&'static str>, Value) {
    let selected_is_ssd = is_ssd_disk(selected);
    let mut best: Option<(u64, Value)> = None;

    if selected_is_ssd {
        // SSD -> best HDD volume with maximum free space.
        for disk in disks {
            if disk.id == selected.id || disk.kind != "HDD" {
                continue;
            }
            for vol in &disk.volumes {
                let Some(v_letter) = vol["letter"].as_str() else {
                    continue;
                };
                if !platform::is_valid_volume_id(v_letter) || volume_id_eq(v_letter, letter) {
                    continue;
                }
                if !volume_supports_tiering(vol) {
                    continue;
                }
                let free = vol["free_bytes"].as_u64().unwrap_or(0);
                if free == 0 {
                    continue;
                }
                if best.as_ref().is_none_or(|(b, _)| free > *b) {
                    best = Some((
                        free,
                        json!({
                            "disk_id": disk.id,
                            "model": disk.model,
                            "letter": v_letter,
                            "type": disk.kind,
                            "free_bytes": free,
                            "role": "hdd_archive"
                        }),
                    ));
                }
            }
        }
        match best {
            Some((_, val)) => (Some("hdd_archive"), val),
            None => (None, Value::Null),
        }
    } else {
        // HDD -> best SSD volume with >= 20 GiB free space.
        for disk in disks {
            if disk.id == selected.id || !is_ssd_disk(disk) {
                continue;
            }
            for vol in &disk.volumes {
                let Some(v_letter) = vol["letter"].as_str() else {
                    continue;
                };
                if !platform::is_valid_volume_id(v_letter) || volume_id_eq(v_letter, letter) {
                    continue;
                }
                if !volume_supports_tiering(vol) {
                    continue;
                }
                let free = vol["free_bytes"].as_u64().unwrap_or(0);
                if free < SSD_COMPANION_MIN_FREE_BYTES {
                    continue;
                }
                if best.as_ref().is_none_or(|(b, _)| free > *b) {
                    best = Some((
                        free,
                        json!({
                            "disk_id": disk.id,
                            "model": disk.model,
                            "letter": v_letter,
                            "type": disk.kind,
                            "free_bytes": free,
                            "role": "ssd_boost"
                        }),
                    ));
                }
            }
        }
        match best {
            Some((_, val)) => (Some("ssd_boost"), val),
            None => (None, Value::Null),
        }
    }
}

fn volume_space_info(selected: &Disk, letter: &str, allow_live_fallback: bool) -> (u64, u64) {
    if let Some(vol) = selected.volumes.iter().find(|v| {
        v["letter"]
            .as_str()
            .is_some_and(|l| volume_id_eq(l, letter))
    }) {
        let size = vol["size_bytes"].as_u64().unwrap_or(0);
        let free = vol["free_bytes"].as_u64().unwrap_or(0);
        if size > 0 {
            return (size, free);
        }
    }
    #[cfg(windows)]
    if allow_live_fallback {
        if let Some((size, free)) = win::volume_free_space(&format!("{letter}:\\")) {
            return (size, free);
        }
    }
    #[cfg(target_os = "linux")]
    if allow_live_fallback && letter.starts_with('/') {
        if let Some((size, free)) = crate::platform_linux::statvfs_bytes(Path::new(letter)) {
            return (size, free);
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = allow_live_fallback;
    (0, 0)
}

pub(super) fn days_since_touched(meta: &std::fs::Metadata, now: SystemTime) -> u64 {
    let mtime = meta.modified().ok();
    let atime = meta.accessed().ok().filter(|t| *t <= now);
    let latest = match (mtime, atime) {
        (Some(m), Some(a)) => Some(if a > m { a } else { m }),
        (Some(m), None) => Some(m),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    latest
        .and_then(|t| now.duration_since(t).ok())
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn candidate_id(path: &Path) -> String {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    format!("{:x}", Sha256::digest(lower.as_bytes()))[..16].to_owned()
}

struct ScanState {
    started: Instant,
    now: SystemTime,
    entries_visited: usize,
    extent_samples: usize,
    extreme_fragmented_count: u64,
    worst_extents: u64,
}

impl ScanState {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            now: SystemTime::now(),
            entries_visited: 0,
            extent_samples: 0,
            extreme_fragmented_count: 0,
            worst_extents: 0,
        }
    }

    fn budget_exhausted(&self) -> bool {
        self.entries_visited >= ANALYZE_MAX_ENTRIES || self.started.elapsed() >= ANALYZE_TIME_BUDGET
    }

    fn sample_extents(&mut self, path: &Path, size_bytes: u64) {
        #[cfg(any(windows, target_os = "linux"))]
        {
            if self.extent_samples >= ANALYZE_EXTENT_SAMPLE_LIMIT
                || size_bytes < 64 * 1024
                || self.budget_exhausted()
            {
                return;
            }
            self.extent_samples += 1;
            #[cfg(windows)]
            let ext_count = win::query_path_extent_count(path);
            #[cfg(target_os = "linux")]
            let ext_count = crate::platform_linux::fiemap_extents(path).map(|v| v.len());
            if let Some(count) = ext_count {
                let c = count as u64;
                if c > self.worst_extents {
                    self.worst_extents = c;
                }
                if count >= SSD_EXTENT_THRESHOLD {
                    self.extreme_fragmented_count += 1;
                }
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (path, size_bytes);
        }
    }
}

struct RollupInfo {
    unique_bytes: u64,
    apparent_bytes: u64,
    reclaimable_bytes: u64,
    file_count: u64,
    days_untouched: u64,
    hardlinked_files: u64,
    is_btrfs: bool,
    crosses_subvolume: bool,
    reflink_supported: bool,
    warnings: Vec<String>,
}

/// Rolls up total size, file count, and most recent touch age (`min days_untouched`)
/// inside `dir`, deduplicating hardlinks by `(dev, ino)`, detecting Btrfs subvolume boundaries,
/// and strictly respecting scan entry/time budgets and skipping reparse points.
fn rollup_directory(dir: &Path, root: &Path, state: &mut ScanState) -> RollupInfo {
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(root).map(|m| m.dev()).ok()
    };
    #[cfg(not(unix))]
    let root_dev: Option<u64> = None;

    let is_btrfs_fs = cow_fs::is_btrfs(dir);
    let reflink_supported = cow_fs::supports_reflink_fs(dir);
    let mut crosses_subvolume = cow_fs::is_btrfs_subvolume_root(dir);
    let mut tracker = cow_fs::HardlinkTracker::new();
    let mut scan_complete = true;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut min_days = u64::MAX;

    while let Some((cur, depth)) = stack.pop() {
        if state.budget_exhausted() || depth > 6 {
            scan_complete = false;
            break;
        }
        if is_existing_reparse(&cur) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.filter_map(Result::ok) {
            if state.budget_exhausted() {
                scan_complete = false;
                break;
            }
            state.entries_visited += 1;
            let p = entry.path();
            if is_existing_reparse(&p) {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(root) {
                if has_forbidden_components(rel, None)
                    || (root == Path::new("/") && has_forbidden_components(&p, None))
                {
                    continue;
                }
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                if cow_fs::crosses_subvolume_boundary(root_dev, &p, &meta) {
                    crosses_subvolume = true;
                    continue;
                }
                if depth < 6 && stack.len() < 1024 {
                    stack.push((p, depth + 1));
                } else {
                    scan_complete = false;
                }
            } else if meta.is_file() {
                let sz = meta.len();
                let unique_delta = tracker.record_file(&p, &meta);
                let d = days_since_touched(&meta, state.now);
                if d < min_days {
                    min_days = d;
                }
                if unique_delta > 0 {
                    state.sample_extents(&p, sz);
                }
            }
        }
    }

    if min_days == u64::MAX {
        min_days = std::fs::metadata(dir)
            .map(|m| days_since_touched(&m, state.now))
            .unwrap_or(0);
    }
    let external_inodes = tracker.external_hardlink_inodes(scan_complete);
    let reclaimable = tracker.reclaimable_bytes(scan_complete);
    let warnings = cow_fs::build_cow_warnings(
        tracker.hardlinked_files,
        external_inodes,
        crosses_subvolume,
        is_btrfs_fs,
        reflink_supported,
    );
    RollupInfo {
        unique_bytes: tracker.unique_bytes,
        apparent_bytes: tracker.apparent_bytes,
        reclaimable_bytes: reclaimable,
        file_count: tracker.file_entries,
        days_untouched: min_days,
        hardlinked_files: tracker.hardlinked_files,
        is_btrfs: is_btrfs_fs,
        crosses_subvolume,
        reflink_supported,
        warnings,
    }
}

/// Read-only replay-safe builder: never touches the live filesystem, computes companion
/// pairing and volume metrics honestly from the snapshot metadata and stored moves.
pub fn analyze_volume_replay(
    disks: &[Disk],
    selected: &Disk,
    letter: &str,
    active_moves: &[Value],
) -> Value {
    let is_ssd = is_ssd_disk(selected);
    let (size_bytes, free_bytes) = volume_space_info(selected, letter, false);
    let fill_percent = if size_bytes > 0 {
        let raw = (size_bytes.saturating_sub(free_bytes)) as f64 / size_bytes as f64 * 100.0;
        (raw.clamp(0.0, 100.0) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let (slc_pressure, slc_note_tr) = compute_slc_health(is_ssd, fill_percent);
    let (companion_role, companion) = find_companion(disks, selected, letter);
    json!({
        "disk_id": selected.id,
        "letter": letter,
        "disk_type": selected.kind,
        "is_ssd": is_ssd,
        "replay": true,
        "fill_percent": fill_percent,
        "free_bytes": free_bytes,
        "size_bytes": size_bytes,
        "slc_pressure": slc_pressure,
        "slc_note_tr": slc_note_tr,
        "extreme_fragmented_count": 0,
        "worst_extents": 0,
        "companion_role": companion_role,
        "companion": companion,
        "total_reclaimable_bytes": 0,
        "candidates": [],
        "active_moves": active_moves,
        "summary_tr": "Kayıt modunda canlı klasör taraması kapalıdır; yalnızca disk eşleştirme ve kayıtlı taşımalar gösterilir.",
        "summary_en": "Live folder scanning is disabled in replay mode; only drive matching and recorded moves are shown."
    })
}

/// Read-only volume analyzer on a live Windows volume letter.
pub fn analyze_volume(
    disks: &[Disk],
    selected: &Disk,
    letter: &str,
    active_moves: &[Value],
) -> Result<Value, String> {
    if !platform::is_valid_volume_id(letter) {
        return Err("Geçersiz bölüm/bağlama noktası.".into());
    }
    let root = platform::volume_root(letter)?;
    analyze_volume_root(&root, disks, selected, letter, active_moves, 10 * MIB)
}

/// Read-only analyzer operating on an explicit `root` directory (live drive root or
/// `tempfile::tempdir()` in tests). Checks forbidden paths strictly relative to `root`.
pub fn analyze_volume_root(
    root: &Path,
    disks: &[Disk],
    selected: &Disk,
    letter: &str,
    active_moves: &[Value],
    min_size_bytes: u64,
) -> Result<Value, String> {
    if !root.is_dir() {
        return Err(format!("Analiz kökü bulunamadı: {}", root.display()));
    }
    let is_ssd = is_ssd_disk(selected);
    let (size_bytes, free_bytes) = volume_space_info(selected, letter, true);
    let fill_percent = if size_bytes > 0 {
        let raw = (size_bytes.saturating_sub(free_bytes)) as f64 / size_bytes as f64 * 100.0;
        (raw.clamp(0.0, 100.0) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let (slc_pressure, slc_note_tr) = compute_slc_health(is_ssd, fill_percent);
    let (companion_role, companion) = find_companion(disks, selected, letter);

    let active_sources: HashSet<String> = active_moves
        .iter()
        .filter_map(|m| m["source_path"].as_str())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut state = ScanState::new();
    let mut raw_candidates: Vec<(u32, u64, Value)> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    let mut consider_item =
        |item_path: PathBuf,
         is_dir: bool,
         state: &mut ScanState,
         raw_candidates: &mut Vec<(u32, u64, Value)>| {
            if state.budget_exhausted() {
                return;
            }
            let lower_full = item_path.to_string_lossy().to_ascii_lowercase();
            if active_sources.contains(&lower_full) || !seen_paths.insert(lower_full) {
                return;
            }
            if is_existing_reparse(&item_path) {
                return;
            }
            let Ok(rel) = item_path.strip_prefix(root) else {
                return;
            };
            if has_forbidden_components(rel, Some(is_dir))
                || (root == Path::new("/") && has_forbidden_components(&item_path, Some(is_dir)))
            {
                return;
            }
            let rollup = if is_dir {
                rollup_directory(&item_path, root, state)
            } else {
                let Ok(meta) = std::fs::symlink_metadata(&item_path) else {
                    return;
                };
                let sz = meta.len();
                let links = cow_fs::inspect_file_links(&item_path, &meta);
                let is_btrfs_fs = cow_fs::is_btrfs(&item_path);
                let reflink_supported = cow_fs::supports_reflink_fs(&item_path);
                let external = u64::from(links.nlink > 1);
                let hardlinked = u64::from(links.nlink > 1);
                let reclaimable = if links.nlink > 1 { 0 } else { sz };
                let warnings = cow_fs::build_cow_warnings(
                    hardlinked,
                    external,
                    false,
                    is_btrfs_fs,
                    reflink_supported,
                );
                state.sample_extents(&item_path, sz);
                RollupInfo {
                    unique_bytes: sz,
                    apparent_bytes: sz,
                    reclaimable_bytes: reclaimable,
                    file_count: 1,
                    days_untouched: days_since_touched(&meta, state.now),
                    hardlinked_files: hardlinked,
                    is_btrfs: is_btrfs_fs,
                    crosses_subvolume: false,
                    reflink_supported,
                    warnings,
                }
            };
            if rollup.crosses_subvolume {
                return;
            }
            let item_size = rollup.unique_bytes;
            let min_threshold = if is_dir {
                min_size_bytes.saturating_mul(2)
            } else {
                min_size_bytes
            };
            if item_size == 0 || item_size < min_threshold {
                return;
            }
            let Some(scored) =
                score_unchecked(rel, is_dir, item_size, rollup.days_untouched, is_ssd)
            else {
                return;
            };
            let score = if is_ssd {
                scored.cold_score
            } else {
                scored.hot_score
            };
            if score == 0 {
                return;
            }
            let name = item_path
                .file_name()
                .map(|n| {
                    let s = n.to_string_lossy();
                    s.rsplit(['/', '\\']).next().unwrap_or(&s).to_owned()
                })
                .unwrap_or_else(|| item_path.to_string_lossy().into_owned());
            raw_candidates.push((
                score,
                rollup.reclaimable_bytes,
                json!({
                    "id": candidate_id(&item_path),
                    "name": name,
                    "path": item_path.to_string_lossy(),
                    "is_dir": is_dir,
                    "size_bytes": item_size,
                    "apparent_size_bytes": rollup.apparent_bytes,
                    "reclaimable_bytes": rollup.reclaimable_bytes,
                    "file_count": rollup.file_count,
                    "hardlinked_files": rollup.hardlinked_files,
                    "is_btrfs": rollup.is_btrfs,
                    "crosses_subvolume": rollup.crosses_subvolume,
                    "reflink_capable": rollup.reflink_supported,
                    "cow_warnings": rollup.warnings,
                    "days_untouched": rollup.days_untouched,
                    "category": scored.category,
                    "score": score,
                    "reason_tr": scored.reason_tr,
                    "recommended_direction": scored.recommended_direction
                }),
            ));
        };

    // 1. Scan safe user profile locations:
    //    - Windows: <root>\Users\<profile>\<Downloads|Videos|...>
    //    - Linux: <root>/home/<user>/<Downloads|Videos|...> (or <root>/<user>/... if root IS /home)
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(root).map(|m| m.dev()).ok()
    };
    let mut profile_roots: Vec<PathBuf> = Vec::new();
    let win_users = root.join("Users");
    if win_users.is_dir() && !is_existing_reparse(&win_users) {
        profile_roots.push(win_users);
    }
    #[cfg(target_os = "linux")]
    {
        let linux_home = root.join("home");
        if linux_home.is_dir() && !is_existing_reparse(&linux_home) {
            profile_roots.push(linux_home);
        } else if root.file_name().is_some_and(|n| n == "home") {
            profile_roots.push(root.to_path_buf());
        }
    }
    for users_dir in profile_roots {
        if let Ok(profiles) = std::fs::read_dir(&users_dir) {
            for profile in profiles.filter_map(Result::ok) {
                if state.budget_exhausted() {
                    break;
                }
                let p_name = profile.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(
                    p_name.as_str(),
                    "default" | "default user" | "all users" | "defaultapppool" | "lost+found"
                ) {
                    continue;
                }
                let p_path = profile.path();
                if !p_path.is_dir() || is_existing_reparse(&p_path) {
                    continue;
                }
                #[cfg(unix)]
                if let Some(r_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    if std::fs::metadata(&p_path).is_ok_and(|m| m.dev() != r_dev) {
                        continue;
                    }
                }
                for sub in USER_SUBLOCATIONS {
                    if state.budget_exhausted() {
                        break;
                    }
                    let loc = p_path.join(sub);
                    if !loc.is_dir() || is_existing_reparse(&loc) {
                        continue;
                    }
                    if let Ok(children) = std::fs::read_dir(&loc) {
                        for child in children.filter_map(Result::ok) {
                            if state.budget_exhausted() {
                                break;
                            }
                            state.entries_visited += 1;
                            let cp = child.path();
                            let Ok(meta) = child.metadata() else {
                                continue;
                            };
                            if meta.is_dir() || meta.is_file() {
                                consider_item(cp, meta.is_dir(), &mut state, &mut raw_candidates);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Scan non-system top-level folders (e.g. Games, Arsiv, Videos) and top-level large files.
    if let Ok(top_entries) = std::fs::read_dir(root) {
        for entry in top_entries.filter_map(Result::ok) {
            if state.budget_exhausted() {
                break;
            }
            state.entries_visited += 1;
            let p = entry.path();
            if is_existing_reparse(&p) {
                continue;
            }
            let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name_lower == "users" || (cfg!(target_os = "linux") && name_lower == "home") {
                continue;
            }
            let Ok(rel) = p.strip_prefix(root) else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            #[cfg(unix)]
            if let Some(r_dev) = root_dev {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != r_dev {
                    continue;
                }
            }
            if has_forbidden_components(rel, Some(meta.is_dir())) {
                continue;
            }
            if meta.is_dir() {
                if CONTAINER_DIR_NAMES.contains(&name_lower.as_str()) {
                    if let Ok(children) = std::fs::read_dir(&p) {
                        for child in children.filter_map(Result::ok) {
                            if state.budget_exhausted() {
                                break;
                            }
                            state.entries_visited += 1;
                            let cp = child.path();
                            let Ok(cmeta) = child.metadata() else {
                                continue;
                            };
                            if cmeta.is_dir() || cmeta.is_file() {
                                consider_item(cp, cmeta.is_dir(), &mut state, &mut raw_candidates);
                            }
                        }
                    }
                } else {
                    consider_item(p, true, &mut state, &mut raw_candidates);
                }
            } else if meta.is_file() {
                consider_item(p, false, &mut state, &mut raw_candidates);
            }
        }
    }

    raw_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    raw_candidates.truncate(ANALYZE_TOP_CANDIDATES);

    let total_reclaimable_bytes: u64 = raw_candidates.iter().map(|(_, sz, _)| *sz).sum();
    let candidates: Vec<Value> = raw_candidates.into_iter().map(|(_, _, v)| v).collect();

    let (summary_tr, summary_en) = if is_ssd {
        if candidates.is_empty() {
            if state.extreme_fragmented_count > 0 {
                (
                    format!(
                        "{letter}: üzerinde taşınacak büyük soğuk veri bulunmadı; ancak {} aşırı parçalanmış (>=50 parça) dosya tespit edildi.",
                        state.extreme_fragmented_count
                    ),
                    format!(
                        "{letter}: no large cold data found to move; however, {} heavily fragmented (>=50 extents) files were detected.",
                        state.extreme_fragmented_count
                    ),
                )
            } else {
                (
                    format!(
                        "{letter}: SSD bölümü dengeli görünüyor; öne çıkan büyük soğuk veri bulunmadı."
                    ),
                    format!(
                        "{letter}: SSD volume looks balanced; no notable large cold data found."
                    ),
                )
            }
        } else {
            let gb = total_reclaimable_bytes as f64 / (GIB as f64);
            (
                format!(
                    "{letter}: üzerinde {} soğuk aday bulundu (toplam {gb:.2} GiB geri kazanılabilir); en yüksek parça sayısı: {}.",
                    candidates.len(),
                    state.worst_extents
                ),
                format!(
                    "{letter}: found {} cold candidates ({gb:.2} GiB reclaimable); highest extent count: {}.",
                    candidates.len(),
                    state.worst_extents
                ),
            )
        }
    } else if candidates.is_empty() {
        (
            format!("{letter}: HDD üzerinde terfi adayı sıcak klasör bulunmadı; HDD Dış-İz Hızlı Yerleşim çalıştırılabilir."),
            format!("{letter}: no hot folder candidates found for promotion on HDD; HDD outer-track placement can be run."),
        )
    } else {
        let gb = total_reclaimable_bytes as f64 / (GIB as f64);
        (
            format!(
                "{letter}: HDD üzerinde {} aktif sıcak aday bulundu (toplam {gb:.2} GiB).",
                candidates.len()
            ),
            format!(
                "{letter}: found {} active hot candidates on HDD ({gb:.2} GiB total).",
                candidates.len()
            ),
        )
    };

    Ok(json!({
        "disk_id": selected.id,
        "letter": letter,
        "disk_type": selected.kind,
        "is_ssd": is_ssd,
        "replay": false,
        "fill_percent": fill_percent,
        "free_bytes": free_bytes,
        "size_bytes": size_bytes,
        "slc_pressure": slc_pressure,
        "slc_note_tr": slc_note_tr,
        "extreme_fragmented_count": state.extreme_fragmented_count,
        "worst_extents": state.worst_extents,
        "companion_role": companion_role,
        "companion": companion,
        "total_reclaimable_bytes": total_reclaimable_bytes,
        "candidates": candidates,
        "active_moves": active_moves,
        "summary_tr": summary_tr,
        "summary_en": summary_en
    }))
}
