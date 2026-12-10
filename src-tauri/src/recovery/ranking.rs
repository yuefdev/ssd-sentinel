use super::classifier::is_env_filename;
#[cfg(any(windows, target_os = "linux"))]
use super::classifier::{category_for_file, is_game_path};
use super::priority;
#[cfg(any(windows, target_os = "linux"))]
use super::types::ParsedMftDeleted;
use super::types::{
    DeletedAppBundle, RecoveredItem, MAX_MFT_PROBE, MAX_RESULTS, RESERVED_PROJECT_RESULTS,
};
use serde_json::{json, Value};
use std::{cmp::Reverse, collections::HashSet};

pub(crate) fn annotate_recovery_file_kinds(items: &mut Value) {
    for item in items.as_array_mut().into_iter().flatten() {
        let Some(record) = item.as_object_mut() else {
            continue;
        };
        if record.get("file_kind").is_some_and(Value::is_string) {
            continue;
        }
        let field = |key| record.get(key).and_then(Value::as_str).unwrap_or("");
        let kind = priority::file_kind(
            field("name"),
            field("original_path"),
            field("extension"),
            field("category"),
            field("source") != "carved",
        );
        record.insert("file_kind".to_owned(), json!(kind));
    }
}

fn recovery_availability(item: &RecoveredItem) -> u8 {
    if !item.openable || item.trim_zeroed || item.media_status.as_deref() == Some("unrecoverable") {
        0
    } else if matches!(item.source.as_str(), "usn_journal" | "indx_slack") {
        1
    } else {
        2
    }
}

fn recovered_file_kind(item: &RecoveredItem) -> priority::FileKind {
    priority::file_kind(
        &item.name,
        &item.original_path,
        &item.extension,
        &item.category,
        item.source != "carved",
    )
}

pub(super) fn prioritize_recovery_results(
    items: &mut Vec<RecoveredItem>,
    apps: &[DeletedAppBundle],
    developer_mode: bool,
) {
    items.sort_by_cached_key(|item| {
        let env =
            developer_mode && (is_env_filename(&item.name) || is_env_filename(&item.original_path));
        Reverse((
            recovery_availability(item),
            env,
            recovered_file_kind(item),
            item.source == "vss_shadow",
            item.confidence,
            item.deleted_at.clone(),
        ))
    });

    if items.len() <= MAX_RESULTS || developer_mode {
        items.truncate(MAX_RESULTS);
        return;
    }

    // App cards link to records in this same result set, so keep their restore targets.
    let mut protected_ids: HashSet<String> = apps
        .iter()
        .filter_map(|app| app.recoverable_item_id.clone())
        .collect();
    protected_ids.extend(
        items
            .iter()
            .filter(|item| {
                recovery_availability(item) == 2
                    && recovered_file_kind(item) == priority::FileKind::Project
            })
            .take(RESERVED_PROJECT_RESULTS)
            .map(|item| item.id.clone()),
    );
    let reserved = items
        .iter()
        .filter(|item| protected_ids.contains(&item.id))
        .count();
    let mut remaining = MAX_RESULTS.saturating_sub(reserved);
    items.retain(|item| {
        if protected_ids.contains(&item.id) {
            return true;
        }
        if remaining == 0 {
            return false;
        }
        remaining -= 1;
        true
    });
}

#[cfg(any(windows, target_os = "linux"))]
#[derive(Clone, Debug)]
pub(super) struct MftCandidate {
    pub(super) parsed: ParsedMftDeleted,
    pub(super) full_path: String,
    pub(super) priority: (bool, priority::FileKind, u8),
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn candidate_priority(
    name: &str,
    full_path: &str,
    ext: &str,
    size: u64,
    dev_only: bool,
) -> (bool, priority::FileKind, u8) {
    let category = category_for_file(ext, full_path, &[], None).0;
    let kind = priority::file_kind(name, full_path, ext, category, true);
    let lower_path = full_path.to_ascii_lowercase();
    let mut score = if is_game_path(&lower_path) { 40 } else { 0 };
    if lower_path.contains("\\users\\")
        || lower_path.contains("/home/")
        || lower_path.contains("\\downloads\\")
        || lower_path.contains("/downloads/")
        || lower_path.contains("\\desktop\\")
        || lower_path.contains("/desktop/")
        || lower_path.contains("\\documents\\")
        || lower_path.contains("/documents/")
    {
        score += 35;
    }
    if size >= 128 * 1024 {
        score += 20;
    }
    (dev_only && is_env_filename(name), kind, score)
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn limit_mft_candidates(candidates: &mut Vec<MftCandidate>, mixed_scan: bool) {
    if !mixed_scan || candidates.len() <= MAX_MFT_PROBE {
        candidates.truncate(MAX_MFT_PROBE);
        return;
    }

    let count = |kind, limit| {
        candidates
            .iter()
            .filter(|file| file.priority.1 == kind)
            .take(limit)
            .count()
    };
    let mut projects = count(priority::FileKind::Project, RESERVED_PROJECT_RESULTS);
    let mut installers = count(priority::FileKind::Installer, 48);
    let mut remaining = MAX_MFT_PROBE - projects - installers;
    candidates.retain(|candidate| {
        let slots = match candidate.priority.1 {
            priority::FileKind::Project if projects > 0 => &mut projects,
            priority::FileKind::Installer if installers > 0 => &mut installers,
            _ => &mut remaining,
        };
        if *slots == 0 {
            return false;
        }
        *slots -= 1;
        true
    });
}
