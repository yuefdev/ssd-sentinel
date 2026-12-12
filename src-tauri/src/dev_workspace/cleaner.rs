use super::rules::CACHE_RULES;
use super::types::{CleanKind, MAX_CLEAN_DEPTH};
use super::{
    dir_has_protected_marker, file_name_lower, fmt_gib, meta_is_reparse, path_is_reparse,
    probe_project, rule_for, rule_satisfied,
};
use crate::{cow_fs, process, tiering};
use serde_json::{json, Value};
use std::{
    path::{Component, Path},
    sync::atomic::{AtomicBool, Ordering},
};

fn normal_components_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn validate_cleanable_dev_path_inner(
    path: &Path,
    forbidden: &dyn Fn(&Path) -> bool,
    require_root_anchor: bool,
) -> Result<CleanKind, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Geçersiz temizlik yolu.".into());
    }
    if tiering::has_reparse_ancestor(path) {
        return Err(
            "Yalnız normal klasörler temizlenebilir (junction / sembolik bağ reddedildi).".into(),
        );
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Temizlenecek klasör bulunamadı.")?;
    if !meta.is_dir() || meta_is_reparse(&meta) {
        return Err(
            "Yalnız normal klasörler temizlenebilir (junction / sembolik bağ reddedildi).".into(),
        );
    }
    let canon = path.canonicalize().ok();
    if forbidden(path) || canon.as_deref().is_some_and(forbidden) {
        return Err("Sistem veya yasaklı yol temizlik için reddedildi.".into());
    }
    if cow_fs::is_btrfs_subvolume_root(path) {
        return Err("Btrfs subvolume boundary cannot be deleted by artifact cleanup.".into());
    }
    let name = file_name_lower(path);
    if let Some(rule) = rule_for(&name) {
        let parent = path.parent().ok_or("Üst klasör belirlenemedi.")?;
        if path_is_reparse(parent) {
            return Err("Üst klasör bir reparse point; temizlik reddedildi.".into());
        }
        let probe = probe_project(parent).ok_or(
            "Üst klasörde tanınan bir proje bildirimi (package.json, Cargo.toml, ...) yok.",
        )?;
        if !rule_satisfied(rule, &probe.manifests) {
            return Err("Bu klasör için gerekli proje bildirimi üst klasörde bulunamadı.".into());
        }
        if dir_has_protected_marker(path) {
            return Err(".git veya .env içeren klasör temizlenemez.".into());
        }
        return Ok(CleanKind::ProjectArtifact);
    }
    let check_path = canon.as_deref().unwrap_or(path);
    let comps = normal_components_lower(check_path);
    if CACHE_RULES.iter().filter(|r| r.can_clean).any(|r| {
        let user_profile_match = comps.len() >= r.rel.len() + 2 && {
            let users_idx = comps.len() - r.rel.len() - 2;
            (!require_root_anchor || users_idx == 0)
                && (comps[users_idx] == "users" || comps[users_idx] == "home")
                && comps[users_idx + 2..]
                    .iter()
                    .zip(r.rel)
                    .all(|(a, b)| a == b)
        };
        let root_profile_match = comps.len() > r.rel.len() && {
            let root_idx = comps.len() - r.rel.len() - 1;
            (!require_root_anchor || root_idx == 0)
                && comps[root_idx] == "root"
                && comps[root_idx + 1..].iter().zip(r.rel).all(|(a, b)| a == b)
        };
        user_profile_match || root_profile_match
    }) {
        if dir_has_protected_marker(path) {
            return Err(".git veya .env içeren klasör temizlenemez.".into());
        }
        return Ok(CleanKind::PackageCache);
    }
    Err("Bu klasör güvenli temizlik izin listesinde değil.".into())
}

/// Accepts only manifest-paired rebuildable artifacts or allowlisted user-profile package caches.
pub fn validate_cleanable_dev_path(
    path: &Path,
    forbidden: &dyn Fn(&Path) -> bool,
) -> Result<CleanKind, String> {
    validate_cleanable_dev_path_inner(path, forbidden, false)
}

struct CleanStats {
    bytes: u64,
    files: u64,
    skipped: u64,
}

fn clear_readonly(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta_is_reparse(&meta) {
            return;
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

fn remove_tree(
    dir: &Path,
    depth: usize,
    root_dev: Option<u64>,
    tracker: &mut cow_fs::HardlinkTracker,
    cancel: &AtomicBool,
    stats: &mut CleanStats,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<(), String> {
    if depth > MAX_CLEAN_DEPTH {
        stats.skipped += 1;
        return Ok(());
    }
    if path_is_reparse(dir) {
        stats.skipped += 1;
        return Ok(());
    }
    let read = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            stats.skipped += 1;
            return Ok(());
        }
    };
    for entry in read.flatten() {
        if cancel.load(Ordering::SeqCst) {
            return Err(process::CANCELLED.into());
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            stats.skipped += 1;
            continue;
        };
        if meta_is_reparse(&meta) {
            // Unlink the junction / symlink itself; never recurse into its target.
            let removed = std::fs::remove_dir(&path).or_else(|_| std::fs::remove_file(&path));
            if removed.is_err() {
                stats.skipped += 1;
            }
            continue;
        }
        if meta.is_dir() {
            if cow_fs::crosses_subvolume_boundary(root_dev, &path, &meta) {
                stats.skipped += 1;
                continue;
            }
            remove_tree(
                &path,
                depth + 1,
                root_dev,
                tracker,
                cancel,
                stats,
                on_progress,
            )?;
            if std::fs::remove_dir(&path).is_err() {
                stats.skipped += 1;
            }
            continue;
        }
        let links = cow_fs::inspect_file_links(&path, &meta);
        let size = meta.len();
        let mut result = std::fs::remove_file(&path);
        if result.is_err() {
            clear_readonly(&path);
            result = std::fs::remove_file(&path);
        }
        match result {
            Ok(()) => {
                let unique_delta = tracker.record_links(size, links);
                stats.bytes = stats.bytes.saturating_add(unique_delta);
                stats.files += 1;
                if stats.files.is_multiple_of(200) {
                    on_progress(stats.files, stats.bytes);
                }
            }
            Err(_) => stats.skipped += 1,
        }
    }
    Ok(())
}

/// Deletes a validated rebuildable artifact directory. Cancellation is safe: everything removed so
/// far is regenerable by the project's package manager / compiler.
pub fn clean_dev_artifact_path(
    path: &Path,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64),
    forbidden: &dyn Fn(&Path) -> bool,
) -> Result<Value, String> {
    let kind = validate_cleanable_dev_path(path, forbidden)?;
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).map(|m| m.dev()).ok()
    };
    #[cfg(not(unix))]
    let root_dev: Option<u64> = None;
    let mut tracker = cow_fs::HardlinkTracker::new();
    let mut stats = CleanStats {
        bytes: 0,
        files: 0,
        skipped: 0,
    };
    remove_tree(
        path,
        0,
        root_dev,
        &mut tracker,
        cancel,
        &mut stats,
        on_progress,
    )?;
    stats.bytes = tracker.reclaimable_bytes(stats.skipped == 0);
    let root_removed = std::fs::remove_dir(path).is_ok();
    let path_str = path.to_string_lossy().into_owned();
    Ok(json!({
        "status": "completed",
        "path": path_str,
        "kind": if kind == CleanKind::ProjectArtifact { "project_artifact" } else { "package_cache" },
        "freed_bytes": stats.bytes,
        "removed_files": stats.files,
        "skipped": stats.skipped,
        "root_removed": root_removed,
        "message_tr": format!(
            "{} temizlendi: {} serbest bırakıldı ({} dosya{}).",
            path_str,
            fmt_gib(stats.bytes, true),
            stats.files,
            if stats.skipped > 0 { format!(", {} öğe kilitli olduğu için atlandı", stats.skipped) } else { String::new() }
        ),
        "message": format!(
            "{} cleaned: {} freed ({} files{}).",
            path_str,
            fmt_gib(stats.bytes, false),
            stats.files,
            if stats.skipped > 0 { format!(", {} locked items skipped", stats.skipped) } else { String::new() }
        )
    }))
}

/// Production wrapper that applies the real 25-entry system path firewall and root-anchored
/// package-cache path validation.
pub fn clean_dev_artifact_checked(
    path: &Path,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<Value, String> {
    validate_cleanable_dev_path_inner(path, &tiering::is_forbidden_path, true)?;
    clean_dev_artifact_path(path, cancel, on_progress, &tiering::is_forbidden_path)
}
