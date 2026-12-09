use super::types::{DeletedAppBundle, RecoveredItem, MAX_APPS};
use crate::{
    forensics::{self, AppDataEntry, ForensicAppTrace},
    platform,
};
use std::collections::{HashMap, HashSet};

fn recovery_source_rank(source: &str, trim_zeroed: bool) -> u8 {
    if trim_zeroed {
        return 0;
    }
    match source {
        "vss_shadow" => 5,
        "recycle_bin" => 4,
        "installer_cache" => 3,
        "mft_resident" => 2,
        "mft_nonresident" | "carved" => 1,
        _ => 0,
    }
}

fn is_setup_like_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let fname = lower.rsplit(['\\', '/']).next().unwrap_or(&lower);
    lower.contains("\\downloads\\")
        || lower.contains("/downloads/")
        || lower.contains("\\windows\\installer\\")
        || fname.contains("setup")
        || fname.contains("installer")
        || fname.ends_with(".msi")
        || fname.ends_with(".msix")
        || fname.ends_with(".appimage")
        || fname.ends_with(".deb")
        || fname.ends_with(".rpm")
        || fname.ends_with(".flatpakref")
}

/// Correlates, noise-filters, deduplicates, categorizes, and ranks all deleted apps & games
/// from recoverable binaries, multi-source Windows/Linux forensic traces, and surviving AppData folders.
pub fn build_deleted_app_bundles(
    selected_letter: &str,
    items: &[RecoveredItem],
    traces: &[ForensicAppTrace],
    appdata_entries: &[AppDataEntry],
    vss_by_path: &HashMap<String, String>,
) -> Vec<DeletedAppBundle> {
    struct Acc {
        bundle: DeletedAppBundle,
        best_rank: u8,
        is_game_hint: bool,
        has_real_exe_path: bool,
        appdata_seen: HashSet<String>,
    }

    let selected_upper = platform::normalize_volume_id(selected_letter);
    let mut accs: Vec<Acc> = Vec::new();
    let mut idx_by_canon: HashMap<String, usize> = HashMap::new();

    // Index AppData folders by canonical app key for instant correlation
    let mut appdata_by_key: HashMap<String, Vec<&AppDataEntry>> = HashMap::new();
    for entry in appdata_entries {
        let k = forensics::canonical_app_key(&entry.folder_name);
        if k.len() >= 2 {
            appdata_by_key.entry(k).or_default().push(entry);
        }
    }

    let attach_appdata = |acc: &mut Acc, canon_key: &str| {
        if let Some(entries) = appdata_by_key.get(canon_key) {
            for e in entries {
                let pl = e.path.to_ascii_lowercase();
                if acc.appdata_seen.insert(pl) {
                    acc.bundle.appdata_paths.push(e.path.clone());
                    acc.bundle.leftover_bytes =
                        acc.bundle.leftover_bytes.saturating_add(e.size_bytes);
                    if !acc.bundle.sources.iter().any(|s| s == &e.scope) {
                        acc.bundle.sources.push(e.scope.clone());
                    }
                }
            }
        }
    };

    // 1. Index directly recoverable EXE/MSI/MSIX binaries (VSS, Recycle Bin, MSI/Downloads Cache, $MFT, Carved)
    for item in items {
        let is_app_item = matches!(item.category.as_str(), "exe_setup" | "game_portable")
            || matches!(
                item.extension.as_str(),
                "exe" | "msi" | "msix" | "appimage" | "deb" | "rpm"
            );
        if !is_app_item {
            continue;
        }
        if forensics::is_noise_app_exe(&item.original_path, item.product_name.as_deref()) {
            continue;
        }

        let raw_name = item
            .product_name
            .as_deref()
            .filter(|p| p.trim().len() >= 2)
            .unwrap_or(&item.name);
        let canon = forensics::canonical_app_key(raw_name);
        let canon = if canon.len() < 2 {
            forensics::canonical_app_key(&item.original_path)
        } else {
            canon
        };
        if canon.len() < 2 {
            continue;
        }

        let src_label = match item.source.as_str() {
            "vss_shadow" => "VSS Gölge Kopya",
            "installer_cache" => {
                if item.status_label.contains("İndirilenler") {
                    "İndirilenler Kurulumu"
                } else {
                    "Windows MSI Önbelleği"
                }
            }
            "recycle_bin" => "Geri Dönüşüm Kutusu",
            "carved" => "Derin PE Kazıma",
            "usn_journal" => "$UsnJrnl Günlüğü",
            _ => "NTFS $MFT",
        };
        let rank = recovery_source_rank(&item.source, item.trim_zeroed);
        let is_restorable = rank > 0;
        let is_full_restore = rank >= 4;
        let is_game = item.category == "game_portable";
        let real_exe = !is_setup_like_path(&item.original_path)
            && (item.original_path.to_ascii_lowercase().ends_with(".exe")
                || (item.original_path.starts_with('/') && !item.original_path.ends_with('/')));
        let item_drive = forensics::extract_drive_letter(&item.original_path)
            .unwrap_or_else(|| platform::normalize_volume_id(&item.source_letter));
        let display_name = forensics::clean_app_display_name(raw_name, &item.original_path);

        if let Some(&idx) = idx_by_canon.get(&canon) {
            let acc = &mut accs[idx];
            if !acc.bundle.sources.iter().any(|s| s == src_label) {
                acc.bundle.sources.push(src_label.into());
            }
            if acc.bundle.publisher.is_none() && item.publisher.is_some() {
                acc.bundle.publisher = item.publisher.clone();
            }
            if is_game {
                acc.is_game_hint = true;
            }
            if real_exe && !acc.has_real_exe_path {
                acc.bundle.exe_path = item.original_path.clone();
                acc.bundle.install_dir = forensics::extract_install_dir(&item.original_path);
                acc.bundle.drive_letter = item_drive;
                acc.has_real_exe_path = true;
            }
            if rank > acc.best_rank {
                acc.best_rank = rank;
                acc.bundle.installer_found = true;
                acc.bundle.recoverable_item_id = Some(item.id.clone());
                if item.source == "vss_shadow" {
                    acc.bundle.vss_recoverable = true;
                }
                acc.bundle.confidence = acc.bundle.confidence.max(if is_full_restore {
                    100
                } else {
                    item.confidence
                });
            }
            continue;
        }

        let install_dir = forensics::extract_install_dir(&item.original_path);
        let category =
            forensics::classify_app_category(&canon, &item.original_path, &display_name, is_game);
        let winget_hint = forensics::reinstall_command_for_app(
            &canon,
            &display_name,
            &item.original_path,
            selected_letter,
        );
        let recovery_status = if is_full_restore {
            "full_restore"
        } else if is_restorable {
            "installer_found"
        } else {
            "reinstall_only"
        };

        let mut acc = Acc {
            bundle: DeletedAppBundle {
                name: display_name,
                publisher: item.publisher.clone(),
                exe_path: item.original_path.clone(),
                installer_found: is_restorable,
                recoverable_item_id: is_restorable.then(|| item.id.clone()),
                appdata_paths: Vec::new(),
                winget_hint,
                confidence: if is_full_restore {
                    100
                } else {
                    item.confidence
                },
                sources: vec![src_label.into()],
                run_count: None,
                last_run_at: item.deleted_at.clone(),
                vss_recoverable: item.source == "vss_shadow",
                category: category.to_owned(),
                recovery_status: recovery_status.to_owned(),
                leftover_bytes: 0,
                install_dir,
                drive_letter: item_drive,
            },
            best_rank: rank,
            is_game_hint: is_game,
            has_real_exe_path: real_exe,
            appdata_seen: HashSet::new(),
        };
        attach_appdata(&mut acc, &canon);
        idx_by_canon.insert(canon, accs.len());
        accs.push(acc);
    }

    // 2. Fuse all Windows forensic traces (FirewallRules, GameConfigStore, Prefetch, ShimCache,
    //    UserAssist, BAM, Orphaned Uninstall/App Paths, Dead .lnk, AppData/ProgramData, MuiCache)
    for tr in traces {
        if forensics::is_noise_app_exe(&tr.exe_path, Some(&tr.name)) {
            continue;
        }
        let canon = {
            let k1 = forensics::canonical_app_key(&tr.name);
            if k1.len() >= 2 {
                k1
            } else {
                forensics::canonical_app_key(&tr.exe_path)
            }
        };
        if canon.len() < 2 {
            continue;
        }

        let vss_id = vss_by_path.get(&tr.exe_path.to_ascii_lowercase()).cloned();
        let tr_real_exe = !is_setup_like_path(&tr.exe_path)
            && ((forensics::extract_drive_letter(&tr.exe_path).is_some()
                && tr.exe_path.to_ascii_lowercase().ends_with(".exe"))
                || tr.exe_path.starts_with('/'));
        let display_name = forensics::clean_app_display_name(&tr.name, &tr.exe_path);

        if let Some(&idx) = idx_by_canon.get(&canon) {
            let acc = &mut accs[idx];
            for s in &tr.sources {
                if !acc.bundle.sources.iter().any(|cur| cur == s) {
                    acc.bundle.sources.push(s.clone());
                }
            }
            if acc.bundle.publisher.is_none() && tr.publisher.is_some() {
                acc.bundle.publisher = tr.publisher.clone();
            }
            if let Some(rc) = tr.run_count {
                acc.bundle.run_count = Some(acc.bundle.run_count.unwrap_or(0).max(rc));
            }
            if let Some(ref ts) = tr.last_run_at {
                if acc.bundle.last_run_at.as_deref().unwrap_or("") < ts.as_str() {
                    acc.bundle.last_run_at = Some(ts.clone());
                }
            }
            if tr.is_game {
                acc.is_game_hint = true;
            }
            // Prefer real installed exe_path (e.g. `Spotify.exe`) over setup installer (`SpotifySetup.exe`)
            if tr_real_exe && !acc.has_real_exe_path {
                acc.bundle.exe_path = tr.exe_path.clone();
                acc.bundle.install_dir = tr
                    .install_dir
                    .clone()
                    .or_else(|| forensics::extract_install_dir(&tr.exe_path));
                acc.bundle.drive_letter = tr.drive_letter.clone();
                acc.has_real_exe_path = true;
            } else if acc.bundle.install_dir.is_none() && tr.install_dir.is_some() {
                acc.bundle.install_dir = tr.install_dir.clone();
            }
            for ap in &tr.appdata_paths {
                if acc.appdata_seen.insert(ap.to_ascii_lowercase()) {
                    acc.bundle.appdata_paths.push(ap.clone());
                    acc.bundle.leftover_bytes =
                        acc.bundle.leftover_bytes.saturating_add(tr.leftover_bytes);
                }
            }
            if let Some(vid) = vss_id {
                if acc.best_rank < 5 {
                    acc.best_rank = 5;
                    acc.bundle.vss_recoverable = true;
                    acc.bundle.installer_found = true;
                    acc.bundle.recoverable_item_id = Some(vid);
                    acc.bundle.confidence = 100;
                }
            }
            // Boost confidence for multi-source corroboration
            let multi_conf = (65 + (acc.bundle.sources.len() as u32 * 7)).min(96);
            acc.bundle.confidence = acc.bundle.confidence.max(multi_conf);
            continue;
        }

        let has_vss = vss_id.is_some();
        let rank = if has_vss { 5 } else { 0 };
        let base_conf = if has_vss {
            100
        } else {
            (62 + (tr.sources.len() as u32 * 8)).min(95)
        };
        let category =
            forensics::classify_app_category(&canon, &tr.exe_path, &display_name, tr.is_game);
        let winget_hint = forensics::reinstall_command_for_app(
            &canon,
            &display_name,
            &tr.exe_path,
            selected_letter,
        );
        let mut appdata_seen = HashSet::new();
        let mut appdata_paths = Vec::new();
        for ap in &tr.appdata_paths {
            if appdata_seen.insert(ap.to_ascii_lowercase()) {
                appdata_paths.push(ap.clone());
            }
        }
        let mut acc = Acc {
            bundle: DeletedAppBundle {
                name: display_name,
                publisher: tr.publisher.clone(),
                exe_path: tr.exe_path.clone(),
                installer_found: has_vss,
                recoverable_item_id: vss_id,
                appdata_paths,
                winget_hint,
                confidence: base_conf,
                sources: tr.sources.clone(),
                run_count: tr.run_count,
                last_run_at: tr.last_run_at.clone(),
                vss_recoverable: has_vss,
                category: category.to_owned(),
                recovery_status: if has_vss {
                    "full_restore".into()
                } else {
                    "reinstall_only".into()
                },
                leftover_bytes: tr.leftover_bytes,
                install_dir: tr
                    .install_dir
                    .clone()
                    .or_else(|| forensics::extract_install_dir(&tr.exe_path)),
                drive_letter: if tr.drive_letter.is_empty() {
                    selected_upper.clone()
                } else {
                    tr.drive_letter.to_ascii_uppercase()
                },
            },
            best_rank: rank,
            is_game_hint: tr.is_game,
            has_real_exe_path: tr_real_exe,
            appdata_seen,
        };
        attach_appdata(&mut acc, &canon);
        idx_by_canon.insert(canon, accs.len());
        accs.push(acc);
    }

    // Finalize category, recovery_status, and sort cleanly
    let mut bundles: Vec<DeletedAppBundle> = accs
        .into_iter()
        .map(|mut acc| {
            let canon = forensics::canonical_app_key(&acc.bundle.name);
            acc.bundle.category = forensics::classify_app_category(
                &canon,
                &acc.bundle.exe_path,
                &acc.bundle.name,
                acc.is_game_hint,
            )
            .to_owned();
            acc.bundle.recovery_status = if acc.bundle.vss_recoverable || acc.best_rank >= 4 {
                "full_restore".into()
            } else if acc.bundle.installer_found && acc.bundle.recoverable_item_id.is_some() {
                "installer_found".into()
            } else {
                "reinstall_only".into()
            };
            acc.bundle.winget_hint = forensics::reinstall_command_for_app(
                &canon,
                &acc.bundle.name,
                &acc.bundle.exe_path,
                selected_letter,
            );
            if acc.bundle.drive_letter.is_empty() {
                acc.bundle.drive_letter = forensics::extract_drive_letter(&acc.bundle.exe_path)
                    .unwrap_or_else(|| selected_upper.clone());
            }
            acc.bundle
        })
        .collect();

    bundles.sort_by(|a, b| {
        let a_full = a.recovery_status == "full_restore";
        let b_full = b.recovery_status == "full_restore";
        let a_sel = a.drive_letter.eq_ignore_ascii_case(&selected_upper);
        let b_sel = b.drive_letter.eq_ignore_ascii_case(&selected_upper);
        let a_inst = a.recovery_status == "installer_found";
        let b_inst = b.recovery_status == "installer_found";
        b_full
            .cmp(&a_full)
            .then_with(|| b_sel.cmp(&a_sel))
            .then_with(|| b_inst.cmp(&a_inst))
            .then_with(|| b.sources.len().cmp(&a.sources.len()))
            .then_with(|| b.run_count.unwrap_or(0).cmp(&a.run_count.unwrap_or(0)))
            .then_with(|| (b.leftover_bytes > 0).cmp(&(a.leftover_bytes > 0)))
            .then_with(|| b.confidence.cmp(&a.confidence))
    });
    bundles.truncate(MAX_APPS);
    bundles
}
