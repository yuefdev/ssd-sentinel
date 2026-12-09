use super::carving::{classify_buffer_ai, inspect_media_bytes};
use super::classifier::{category_for_file, is_junk_noise_path};
#[cfg(target_os = "linux")]
use super::linux_rec;
use super::names_vol::extension_of;
use super::pe_intel::{analyze_pe_binary, extract_pe_metadata, shannon_entropy};
use super::recycle_bin::parse_recycle_i_bytes;
use super::types::{RecoveredItem, MAX_MEDIA_INSPECT_BYTES};
use crate::{core::Core, forensics, media_repair, platform};
use serde_json::json;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::Ordering,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn build_recycle_file_item(
    r_path: &Path,
    original_path: String,
    fallback_name: &str,
    size_hint: u64,
    deleted_at: Option<String>,
    letter: &str,
    is_ssd: bool,
    head_buf: &mut [u8],
) -> RecoveredItem {
    let actual_size = std::fs::metadata(r_path)
        .map(|m| m.len())
        .unwrap_or(size_hint);
    let mut n = 0usize;
    let mut pe = None;
    if let Ok(mut f) = File::open(r_path) {
        n = f.read(head_buf).unwrap_or(0);
        pe = analyze_pe_binary(&head_buf[..n]);
        if let Some(ref mut p_info) = pe {
            if let Some((rsrc_off, rsrc_sz)) = p_info.rsrc_offset {
                if rsrc_off >= n as u64
                    && rsrc_off < actual_size
                    && f.seek(SeekFrom::Start(rsrc_off)).is_ok()
                {
                    let read_cap = (rsrc_sz as usize).clamp(4096, 256 * 1024);
                    let mut rsrc_buf = vec![0u8; read_cap];
                    let got = f.read(&mut rsrc_buf).unwrap_or(0);
                    extract_pe_metadata(&rsrc_buf[..got], p_info);
                }
            }
        }
    }
    let ext = extension_of(&original_path);
    let sample = &head_buf[..n];
    let (_, mut conf, trim_zeroed, mut ai_summary) =
        classify_buffer_ai(sample, &ext, "recycle_bin", true, is_ssd);
    let (cat, mut sub_type) = category_for_file(&ext, &original_path, sample, pe.as_ref());

    // Media inspection on Recycle Bin photo/video
    let (media_status, openable, repair_note, dims) = if media_repair::is_supported_media_ext(&ext)
    {
        let inspect_slice_owned: Vec<u8> =
            if actual_size <= MAX_MEDIA_INSPECT_BYTES as u64 && actual_size > n as u64 {
                std::fs::read(r_path).unwrap_or_else(|_| sample.to_vec())
            } else if actual_size > MAX_MEDIA_INSPECT_BYTES as u64 {
                let mut big = Vec::with_capacity(MAX_MEDIA_INSPECT_BYTES);
                if let Ok(f) = File::open(r_path) {
                    let _ = f.take(MAX_MEDIA_INSPECT_BYTES as u64).read_to_end(&mut big);
                }
                if big.is_empty() {
                    sample.to_vec()
                } else {
                    big
                }
            } else {
                sample.to_vec()
            };
        inspect_media_bytes(&ext, &inspect_slice_owned, actual_size, true)
    } else {
        (None, true, None, None)
    };
    if let Some((w, h)) = dims {
        if !sub_type.contains('×') {
            sub_type = format!("{sub_type} ({w}×{h})");
        }
    }
    if !openable {
        conf = conf.min(15);
    }
    if let Some(ref note) = repair_note {
        if media_status.as_deref() != Some("intact") {
            ai_summary = format!("{note} {ai_summary}");
        }
    }

    let name = original_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name)
        .to_owned();
    let status_label = match media_status.as_deref() {
        Some("repaired") => "Geri Dönüşüm · Otomatik Onarılacak".into(),
        Some("thumbnail_rescued") => "Geri Dönüşüm · Önizleme Kurtarılabilir".into(),
        Some("unrecoverable") => "Bozuk Medya (Açılamaz)".into(),
        _ => "Geri Dönüşüm Kutusu (%100 Sağlam)".into(),
    };

    RecoveredItem {
        id: format!("rb-{}", uuid::Uuid::new_v4().simple()),
        name,
        original_path,
        extension: ext,
        category: cat.to_owned(),
        sub_type,
        product_name: pe.as_ref().and_then(|p| p.product_name.clone()),
        publisher: pe.as_ref().and_then(|p| p.company_name.clone()),
        size_bytes: actual_size,
        deleted_at,
        source: "recycle_bin".into(),
        confidence: conf,
        status_label,
        entropy: shannon_entropy(&sample[..n.min(4096)]),
        trim_zeroed,
        ai_summary,
        source_letter: letter.to_owned(),
        locator: json!({"r_path": r_path.to_string_lossy()}),
        media_status,
        openable,
        repair_note,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn walk_recycled_dir(
    dir: &Path,
    orig_base: &str,
    depth: usize,
    apps_only: bool,
    deleted_at: &Option<String>,
    letter: &str,
    is_ssd: bool,
    head_buf: &mut [u8],
    out: &mut Vec<RecoveredItem>,
    per_dir_count: &mut usize,
    max_total: usize,
) {
    if depth > 3 || *per_dir_count >= 120 || out.len() >= max_total || platform::reparse(dir) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let sep = if orig_base.starts_with('/') {
        '/'
    } else {
        '\\'
    };
    let trimmed_base = orig_base.trim_end_matches(['\\', '/']);
    for entry in entries.flatten() {
        if *per_dir_count >= 120 || out.len() >= max_total {
            break;
        }
        let p = entry.path();
        if platform::reparse(&p) {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let child_orig = if trimmed_base.is_empty() && sep == '/' {
            format!("/{fname}")
        } else {
            format!("{trimmed_base}{sep}{fname}")
        };
        if p.is_dir() {
            walk_recycled_dir(
                &p,
                &child_orig,
                depth + 1,
                apps_only,
                deleted_at,
                letter,
                is_ssd,
                head_buf,
                out,
                per_dir_count,
                max_total,
            );
        } else if p.is_file() {
            let ext = extension_of(fname);
            if apps_only
                && !matches!(
                    ext.as_str(),
                    "exe" | "msi" | "msix" | "appimage" | "deb" | "rpm"
                )
            {
                continue;
            }
            if is_junk_noise_path(&child_orig, &ext) {
                continue;
            }
            if matches!(
                ext.as_str(),
                "exe" | "msi" | "msix" | "appimage" | "deb" | "rpm"
            ) && forensics::is_noise_app_exe(&child_orig, None)
            {
                continue;
            }
            *per_dir_count += 1;
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.push(build_recycle_file_item(
                &p,
                child_orig,
                fname,
                sz,
                deleted_at.clone(),
                letter,
                is_ssd,
                head_buf,
            ));
        }
    }
}

/// Deep `$Recycle.Bin` scanner across all readable SID directories, handling BOTH deleted files
/// and deleted application/user directories (`$R...` folders).
pub fn scan_recycle_bin_dir(
    root: &Path,
    letter: &str,
    is_ssd: bool,
    apps_only: bool,
    cancel_fn: &dyn Fn() -> bool,
) -> Vec<RecoveredItem> {
    let mut items = Vec::new();
    let rdir = root.join("$Recycle.Bin");
    let Ok(sid_dirs) = std::fs::read_dir(&rdir) else {
        return items;
    };
    let max_total = if apps_only { 150 } else { 500 };
    let mut head_buf = vec![0u8; 64 * 1024];
    for sid_entry in sid_dirs.flatten() {
        if cancel_fn() || items.len() >= max_total {
            break;
        }
        let sid_path = sid_entry.path();
        if !sid_path.is_dir() || platform::reparse(&sid_path) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&sid_path) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel_fn() || items.len() >= max_total {
                break;
            }
            let p = entry.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.len() < 3 || !(fname.starts_with("$I") || fname.starts_with("$i")) {
                continue;
            }
            let suffix = &fname[2..];
            let r_upper = sid_path.join(format!("$R{suffix}"));
            let r_path = if r_upper.exists() {
                r_upper
            } else {
                let r_lower = sid_path.join(format!("$r{suffix}"));
                if r_lower.exists() {
                    r_lower
                } else {
                    continue;
                }
            };
            if platform::reparse(&r_path) {
                continue;
            }
            let Ok(i_bytes) = std::fs::read(&p) else {
                continue;
            };
            let Some((size_bytes, deleted_at, original_path)) = parse_recycle_i_bytes(&i_bytes)
            else {
                continue;
            };
            let item_letter = forensics::extract_drive_letter(&original_path)
                .unwrap_or_else(|| letter.to_ascii_uppercase());

            if r_path.is_file() {
                let ext = extension_of(&original_path);
                if apps_only && !matches!(ext.as_str(), "exe" | "msi" | "msix") {
                    continue;
                }
                items.push(build_recycle_file_item(
                    &r_path,
                    original_path,
                    fname,
                    size_bytes,
                    deleted_at,
                    &item_letter,
                    is_ssd,
                    &mut head_buf,
                ));
            } else if r_path.is_dir() {
                let mut per_dir = 0usize;
                walk_recycled_dir(
                    &r_path,
                    &original_path,
                    0,
                    apps_only,
                    &deleted_at,
                    &item_letter,
                    is_ssd,
                    &mut head_buf,
                    &mut items,
                    &mut per_dir,
                    max_total,
                );
            }
        }
    }
    items
}

pub(super) fn scan_recycle_bin(
    core: &Core,
    root: &Path,
    letter: &str,
    is_ssd: bool,
) -> Vec<RecoveredItem> {
    let cancel_fn = || core.job_cancel.load(Ordering::SeqCst) || core.stop.load(Ordering::SeqCst);
    #[cfg(target_os = "linux")]
    {
        linux_rec::scan_xdg_trash(root, letter, is_ssd, &cancel_fn)
    }
    #[cfg(not(target_os = "linux"))]
    {
        scan_recycle_bin_dir(root, letter, is_ssd, false, &cancel_fn)
    }
}
