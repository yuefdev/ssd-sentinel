use super::*;
use std::os::unix::fs::MetadataExt;

fn collect_safe_linux_files(
    core: &Core,
    root: &Path,
    min_bytes: u64,
    max_bytes: u64,
    limit: usize,
) -> Result<Vec<(PathBuf, u64, u64)>, String> {
    let now = SystemTime::now();
    let root_dev = std::fs::metadata(root).map(|m| m.dev()).ok();
    let mut stack = Vec::new();
    let home = root.join("home");
    if home.is_dir() && !is_existing_reparse(&home) {
        stack.push(home);
    } else {
        stack.push(root.to_path_buf());
    }
    let mut out = Vec::new();
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        cancelled(core)?;
        if out.len() >= limit || visited > 40_000 {
            break;
        }
        if is_existing_reparse(&dir)
            || (is_forbidden_path(&dir) && !firewall::is_traversal_only_container(&dir))
        {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.filter_map(Result::ok) {
            visited += 1;
            if out.len() >= limit || visited > 40_000 {
                break;
            }
            let p = entry.path();
            if is_existing_reparse(&p) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if let Ok(rel) = p.strip_prefix(root) {
                let blocked = has_forbidden_components(rel, Some(meta.is_dir()))
                    || (root == Path::new("/")
                        && has_forbidden_components(&p, Some(meta.is_dir())));
                if blocked && !(meta.is_dir() && firewall::is_traversal_only_container(&p)) {
                    continue;
                }
            }
            if let Some(r_dev) = root_dev {
                if meta.dev() != r_dev {
                    continue;
                }
            }
            if meta.is_dir() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !matches!(name.as_str(), "proc" | "sys" | "dev" | "run" | "snap")
                    && stack.len() < 1024
                {
                    stack.push(p);
                }
            } else if meta.is_file() {
                let sz = meta.len();
                if sz >= min_bytes && sz <= max_bytes {
                    let days = days_since_touched(&meta, now);
                    out.push((p, sz, days));
                }
            }
        }
    }
    Ok(out)
}

fn rewrite_file_contiguously(path: &Path, _meta: &std::fs::Metadata) -> Result<u64, String> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    if firewall::has_reparse_ancestor(path) {
        return Err("Refusing to rewrite path with symlink ancestor.".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err("Refusing to rewrite non-regular file.".into());
    }
    if meta.nlink() != 1 {
        return Err("Refusing to rewrite hardlinked file.".into());
    }
    let orig_dev = meta.dev();
    let orig_ino = meta.ino();
    let orig_len = meta.len();
    let orig_mtime = meta.modified().ok();
    let parent = path.parent().ok_or("Üst klasör bulunamadı.")?;
    let tmp = parent.join(format!(
        ".sentinel-extent-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let res = (|| -> Result<u64, String> {
        let mut src = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| e.to_string())?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 512 * 1024];
        let mut written = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            written += n as u64;
        }
        dst.sync_all().map_err(|e| e.to_string())?;
        if let Some(t) = orig_mtime {
            let _ = dst.set_modified(t);
        }
        if unsafe { libc::geteuid() } == 0 {
            let _ = unsafe { libc::fchown(dst.as_raw_fd(), meta.uid(), meta.gid()) };
        }
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
        drop(dst);
        drop(src);
        let after = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if after.file_type().is_symlink()
            || after.dev() != orig_dev
            || after.ino() != orig_ino
            || after.len() != orig_len
            || after.modified().ok() != orig_mtime
        {
            return Err("File modified concurrently during extent rewrite; aborted.".into());
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(written)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

pub fn run_ssd_extent_optimize(
    core: &Core,
    request: &JobRequest,
    _disk: &Disk,
    root: &Path,
) -> Result<(), String> {
    lock(&core.job)["total"] = json!(100);
    phase_bi(
        core,
        "1/3 · Aşırı parçalanmış (>=50 parça) Linux SSD dosyaları taranıyor",
        "1/3 · Scanning heavily fragmented (>=50 extents) Linux SSD files",
    );

    let files = collect_safe_linux_files(core, root, 64 * 1024, 512 * MIB, 25_000)?;
    let mut targets: Vec<(PathBuf, usize, u64)> = Vec::new();
    for (idx, (path, sz, _)) in files.iter().enumerate() {
        if idx.is_multiple_of(64) {
            cancelled(core)?;
            let pct = ((idx as u64) * 30 / files.len().max(1) as u64).min(30);
            let mut job = lock(&core.job);
            job["completed"] = json!(pct);
            job["progress"] = json!(pct);
        }
        if let Some(exts) = crate::platform_linux::fiemap_extents(path) {
            if exts.len() >= SSD_EXTENT_THRESHOLD {
                targets.push((path.clone(), exts.len(), *sz));
            }
        }
    }
    targets.sort_by_key(|a| std::cmp::Reverse(a.1));

    phase_bi(
        core,
        "2/3 · Aşırı parçalanmış SSD dosyaları birleştiriliyor (en fazla 2 GiB yazma sınırı)",
        "2/3 · Consolidating heavily fragmented SSD files (2 GiB write cap)",
    );
    let mut files_consolidated = 0u64;
    let mut extents_before = 0u64;
    let mut extents_after = 0u64;
    let mut bytes_written = 0u64;
    let target_total = targets.len().max(1) as u64;

    for (i, (path, ext_cnt, sz)) in targets.iter().enumerate() {
        cancelled(core)?;
        if bytes_written >= SSD_WRITE_BUDGET_BYTES {
            break;
        }
        if bytes_written.saturating_add(*sz) > SSD_WRITE_BUDGET_BYTES {
            continue;
        }
        let pct = 30 + ((i as u64) * 45 / target_total).min(45);
        {
            let mut job = lock(&core.job);
            job["completed"] = json!(pct);
            job["progress"] = json!(pct);
            job["write_bytes"] = json!(bytes_written);
        }
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if rewrite_file_contiguously(path, &meta).is_ok() {
            let after = crate::platform_linux::fiemap_extents(path).map_or(1, |v| v.len()) as u64;
            files_consolidated += 1;
            extents_before += *ext_cnt as u64;
            extents_after += after;
            bytes_written = bytes_written.saturating_add(*sz);
        }
    }

    cancelled(core)?;
    phase_bi(
        core,
        "3/3 · SSD TRIM (FITRIM/fstrim) uygulanıyor",
        "3/3 · Applying SSD TRIM (FITRIM/fstrim)",
    );
    {
        let mut job = lock(&core.job);
        job["completed"] = json!(80);
        job["progress"] = json!(80);
        job["write_bytes"] = json!(bytes_written);
    }
    let retrim_ok = crate::platform_linux::fstrim_volume(&request.letter).is_ok();

    let mut job = lock(&core.job);
    job["completed"] = json!(100);
    job["progress"] = json!(100);
    job["write_bytes"] = json!(bytes_written);
    job["repair_summary"] = json!({
        "mode": "ssd_extent_optimize",
        "files_consolidated": files_consolidated,
        "extents_before": extents_before,
        "extents_after": extents_after,
        "bytes_written": bytes_written,
        "retrim_ok": retrim_ok,
        "scope": if core.is_en() {
            "SSD Smart Extent Consolidation (Linux): only files with >=50 extents (FIEMAP) were rewritten (2 GiB write cap) and FITRIM/fstrim was applied; no classic defrag was run."
        } else {
            "SSD Akıllı Parça Temizliği (Linux): Yalnız >=50 parçalı (FIEMAP) dosyalar (en fazla 2 GiB yazma sınırı) birleştirildi ve FITRIM/fstrim uygulandı; klasik defrag yapılmadı."
        }
    });
    Ok(())
}

pub fn run_hdd_outer_optimize(
    core: &Core,
    _request: &JobRequest,
    disk: &Disk,
    root: &Path,
) -> Result<(), String> {
    lock(&core.job)["total"] = json!(100);
    phase_bi(
        core,
        "1/3 · Sıcak ve parçalanmış Linux HDD dosyaları taranıyor",
        "1/3 · Scanning hot and fragmented Linux HDD files",
    );

    let files = collect_safe_linux_files(core, root, 64 * 1024, GIB, 25_000)?;
    let mut candidates: Vec<(u32, PathBuf, usize, u64)> = Vec::new();
    for (idx, (path, sz, days)) in files.iter().enumerate() {
        if idx.is_multiple_of(64) {
            cancelled(core)?;
            let pct = ((idx as u64) * 30 / files.len().max(1) as u64).min(30);
            let mut job = lock(&core.job);
            job["completed"] = json!(pct);
            job["progress"] = json!(pct);
        }
        let Some(exts) = crate::platform_linux::fiemap_extents(path) else {
            continue;
        };
        if exts.len() < 2 && *days > 14 {
            continue;
        }
        let mut prio = 60u32.saturating_sub((*days as u32).saturating_mul(3));
        prio += (exts.len() as u32).min(40);
        candidates.push((prio, path.clone(), exts.len(), *sz));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.2.cmp(&a.2)));

    phase_bi(
        core,
        "2/3 · Parçalanmış HDD dosyaları bitişik bloklara yerleştiriliyor (4 GiB sınırı)",
        "2/3 · Consolidating fragmented HDD files into contiguous extents (4 GiB cap)",
    );
    let mut files_placed_outer = 0u64;
    let mut extents_before = 0u64;
    let mut extents_after = 0u64;
    let mut bytes_moved = 0u64;
    let total = candidates.len().max(1) as u64;

    for (i, (_, path, ext_cnt, sz)) in candidates.iter().enumerate() {
        cancelled(core)?;
        if bytes_moved >= HDD_OUTER_MOVE_BUDGET_BYTES {
            break;
        }
        if bytes_moved.saturating_add(*sz) > HDD_OUTER_MOVE_BUDGET_BYTES {
            continue;
        }
        let pct = 30 + ((i as u64) * 55 / total).min(55);
        {
            let mut job = lock(&core.job);
            job["completed"] = json!(pct);
            job["progress"] = json!(pct);
            job["write_bytes"] = json!(bytes_moved);
        }
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if rewrite_file_contiguously(path, &meta).is_ok() {
            let after = crate::platform_linux::fiemap_extents(path).map_or(1, |v| v.len()) as u64;
            files_placed_outer += 1;
            extents_before += *ext_cnt as u64;
            extents_after += after;
            bytes_moved = bytes_moved.saturating_add(*sz);
        }
    }

    let _ = disk;

    phase_bi(
        core,
        "3/3 · HDD optimizasyon özeti kaydediliyor",
        "3/3 · Saving the HDD optimization summary",
    );
    let mut job = lock(&core.job);
    job["completed"] = json!(100);
    job["progress"] = json!(100);
    job["write_bytes"] = json!(bytes_moved);
    job["repair_summary"] = json!({
        "mode": "hdd_outer_optimize",
        "files_placed_outer": files_placed_outer,
        "extents_before": extents_before,
        "extents_after": extents_after,
        "bytes_moved": bytes_moved,
        "scope": if core.is_en() {
            "HDD Optimization (Linux): SMART safety guard verified; hot and fragmented files were consolidated up to 4 GiB."
        } else {
            "HDD Optimizasyonu (Linux): SMART güvenlik koruması doğrulandı; sıcak ve parçalanmış dosyalar en fazla 4 GiB sınırıyla birleştirildi."
        }
    });
    Ok(())
}
