use super::analyzer::volume_id_eq;
use super::firewall::{
    has_forbidden_components, has_reparse_ancestor, is_existing_reparse,
    is_forbidden_in_test_sandbox, is_forbidden_path, strip_verbatim,
};
#[cfg(windows)]
use super::win;
use super::{GIB, MIB};
use crate::{cow_fs, platform, process};
use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const RELOCATE_FREE_RESERVE_BYTES: u64 = 10 * GIB;
const ARCHIVE_ROOT_NAME: &str = "SSD-Sentinel-Arsiv";

fn drive_letter_of(path: &Path) -> Option<String> {
    let norm = strip_verbatim(path);
    let s = norm.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some((bytes[0].to_ascii_uppercase() as char).to_string());
    }
    #[cfg(target_os = "linux")]
    if s.starts_with('/') {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mounts = crate::platform_linux::parse_mountinfo_str(&mountinfo);
        let best = mounts
            .into_iter()
            .filter(|m| {
                let mp = m.mount_point.as_str();
                mp == "/" || s == mp || s.strip_prefix(mp).is_some_and(|rest| rest.starts_with('/'))
            })
            .max_by_key(|m| m.mount_point.len());
        if let Some(m) = best {
            return Some(m.mount_point);
        }
        return Some("/".into());
    }
    None
}

struct CopyProgress<'a> {
    total_work: u64,
    done_bytes: u64,
    read_bytes: u64,
    write_bytes: u64,
    last_reported: u64,
    on_progress: &'a mut dyn FnMut(u64, u64, u64, u64, &str),
}

impl<'a> CopyProgress<'a> {
    fn new(item_bytes: u64, on_progress: &'a mut dyn FnMut(u64, u64, u64, u64, &str)) -> Self {
        Self {
            total_work: item_bytes.saturating_mul(2).max(1),
            done_bytes: 0,
            read_bytes: 0,
            write_bytes: 0,
            last_reported: 0,
            on_progress,
        }
    }

    fn emit(&mut self, phase: &str, force: bool) {
        if force || self.done_bytes.saturating_sub(self.last_reported) >= 2 * MIB {
            self.last_reported = self.done_bytes;
            (self.on_progress)(
                self.done_bytes,
                self.total_work,
                self.read_bytes,
                self.write_bytes,
                phase,
            );
        }
    }
}

fn copy_file_verified_with(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
    progress: &mut CopyProgress<'_>,
) -> Result<u64, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Hedef klasör oluşturulamadı: {e}"))?;
    }
    let src_meta = std::fs::symlink_metadata(src).ok();
    let mtime = src_meta.as_ref().and_then(|m| m.modified().ok());
    let mut reader =
        File::open(src).map_err(|e| format!("Kaynak dosya okunamadı ({}): {e}", src.display()))?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("Hedef dosya oluşturulamadı ({}): {e}", dst.display()))?;

    let file_name = src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let copy_phase = format!("Kopyalanıyor · {file_name}");
    let verify_phase = format!("SHA-256 doğrulanıyor · {file_name}");

    let mut buf = vec![
        0u8;
        if cfg!(target_os = "linux") {
            1024 * 1024
        } else {
            256 * 1024
        }
    ];
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::posix_fadvise(reader.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
    }
    let mut src_hasher = Sha256::new();
    let mut src_total = 0u64;
    loop {
        if cancel.load(Ordering::SeqCst) {
            drop(writer);
            drop(reader);
            let _ = std::fs::remove_file(dst);
            return Err(process::CANCELLED.into());
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(writer);
                let _ = std::fs::remove_file(dst);
                return Err(format!("Kaynak okuma hatası: {e}"));
            }
        };
        src_hasher.update(&buf[..n]);
        if let Err(e) = writer.write_all(&buf[..n]) {
            drop(writer);
            let _ = std::fs::remove_file(dst);
            return Err(format!("Hedef yazma hatası: {e}"));
        }
        src_total = src_total.saturating_add(n as u64);
        progress.read_bytes = progress.read_bytes.saturating_add(n as u64);
        progress.write_bytes = progress.write_bytes.saturating_add(n as u64);
        progress.done_bytes = progress.done_bytes.saturating_add(n as u64);
        progress.emit(&copy_phase, false);
    }
    if let Err(e) = writer.sync_all() {
        drop(writer);
        let _ = std::fs::remove_file(dst);
        return Err(format!("Hedef dosya diske yazılamadı: {e}"));
    }
    if let Some(t) = mtime {
        let _ = writer.set_modified(t);
    }
    #[cfg(unix)]
    if let Some(ref sm) = src_meta {
        use std::os::unix::{fs::MetadataExt, io::AsRawFd};
        if unsafe { libc::geteuid() } == 0 {
            let _ = unsafe { libc::fchown(writer.as_raw_fd(), sm.uid(), sm.gid()) };
        }
    }
    if let Some(ref sm) = src_meta {
        let _ = std::fs::set_permissions(dst, sm.permissions());
    }
    drop(writer);
    drop(reader);

    // Full read-back SHA-256 verification from destination storage.
    let mut verify_reader = File::open(dst).map_err(|e| {
        let _ = std::fs::remove_file(dst);
        format!("Doğrulama okuması başarısız: {e}")
    })?;
    let mut dst_hasher = Sha256::new();
    let mut dst_total = 0u64;
    loop {
        if cancel.load(Ordering::SeqCst) {
            drop(verify_reader);
            let _ = std::fs::remove_file(dst);
            return Err(process::CANCELLED.into());
        }
        let n = match verify_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(verify_reader);
                let _ = std::fs::remove_file(dst);
                return Err(format!("Doğrulama okuma hatası: {e}"));
            }
        };
        dst_hasher.update(&buf[..n]);
        dst_total = dst_total.saturating_add(n as u64);
        progress.read_bytes = progress.read_bytes.saturating_add(n as u64);
        progress.done_bytes = progress.done_bytes.saturating_add(n as u64);
        progress.emit(&verify_phase, false);
    }
    drop(verify_reader);
    progress.emit(&verify_phase, true);

    if dst_total != src_total || src_hasher.finalize() != dst_hasher.finalize() {
        let _ = std::fs::remove_file(dst);
        return Err(format!(
            "SHA-256 doğrulama uyuşmazlığı ({}); kaynak değiştirilmeden işlem iptal edildi.",
            src.display()
        ));
    }
    Ok(src_total)
}

fn inspect_tree(src: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>, u64), String> {
    if cow_fs::is_btrfs_subvolume_root(src) {
        return Err("Directory is a Btrfs subvolume root; relocation blocked for safety.".into());
    }
    let src_meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("Klasör okunamadı ({}): {e}", src.display()))?;
    #[cfg(unix)]
    let src_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(src_meta.dev())
    };
    #[cfg(not(unix))]
    let src_dev: Option<u64> = {
        let _ = &src_meta;
        None
    };

    let mut subdirs = Vec::new();
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    let mut stack = vec![src.to_path_buf()];

    while let Some(cur) = stack.pop() {
        if platform::reparse(&cur) {
            return Err(
                "Klasör içinde sembolik bağ / junction bulunduğu için taşıma güvenlik nedeniyle reddedildi."
                    .into(),
            );
        }
        let entries = std::fs::read_dir(&cur)
            .map_err(|e| format!("Klasör okunamadı ({}): {e}", cur.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Klasör girdisi okunamadı: {e}"))?;
            let p = entry.path();
            if platform::reparse(&p) {
                return Err(
                    "Klasör içinde sembolik bağ / junction bulunduğu için taşıma güvenlik nedeniyle reddedildi."
                        .into(),
                );
            }
            let rel = p
                .strip_prefix(src)
                .map_err(|e| e.to_string())?
                .to_path_buf();
            let meta =
                std::fs::symlink_metadata(&p).map_err(|e| format!("Öğe bilgisi okunamadı: {e}"))?;
            if meta.is_dir() {
                if cow_fs::crosses_subvolume_boundary(src_dev, &p, &meta) {
                    return Err(
                        "Directory crosses a Btrfs subvolume or mount boundary; relocation blocked for safety."
                            .into(),
                    );
                }
                subdirs.push(rel);
                stack.push(p);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                files.push(rel);
            } else {
                return Err(
                    "Directory contains a special non-regular filesystem entry; relocation blocked for safety."
                        .into(),
                );
            }
        }
    }
    Ok((subdirs, files, total_bytes))
}

type CopiedManifest = Vec<(PathBuf, u64, Option<std::time::SystemTime>)>;

fn copy_tree_verified_with(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64, u64, u64, &str),
) -> Result<(u64, u64, CopiedManifest), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    let (subdirs, files, total_bytes) = inspect_tree(src)?;
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("Hedef klasör oluşturulamadı: {e}"))?;
    }
    std::fs::create_dir(dst).map_err(|e| format!("Hedef klasör oluşturulamadı: {e}"))?;
    for rel in &subdirs {
        if let Err(e) = std::fs::create_dir_all(dst.join(rel)) {
            let _ = std::fs::remove_dir_all(dst);
            return Err(format!("Alt klasör oluşturulamadı: {e}"));
        }
    }
    let mut progress = CopyProgress::new(total_bytes, on_progress);
    let mut copied_bytes = 0u64;
    let mut manifest: CopiedManifest = Vec::with_capacity(files.len());
    for rel in &files {
        let src_file = src.join(rel);
        let pre_mtime = std::fs::symlink_metadata(&src_file)
            .ok()
            .and_then(|m| m.modified().ok());
        match copy_file_verified_with(&src_file, &dst.join(rel), cancel, &mut progress) {
            Ok(n) => {
                copied_bytes = copied_bytes.saturating_add(n);
                manifest.push((rel.clone(), n, pre_mtime));
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(dst);
                return Err(e);
            }
        }
    }
    Ok((copied_bytes, files.len() as u64, manifest))
}

fn verify_staging_matches_manifest(
    staging: &Path,
    manifest: &[(PathBuf, u64, Option<std::time::SystemTime>)],
) -> Result<(), String> {
    let (_, staging_files, _) = inspect_tree(staging)?;
    if staging_files.len() != manifest.len() {
        return Err(
            "Source directory was modified concurrently during relocation; original preserved."
                .into(),
        );
    }
    for (rel, expected_len, expected_mtime) in manifest {
        let p = staging.join(rel);
        let meta = std::fs::symlink_metadata(&p).map_err(|_| {
            "Source directory was modified concurrently during relocation; original preserved."
                .to_owned()
        })?;
        if !meta.is_file() || meta.len() != *expected_len || meta.modified().ok() != *expected_mtime
        {
            return Err(
                "Source file was modified concurrently during relocation; original preserved."
                    .into(),
            );
        }
    }
    Ok(())
}

fn unique_target_path(desired: PathBuf) -> PathBuf {
    if !desired.exists() && !is_existing_reparse(&desired) {
        return desired;
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let stem = desired
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".into());
    desired.with_file_name(format!("{stem}-{suffix}"))
}

fn staging_sibling_path(src: &Path) -> Result<PathBuf, String> {
    let parent = src.parent().ok_or("Kaynak üst klasörü belirlenemedi.")?;
    let name = src
        .file_name()
        .ok_or("Kaynak adı belirlenemedi.")?
        .to_string_lossy();
    let base = parent.join(format!("{name}.sentinel-moving"));
    if !base.exists() && !is_existing_reparse(&base) {
        return Ok(base);
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    Ok(parent.join(format!("{name}-{suffix}.sentinel-moving")))
}

/// Safe SHA-256 verified relocation across live drive letters (with 10 GiB free-space reserve
/// and pure Win32 `FSCTL_SET_REPARSE_POINT` NTFS Directory Junction for folders).
pub fn relocate_item(
    source_path: &Path,
    target_letter: &str,
    direction: &str,
) -> Result<Value, String> {
    let cancel = AtomicBool::new(false);
    relocate_item_with_progress(
        source_path,
        target_letter,
        direction,
        &cancel,
        &mut |_, _, _, _, _| {},
    )
}

pub fn relocate_item_with_progress(
    source_path: &Path,
    target_letter: &str,
    direction: &str,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64, u64, u64, &str),
) -> Result<Value, String> {
    if !matches!(direction, "to_hdd" | "to_ssd" | "to_archive") {
        return Err("Geçersiz katmanlama yönü (to_hdd, to_ssd veya to_archive olmalı).".into());
    }
    if !platform::is_valid_volume_id(target_letter) {
        return Err("Geçersiz hedef bölüm/bağlama noktası.".into());
    }
    if is_forbidden_path(source_path) || has_reparse_ancestor(source_path) {
        return Err("Sistem veya yasaklı yol katmanlama için reddedildi.".into());
    }
    let meta = std::fs::symlink_metadata(source_path)
        .map_err(|_| "Kaynak dosya veya klasör bulunamadı.".to_owned())?;
    let is_dir = meta.is_dir();
    let canon = source_path.canonicalize().ok();
    if has_forbidden_components(source_path, Some(is_dir))
        || canon
            .as_deref()
            .is_some_and(|c| is_forbidden_path(c) || has_forbidden_components(c, Some(is_dir)))
        || platform::reparse(source_path)
    {
        return Err("Sistem klasörü veya reparse point taşınamaz.".into());
    }
    let source_letter = drive_letter_of(source_path)
        .ok_or("Kaynak yol geçerli bir sürücü/bağlama noktası içermiyor.")?;
    if volume_id_eq(&source_letter, target_letter) {
        return Err("Kaynak ve hedef sürücü/bölüm farklı olmalıdır.".into());
    }
    let target_root = platform::volume_root(target_letter)?;
    #[cfg(windows)]
    {
        if !win::is_volume_ntfs(&format!("{target_letter}:\\")) {
            return Err(format!(
                "{target_letter}: bölümü NTFS değil; katmanlama için NTFS gerekir."
            ));
        }
    }

    let rel_from_drive = if source_letter.starts_with('/') {
        let stripped = if source_letter == "/" {
            source_path.strip_prefix("/")
        } else {
            source_path.strip_prefix(&source_letter)
        };
        stripped.map_err(|_| "Kaynak yol bağlama noktasından ayrıştırılamadı.".to_owned())?
    } else {
        source_path
            .strip_prefix(format!("{source_letter}:\\"))
            .or_else(|_| {
                source_path.strip_prefix(format!("{}:\\", source_letter.to_ascii_lowercase()))
            })
            .map_err(|_| "Kaynak yol sürücü kökünden ayrıştırılamadı.".to_owned())?
    };
    let archive_tag = if source_letter.starts_with('/') {
        let trimmed = source_letter.trim_matches('/').replace('/', "_");
        if trimmed.is_empty() {
            "root".to_owned()
        } else {
            trimmed
        }
    } else {
        source_letter.clone()
    };
    let archive_target = target_root
        .join(ARCHIVE_ROOT_NAME)
        .join(&archive_tag)
        .join(rel_from_drive);
    let target_base = archive_target
        .parent()
        .ok_or("Hedef arşiv klasörü belirlenemedi.")?;

    relocate_core(
        source_path,
        target_base,
        Some(archive_target.clone()),
        &source_letter,
        target_letter,
        direction,
        is_dir,
        RELOCATE_FREE_RESERVE_BYTES,
        true,
        cancel,
        on_progress,
    )
}

/// Testable relocation helper that moves `source_path` into `target_base` with configurable
/// junction creation and free-space reserve (used by unit tests inside `tempfile::tempdir()`).
pub fn relocate_item_into_dir(
    source_path: &Path,
    target_base: &Path,
    direction: &str,
    create_junction: bool,
    min_reserve_bytes: u64,
) -> Result<Value, String> {
    let cancel = AtomicBool::new(false);
    relocate_item_into_dir_with_cancel(
        source_path,
        target_base,
        direction,
        create_junction,
        min_reserve_bytes,
        &cancel,
        &mut |_, _, _, _, _| {},
    )
}

pub fn relocate_item_into_dir_with_cancel(
    source_path: &Path,
    target_base: &Path,
    direction: &str,
    create_junction: bool,
    min_reserve_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64, u64, u64, &str),
) -> Result<Value, String> {
    if !matches!(direction, "to_hdd" | "to_ssd" | "to_archive") {
        return Err("Geçersiz katmanlama yönü (to_hdd, to_ssd veya to_archive olmalı).".into());
    }
    let meta = std::fs::symlink_metadata(source_path)
        .map_err(|_| "Kaynak dosya veya klasör bulunamadı.".to_owned())?;
    let is_dir = meta.is_dir();
    if is_forbidden_in_test_sandbox(source_path, Some(is_dir)) || platform::reparse(source_path) {
        return Err("Sistem veya yasaklı yol katmanlama için reddedildi.".into());
    }
    let src_letter = drive_letter_of(source_path).unwrap_or_else(|| "C".into());
    let dst_letter = drive_letter_of(target_base).unwrap_or_else(|| "D".into());
    relocate_core(
        source_path,
        target_base,
        None,
        &src_letter,
        &dst_letter,
        direction,
        is_dir && create_junction,
        min_reserve_bytes,
        false,
        cancel,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
fn relocate_core(
    source_path: &Path,
    target_base: &Path,
    explicit_target: Option<PathBuf>,
    source_letter: &str,
    target_letter: &str,
    direction: &str,
    create_junction: bool,
    min_reserve_bytes: u64,
    strict_drive_check: bool,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64, u64, u64, &str),
) -> Result<Value, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    let meta = std::fs::symlink_metadata(source_path)
        .map_err(|_| "Kaynak dosya veya klasör bulunamadı.".to_owned())?;
    let is_dir = meta.is_dir();
    if !is_dir && !meta.is_file() {
        return Err("Yalnız normal dosya ve klasörler taşınabilir.".into());
    }

    let item_size = if is_dir {
        let (_, _, total) = inspect_tree(source_path)?;
        total
    } else {
        meta.len()
    };

    if min_reserve_bytes > 0 || strict_drive_check {
        #[cfg(any(windows, target_os = "linux"))]
        {
            let check_path_buf: PathBuf = if strict_drive_check {
                if cfg!(windows) {
                    PathBuf::from(format!("{target_letter}:\\"))
                } else {
                    PathBuf::from(target_letter)
                }
            } else {
                let mut probe = target_base;
                while !probe.exists() {
                    match probe.parent() {
                        Some(parent) => probe = parent,
                        None => break,
                    }
                }
                probe.to_path_buf()
            };
            #[cfg(windows)]
            let space = win::volume_free_space(&check_path_buf.to_string_lossy());
            #[cfg(target_os = "linux")]
            let space = crate::platform_linux::statvfs_bytes(&check_path_buf);
            if let Some((_, free_avail)) = space {
                let required = item_size.saturating_add(min_reserve_bytes);
                if free_avail < required {
                    return Err(format!(
                        "Hedef sürücüde yeterli boş alan yok (gerekli: {:.2} GiB, mevcut: {:.2} GiB).",
                        required as f64 / (GIB as f64),
                        free_avail as f64 / (GIB as f64)
                    ));
                }
            } else if strict_drive_check {
                return Err("Hedef sürücünün boş alanı okunamadı.".into());
            }
        }
    }

    std::fs::create_dir_all(target_base)
        .map_err(|e| format!("Hedef temel klasör oluşturulamadı: {e}"))?;

    let desired_target = match explicit_target {
        Some(t) => t,
        None => {
            let name = source_path
                .file_name()
                .ok_or("Kaynak öğe adı belirlenemedi.")?;
            target_base.join(name)
        }
    };
    let target_path = unique_target_path(desired_target);

    if let (Ok(sc), Ok(tb)) = (source_path.canonicalize(), target_base.canonicalize()) {
        if tb.starts_with(&sc) {
            return Err("Klasör kendi alt klasörüne taşınamaz.".into());
        }
    }

    let mut cleanup_warning: Option<String> = None;
    let (copied_bytes, file_count, junction_created) = if is_dir {
        let (bytes, files, manifest) =
            copy_tree_verified_with(source_path, &target_path, cancel, on_progress)?;
        if cancel.load(Ordering::SeqCst) {
            let _ = std::fs::remove_dir_all(&target_path);
            return Err(process::CANCELLED.into());
        }
        let staging = staging_sibling_path(source_path)?;
        if let Err(e) = std::fs::rename(source_path, &staging) {
            let _ = std::fs::remove_dir_all(&target_path);
            return Err(format!(
                "Klasör şu anda başka bir program tarafından kullanılıyor; kaynak değiştirilmedi ({e})."
            ));
        }
        if let Err(mod_err) = verify_staging_matches_manifest(&staging, &manifest) {
            let restored = std::fs::rename(&staging, source_path).is_ok();
            if restored {
                let _ = std::fs::remove_dir_all(&target_path);
            }
            return Err(mod_err);
        }
        let junction_ok = if create_junction {
            match create_directory_junction(source_path, &target_path) {
                Ok(()) => true,
                Err(j_err) => {
                    // Roll back atomically: remove any partial dir at source_path, restore staging,
                    // and only delete target_path if staging was successfully restored.
                    let _ = remove_junction_or_empty_dir(source_path);
                    if std::fs::rename(&staging, source_path).is_ok() {
                        let _ = std::fs::remove_dir_all(&target_path);
                        return Err(format!(
                            "NTFS Junction oluşturulamadı; kaynak özgün yerine geri alındı ({j_err})."
                        ));
                    }
                    return Err(format!(
                        "NTFS Junction failed and staging could not be restored; both staging ({}) and target ({}) were preserved ({j_err}).",
                        staging.display(),
                        target_path.display()
                    ));
                }
            }
        } else {
            false
        };
        if let Err(e) = std::fs::remove_dir_all(&staging) {
            cleanup_warning = Some(format!(
                "Taşıma tamamlandı ancak geçici klasör ({}) kilitli olduğu için temizlenemedi; manuel silebilirsiniz: {e}",
                staging.display()
            ));
        }
        (bytes, files, junction_ok)
    } else {
        let pre_len = meta.len();
        let pre_mtime = meta.modified().ok();
        let mut progress = CopyProgress::new(item_size, on_progress);
        let bytes = copy_file_verified_with(source_path, &target_path, cancel, &mut progress)?;
        if cancel.load(Ordering::SeqCst) {
            let _ = std::fs::remove_file(&target_path);
            return Err(process::CANCELLED.into());
        }
        let post_meta = std::fs::symlink_metadata(source_path).ok();
        let changed = post_meta.as_ref().is_none_or(|pm| {
            !pm.is_file() || pm.len() != pre_len || pm.modified().ok() != pre_mtime
        });
        if changed {
            let _ = std::fs::remove_file(&target_path);
            return Err(
                "Source file was modified concurrently during relocation; original preserved."
                    .into(),
            );
        }
        if let Err(e) = std::fs::remove_file(source_path) {
            let _ = std::fs::remove_file(&target_path);
            return Err(format!(
                "Kaynak dosya kilitli olduğu için silinemedi; hedef kopya temizlendi ({e})."
            ));
        }
        (bytes, 1, false)
    };

    Ok(json!({
        "id": uuid::Uuid::new_v4().simple().to_string(),
        "source_path": source_path.to_string_lossy(),
        "target_path": target_path.to_string_lossy(),
        "source_letter": source_letter,
        "target_letter": target_letter,
        "is_dir": is_dir,
        "junction_created": junction_created,
        "size_bytes": copied_bytes,
        "file_count": file_count,
        "direction": direction,
        "moved_at": Utc::now().to_rfc3339(),
        "cleanup_warning": cleanup_warning
    }))
}

fn create_directory_junction(junction_path: &Path, target_path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::create_ntfs_junction(junction_path, target_path)
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target_path, junction_path)
            .map_err(|e| format!("Sembolik bağ oluşturulamadı: {e}"))?;
        if !is_existing_reparse(junction_path) {
            let _ = std::fs::remove_file(junction_path);
            return Err("Sembolik bağ doğrulanamadı.".into());
        }
        Ok(())
    }
}

fn remove_junction_only(path: &Path) -> Result<(), String> {
    if !is_existing_reparse(path) {
        return Err("Hedef yol bir NTFS Junction / reparse point değil; silme reddedildi.".into());
    }
    #[cfg(windows)]
    {
        win::remove_directory_reparse(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::remove_file(path).map_err(|e| format!("Sembolik bağ kaldırılamadı: {e}"))
    }
}

fn remove_junction_or_empty_dir(path: &Path) -> Result<(), String> {
    if is_existing_reparse(path) {
        remove_junction_only(path)
    } else if path.exists() {
        std::fs::remove_dir(path).map_err(|e| e.to_string())
    } else {
        Ok(())
    }
}

/// 1-click SHA-256 verified rollback of a previously relocated folder (junction or plain) or file.
pub fn rollback_move(rec: &Value) -> Result<Value, String> {
    let cancel = AtomicBool::new(false);
    rollback_move_with_progress(rec, &cancel, &mut |_, _, _, _, _| {})
}

pub fn rollback_move_with_progress(
    rec: &Value,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(u64, u64, u64, u64, &str),
) -> Result<Value, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err(process::CANCELLED.into());
    }
    let id = rec["id"].as_str().unwrap_or("").to_owned();
    let source_str = rec["source_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("Taşıma kaydında kaynak yol eksik.")?;
    let target_str = rec["target_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("Taşıma kaydında hedef yol eksik.")?;
    let source_path = Path::new(source_str);
    let target_path = Path::new(target_str);

    if source_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
        || target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Geçersiz geri alma yolu.".into());
    }
    if !target_path.exists() || platform::reparse(target_path) || has_reparse_ancestor(target_path)
    {
        return Err("Taşınmış hedef öğe diskte bulunamadı veya reparse point.".into());
    }
    if source_path.parent().is_some_and(has_reparse_ancestor) {
        return Err("Geçersiz geri alma yolu.".into());
    }

    let is_dir = rec["is_dir"].as_bool().unwrap_or(target_path.is_dir());
    let junction_created = rec["junction_created"].as_bool().unwrap_or(false);
    let mut cleanup_warning: Option<String> = None;

    let (restored_bytes, restored_files) = if is_dir {
        let has_live_junction = if junction_created {
            if std::fs::symlink_metadata(source_path).is_ok() {
                if !is_existing_reparse(source_path) {
                    return Err(
                        "Özgün konumda gerçek bir klasör bulunuyor; veri kaybını önlemek için geri alma durduruldu."
                            .into(),
                    );
                }
                if let (Ok(sc), Ok(tc)) = (source_path.canonicalize(), target_path.canonicalize()) {
                    if sc != tc {
                        return Err(
                            "Existing junction at source path does not point to the recorded archive target; rollback aborted."
                                .into(),
                        );
                    }
                }
                true
            } else {
                false
            }
        } else {
            if std::fs::symlink_metadata(source_path).is_ok() {
                return Err("Özgün konumda zaten bir öğe var; geri alma reddedildi.".into());
            }
            false
        };

        // Check available space on the source volume before staging copy.
        let (_, _, needed_bytes) = inspect_tree(target_path)?;
        #[cfg(any(windows, target_os = "linux"))]
        {
            let mut probe = source_path.parent().unwrap_or(source_path);
            while !probe.exists() {
                match probe.parent() {
                    Some(p) => probe = p,
                    None => break,
                }
            }
            #[cfg(windows)]
            let space = win::volume_free_space(&probe.to_string_lossy());
            #[cfg(target_os = "linux")]
            let space = crate::platform_linux::statvfs_bytes(probe);
            if let Some((_, free_avail)) = space {
                if free_avail < needed_bytes {
                    return Err(format!(
                        "Insufficient free space on source volume for rollback (needed: {:.2} GiB, available: {:.2} GiB).",
                        needed_bytes as f64 / (GIB as f64),
                        free_avail as f64 / (GIB as f64)
                    ));
                }
            }
        }

        // Staging-first rollback: copy and SHA-256 verify into a sibling staging directory
        // while the live junction remains intact, then swap atomically.
        let staging = staging_sibling_path(source_path)?;
        let (bytes, files, _) =
            match copy_tree_verified_with(target_path, &staging, cancel, on_progress) {
                Ok(res) => res,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&staging);
                    if err == process::CANCELLED {
                        return Err(err);
                    }
                    return Err(format!(
                        "Geri kopyalama başarısız; hedef veri ve junction korundu ({err})."
                    ));
                }
            };
        if cancel.load(Ordering::SeqCst) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(process::CANCELLED.into());
        }
        if has_live_junction {
            if let Err(e) = remove_junction_only(source_path) {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(e);
            }
        }
        if let Err(e) = std::fs::rename(&staging, source_path) {
            let _ = std::fs::remove_dir_all(&staging);
            if has_live_junction || junction_created {
                let _ = create_directory_junction(source_path, target_path);
            }
            return Err(format!(
                "Geri kopyalama başarısız; hedef veri ve junction korundu ({e})."
            ));
        }
        if let Err(e) = std::fs::remove_dir_all(target_path) {
            cleanup_warning = Some(format!(
                "Öğe geri alındı ancak arşiv kopyası ({}) temizlenemedi: {e}",
                target_path.display()
            ));
        }
        (bytes, files)
    } else {
        if std::fs::symlink_metadata(source_path).is_ok() {
            return Err("Özgün konumda zaten bir dosya var; geri alma reddedildi.".into());
        }
        let item_size = std::fs::metadata(target_path).map(|m| m.len()).unwrap_or(0);
        let mut progress = CopyProgress::new(item_size, on_progress);
        let bytes = copy_file_verified_with(target_path, source_path, cancel, &mut progress)?;
        if let Err(e) = std::fs::remove_file(target_path) {
            cleanup_warning = Some(format!(
                "Dosya geri alındı ancak arşiv kopyası ({}) temizlenemedi: {e}",
                target_path.display()
            ));
        }
        (bytes, 1)
    };

    Ok(json!({
        "rolled_back": true,
        "id": id,
        "source_path": source_str,
        "target_path": target_str,
        "size_bytes": restored_bytes,
        "file_count": restored_files,
        "cleanup_warning": cleanup_warning,
        "message_tr": "Öğe SHA-256 doğrulamasıyla özgün konumuna geri alındı.",
        "message": "Item restored to its original path with SHA-256 verification."
    }))
}
