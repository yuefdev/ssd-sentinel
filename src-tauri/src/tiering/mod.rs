#[cfg(any(windows, test))]
use crate::process;
use crate::{
    core::{lock, Core, JobRequest},
    jobs::{autopilot_hdd_defrag_guard_for_lang, cancelled, phase_bi},
    model::Disk,
    platform,
};
use serde_json::json;
#[cfg(test)]
use serde_json::Value;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::Duration;
#[cfg(any(windows, target_os = "linux"))]
use std::time::SystemTime;
#[cfg(target_os = "linux")]
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
};

mod analyzer;
mod firewall;
mod relocate;
mod scoring;

#[cfg(any(windows, target_os = "linux"))]
use analyzer::days_since_touched;
pub use analyzer::{analyze_volume, analyze_volume_replay, analyze_volume_root};
#[cfg(test)]
pub(crate) use firewall::is_forbidden_in_test_sandbox;
pub use firewall::is_forbidden_path;
#[cfg(any(windows, target_os = "linux", test))]
use firewall::{has_forbidden_components, is_existing_reparse};
pub use relocate::{
    relocate_item, relocate_item_into_dir, relocate_item_into_dir_with_cancel,
    relocate_item_with_progress, rollback_move, rollback_move_with_progress,
};
pub use scoring::{is_ssd_disk, score_tier_candidate, TierScore};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;
#[cfg(any(windows, target_os = "linux"))]
const SSD_EXTENT_THRESHOLD: usize = 50;
#[cfg(any(windows, target_os = "linux"))]
const SSD_WRITE_BUDGET_BYTES: u64 = 2 * GIB;
#[cfg(any(windows, target_os = "linux"))]
const HDD_OUTER_MOVE_BUDGET_BYTES: u64 = 4 * GIB;

/// Executes `kind == "smart_tier"` background optimization job:
/// - `ssd_extent_optimize`: Consolidates ONLY extreme-fragmented (`>= 50` extents) NTFS files
///   up to a strict 2 GiB write budget cap, then runs SSD ReTrim (`defrag /L /V`). NEVER runs classic defrag!
/// - `hdd_outer_optimize`: Enforces `autopilot_hdd_defrag_guard(disk)` first, then packs
///   fragmented (`>= 2` extents) & hot user/game/app files contiguously starting from LCN 0
///   (fastest outer ZBR tracks, up to 4 GiB per session).
pub fn run_smart_tier_job(
    core: &Core,
    request: &JobRequest,
    disk: &Disk,
    root: &Path,
) -> Result<(), String> {
    let mode = request.options["mode"].as_str().unwrap_or("");
    match mode {
        "ssd_extent_optimize" => {
            if disk.kind == "HDD" {
                return Err(
                    core.t("SSD Akıllı Parça Temizliği yalnız SSD sürücülerde çalışır; HDD için Dış-İz Hızlı Yerleşim kullanın.", "Smart Extent Consolidation works on SSD drives only; use Outer-Track Placement for HDDs.")
                        .into(),
                );
            }
            if !platform::is_admin() {
                return Err(core
                    .t(
                        "Akıllı depolama optimizasyonu için Yönetici erişimi gereklidir.",
                        "Administrator access is required for smart storage optimization.",
                    )
                    .into());
            }
            #[cfg(windows)]
            {
                win::run_ssd_extent_optimize(core, request, root)
            }
            #[cfg(target_os = "linux")]
            {
                linux_tier::run_ssd_extent_optimize(core, request, disk, root)
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (core, request, root);
                Err(core
                    .t(
                        "SSD Akıllı Parça Temizliği bu platformda desteklenmiyor.",
                        "SSD Smart Extent Consolidation is not supported on this platform.",
                    )
                    .into())
            }
        }
        "hdd_outer_optimize" => {
            if disk.kind != "HDD" {
                return Err(
                    core.t("HDD Dış-İz Hızlı Yerleşim yalnız mekanik HDD'lerde çalışır; SSD için Akıllı Parça Temizliği kullanın.", "HDD Outer-Track Placement works on mechanical HDDs only; use Smart Extent Consolidation for SSDs.")
                        .into(),
                );
            }
            if let Some(warning) = autopilot_hdd_defrag_guard_for_lang(disk, core.is_en()) {
                return Err(warning);
            }
            if !platform::is_admin() {
                return Err(core
                    .t(
                        "Akıllı depolama optimizasyonu için Yönetici erişimi gereklidir.",
                        "Administrator access is required for smart storage optimization.",
                    )
                    .into());
            }
            #[cfg(windows)]
            {
                win::run_hdd_outer_optimize(core, request, root)
            }
            #[cfg(target_os = "linux")]
            {
                linux_tier::run_hdd_outer_optimize(core, request, disk, root)
            }
            #[cfg(not(any(windows, target_os = "linux")))]
            {
                let _ = (core, request, root);
                Err(core
                    .t(
                        "HDD Dış-İz Hızlı Yerleşim bu platformda desteklenmiyor.",
                        "HDD Outer-Track Placement is not supported on this platform.",
                    )
                    .into())
            }
        }
        _ => Err(core
            .t(
                "Geçersiz akıllı katmanlama optimizasyon modu.",
                "Invalid smart tiering optimization mode.",
            )
            .into()),
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetVolumeInformationW,
        RemoveDirectoryW, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const FSCTL_GET_VOLUME_BITMAP: u32 = 0x0009_006F;
    const FSCTL_GET_RETRIEVAL_POINTERS: u32 = 0x0009_0073;
    const FSCTL_MOVE_FILE: u32 = 0x0009_0074;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    struct WinHandle(HANDLE);
    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    #[repr(C)]
    struct RetrievalHeader {
        extent_count: u32,
        _pad: u32,
        starting_vcn: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RetrievalExtent {
        next_vcn: i64,
        lcn: i64,
    }

    #[repr(C)]
    struct VolumeBitmapHeader {
        starting_lcn: i64,
        bitmap_size: i64,
    }

    #[repr(C)]
    struct MoveFileData {
        file_handle: HANDLE,
        starting_vcn: i64,
        starting_lcn: i64,
        cluster_count: u32,
        _pad: u32,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn volume_free_space(path: &str) -> Option<(u64, u64)> {
        let w = wide(path);
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(w.as_ptr(), &mut free_avail, &mut total, &mut total_free)
        };
        (ok != 0).then_some((total, free_avail))
    }

    pub fn is_volume_ntfs(root: &str) -> bool {
        let w = wide(root);
        let mut fs_buf = [0u16; 64];
        let ok = unsafe {
            GetVolumeInformationW(
                w.as_ptr(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        if ok == 0 {
            return false;
        }
        let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        String::from_utf16_lossy(&fs_buf[..len]).eq_ignore_ascii_case("NTFS")
    }

    fn cluster_bytes(letter: &str) -> u64 {
        let root_w = wide(&format!("{letter}:\\"));
        let mut spc = 0u32;
        let mut bps = 0u32;
        let mut fc = 0u32;
        let mut tc = 0u32;
        let ok =
            unsafe { GetDiskFreeSpaceW(root_w.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) };
        if ok != 0 && spc > 0 && bps > 0 {
            u64::from(spc) * u64::from(bps)
        } else {
            4096
        }
    }

    fn open_file_for_extents(path: &Path) -> Option<WinHandle> {
        let w = wide(&path.to_string_lossy());
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(WinHandle(h))
        }
    }

    fn open_volume_rw(letter: &str) -> Result<WinHandle, String> {
        let w = wide(&format!("\\\\.\\{letter}:"));
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(format!(
                "{letter}: bölümü açılamadı: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(WinHandle(h))
    }

    fn file_extents_all(h: HANDLE) -> Vec<(i64, i64, i64)> {
        let hdr_sz = std::mem::size_of::<RetrievalHeader>();
        let ext_sz = std::mem::size_of::<RetrievalExtent>();
        let mut out = vec![0u8; 64 * 1024];
        let mut extents = Vec::new();
        let mut start_vcn = 0i64;
        for _ in 0..4096 {
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    FSCTL_GET_RETRIEVAL_POINTERS,
                    (&start_vcn as *const i64).cast(),
                    std::mem::size_of::<i64>() as u32,
                    out.as_mut_ptr().cast(),
                    out.len() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            let more = ok == 0
                && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32);
            if (ok == 0 && !more) || (ret as usize) < hdr_sz {
                break;
            }
            let hdr: RetrievalHeader = unsafe { std::ptr::read_unaligned(out.as_ptr().cast()) };
            let mut prev = hdr.starting_vcn;
            for i in 0..hdr.extent_count as usize {
                let off = hdr_sz + i * ext_sz;
                if off + ext_sz > ret as usize {
                    break;
                }
                let ext: RetrievalExtent =
                    unsafe { std::ptr::read_unaligned(out[off..].as_ptr().cast()) };
                let n = ext.next_vcn.saturating_sub(prev);
                if ext.lcn >= 0 && n > 0 {
                    extents.push((prev, ext.lcn, n));
                }
                prev = ext.next_vcn;
            }
            if !more || prev <= start_vcn {
                break;
            }
            start_vcn = prev;
        }
        extents
    }

    pub fn query_path_extent_count(path: &Path) -> Option<usize> {
        let fh = open_file_for_extents(path)?;
        let extents = file_extents_all(fh.0);
        (!extents.is_empty()).then_some(extents.len())
    }

    fn find_free_run_from(vol: HANDLE, need: u64, from: u64, limit_lcn: u64) -> Option<u64> {
        if need == 0 {
            return None;
        }
        let hdr_sz = std::mem::size_of::<VolumeBitmapHeader>();
        let mut out = vec![0u8; hdr_sz + 1024 * 1024];
        let mut pos = (from / 8 * 8) as i64;
        let mut run_start = 0u64;
        let mut run_len = 0u64;
        loop {
            let mut ret = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    vol,
                    FSCTL_GET_VOLUME_BITMAP,
                    (&pos as *const i64).cast(),
                    std::mem::size_of::<i64>() as u32,
                    out.as_mut_ptr().cast(),
                    out.len() as u32,
                    &mut ret,
                    null_mut(),
                )
            };
            let more = ok == 0
                && std::io::Error::last_os_error().raw_os_error() == Some(ERROR_MORE_DATA as i32);
            if (ok == 0 && !more) || (ret as usize) <= hdr_sz {
                return None;
            }
            let hdr: VolumeBitmapHeader = unsafe { std::ptr::read_unaligned(out.as_ptr().cast()) };
            let bm = &out[hdr_sz..ret as usize];
            let here = (hdr.bitmap_size.max(0) as u64).min(bm.len() as u64 * 8);
            let mut b = 0u64;
            while b < here {
                let lcn = hdr.starting_lcn as u64 + b;
                if lcn >= limit_lcn {
                    return None;
                }
                if b.is_multiple_of(8) && b + 8 <= here && bm[(b / 8) as usize] == 0xFF {
                    run_len = 0;
                    b += 8;
                    continue;
                }
                let used = (bm[(b / 8) as usize] >> (b % 8)) & 1 == 1;
                if used || lcn < from {
                    run_len = 0;
                } else {
                    if run_len == 0 {
                        run_start = lcn;
                    }
                    run_len += 1;
                    if run_len >= need {
                        return Some(run_start);
                    }
                }
                b += 1;
            }
            if !more || here == 0 {
                return None;
            }
            pos = hdr.starting_lcn + here as i64;
        }
    }

    /// Creates a transparent NTFS Directory Junction (`IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003`)
    /// using pure Win32 `DeviceIoControl(FSCTL_SET_REPARSE_POINT)` with zero shell execution.
    pub fn create_ntfs_junction(junction_path: &Path, target_path: &Path) -> Result<(), String> {
        let canon_target = target_path
            .canonicalize()
            .map_err(|e| format!("Hedef yol çözümlenemedi: {e}"))?;
        let canon_str = canon_target.to_string_lossy();
        let print_name = canon_str
            .strip_prefix("\\\\?\\")
            .unwrap_or(&canon_str)
            .trim_end_matches('\\')
            .to_owned();
        if print_name.len() < 3 || print_name.starts_with("UNC\\") {
            return Err("NTFS Junction yalnız yerel sabit disk hedeflerini destekler.".into());
        }
        let substitute_name = format!("\\??\\{print_name}");
        let sub_u16: Vec<u16> = substitute_name.encode_utf16().collect();
        let print_u16: Vec<u16> = print_name.encode_utf16().collect();
        let sub_byte_len = u16::try_from(sub_u16.len() * 2)
            .map_err(|_| "NTFS Junction yol uzunluğu sınırı aşıldı.")?;
        let print_byte_len = u16::try_from(print_u16.len() * 2)
            .map_err(|_| "NTFS Junction yol uzunluğu sınırı aşıldı.")?;
        let sub_offset: u16 = 0;
        let print_offset: u16 = sub_byte_len
            .checked_add(2)
            .ok_or("NTFS Junction yol uzunluğu taşması.")?;
        let path_buf_len: u16 = print_offset
            .checked_add(print_byte_len)
            .and_then(|v| v.checked_add(2))
            .ok_or("NTFS Junction arabellek taşması.")?;
        let reparse_data_length: u16 = path_buf_len
            .checked_add(8)
            .ok_or("NTFS Junction başlık taşması.")?;
        if usize::from(reparse_data_length) + 8 > 16 * 1024 {
            return Err("NTFS Junction verisi 16 KiB sınırını aşıyor.".into());
        }

        let mut buf = Vec::with_capacity(8 + usize::from(reparse_data_length));
        buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend_from_slice(&reparse_data_length.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&sub_offset.to_le_bytes());
        buf.extend_from_slice(&sub_byte_len.to_le_bytes());
        buf.extend_from_slice(&print_offset.to_le_bytes());
        buf.extend_from_slice(&print_byte_len.to_le_bytes());
        for unit in &sub_u16 {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
        for unit in &print_u16 {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());

        std::fs::create_dir(junction_path)
            .map_err(|e| format!("Junction klasör girişi oluşturulamadı: {e}"))?;

        let j_wide = wide(&junction_path.to_string_lossy());
        let raw_h = unsafe {
            CreateFileW(
                j_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw_h.is_null() || raw_h == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_dir(junction_path);
            return Err(format!("Junction tutamacı açılamadı: {err}"));
        }
        let handle = WinHandle(raw_h);
        let mut bytes_ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_SET_REPARSE_POINT,
                buf.as_ptr().cast(),
                buf.len() as u32,
                null_mut(),
                0,
                &mut bytes_ret,
                null_mut(),
            )
        };
        drop(handle);
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = std::fs::remove_dir(junction_path);
            return Err(format!("FSCTL_SET_REPARSE_POINT başarısız: {err}"));
        }

        // Verify reparse attribute AND target resolution.
        if !is_existing_reparse(junction_path)
            || !same_file::is_same_file(junction_path, target_path).unwrap_or(false)
            || std::fs::read_dir(junction_path).is_err()
        {
            let _ = remove_directory_reparse(junction_path);
            return Err("Oluşturulan NTFS Junction hedefe çözümlenemedi.".into());
        }
        Ok(())
    }

    pub fn remove_directory_reparse(path: &Path) -> Result<(), String> {
        let w = wide(&path.to_string_lossy());
        let ok = unsafe { RemoveDirectoryW(w.as_ptr()) };
        if ok == 0 {
            return Err(format!(
                "NTFS Junction kaldırılamadı: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn move_file_contiguously(
        core: &Core,
        vol: HANDLE,
        fh: HANDLE,
        extents: &[(i64, i64, i64)],
        target_lcn: u64,
    ) -> Result<u64, String> {
        let mut moved_clusters = 0u64;
        let mut dst_lcn = target_lcn;
        'outer: for &(ext_vcn, _ext_lcn, ext_len) in extents {
            let mut off = 0i64;
            while off < ext_len {
                cancelled(core)?;
                let chunk = (ext_len - off).min(4096) as u32;
                let mv = MoveFileData {
                    file_handle: fh,
                    starting_vcn: ext_vcn + off,
                    starting_lcn: dst_lcn as i64,
                    cluster_count: chunk,
                    _pad: 0,
                };
                let mut ret = 0u32;
                let ok = unsafe {
                    DeviceIoControl(
                        vol,
                        FSCTL_MOVE_FILE,
                        (&mv as *const MoveFileData).cast(),
                        std::mem::size_of::<MoveFileData>() as u32,
                        null_mut(),
                        0,
                        &mut ret,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    break 'outer;
                }
                moved_clusters = moved_clusters.saturating_add(u64::from(chunk));
                dst_lcn = dst_lcn.saturating_add(u64::from(chunk));
                off += i64::from(chunk);
            }
        }
        Ok(moved_clusters)
    }

    fn collect_safe_user_files(
        core: &Core,
        root: &Path,
        min_bytes: u64,
        max_bytes: u64,
        max_entries: usize,
    ) -> Result<Vec<(PathBuf, u64, u64)>, String> {
        let now = SystemTime::now();
        let mut out = Vec::new();
        let mut dirs = vec![root.to_path_buf()];
        let mut visited = 0usize;

        while let Some(dir) = dirs.pop() {
            cancelled(core)?;
            if visited >= max_entries {
                break;
            }
            if is_existing_reparse(&dir) {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.filter_map(Result::ok) {
                cancelled(core)?;
                visited += 1;
                if visited >= max_entries {
                    break;
                }
                let p = entry.path();
                if is_existing_reparse(&p) {
                    continue;
                }
                let Ok(rel) = p.strip_prefix(root) else {
                    continue;
                };
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if has_forbidden_components(rel, Some(meta.is_dir())) {
                    continue;
                }
                if meta.is_dir() {
                    if dirs.len() < 2048 {
                        dirs.push(p);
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

    pub fn run_ssd_extent_optimize(
        core: &Core,
        request: &JobRequest,
        root: &Path,
    ) -> Result<(), String> {
        let vol = open_volume_rw(&request.letter)?;
        let cluster = cluster_bytes(&request.letter);
        lock(&core.job)["total"] = json!(100);
        phase_bi(
            core,
            "1/3 · Aşırı parçalanmış (>=50 parça) SSD dosyaları taranıyor",
            "1/3 · Scanning heavily fragmented (>=50 extents) SSD files",
        );

        let files = collect_safe_user_files(core, root, 64 * 1024, 512 * MIB, 25_000)?;
        let mut targets: Vec<(PathBuf, usize, u64)> = Vec::new();
        for (idx, (path, _, _)) in files.iter().enumerate() {
            if idx.is_multiple_of(64) {
                cancelled(core)?;
                let pct = ((idx as u64) * 30 / files.len().max(1) as u64).min(30);
                let mut job = lock(&core.job);
                job["completed"] = json!(pct);
                job["progress"] = json!(pct);
            }
            let Some(fh) = open_file_for_extents(path) else {
                continue;
            };
            let extents = file_extents_all(fh.0);
            if extents.len() >= SSD_EXTENT_THRESHOLD {
                let clusters: u64 = extents.iter().map(|&(_, _, n)| n as u64).sum();
                if clusters > 0 {
                    targets.push((path.clone(), extents.len(), clusters));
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
        let mut free_hint = 0u64;
        let target_total = targets.len().max(1) as u64;

        for (i, (path, _, _)) in targets.iter().enumerate() {
            cancelled(core)?;
            if bytes_written >= SSD_WRITE_BUDGET_BYTES {
                break;
            }
            let pct = 30 + ((i as u64) * 45 / target_total).min(45);
            {
                let mut job = lock(&core.job);
                job["completed"] = json!(pct);
                job["progress"] = json!(pct);
                job["write_bytes"] = json!(bytes_written);
            }
            let Some(fh) = open_file_for_extents(path) else {
                continue;
            };
            let extents = file_extents_all(fh.0);
            if extents.len() < SSD_EXTENT_THRESHOLD {
                continue;
            }
            let need_clusters: u64 = extents.iter().map(|&(_, _, n)| n as u64).sum();
            let file_bytes = need_clusters.saturating_mul(cluster);
            if need_clusters == 0
                || bytes_written.saturating_add(file_bytes) > SSD_WRITE_BUDGET_BYTES
            {
                continue;
            }
            let Some(dst_lcn) = find_free_run_from(vol.0, need_clusters, free_hint, u64::MAX)
                .or_else(|| find_free_run_from(vol.0, need_clusters, 0, free_hint))
            else {
                continue;
            };
            let before = extents.len() as u64;
            let moved_clusters = move_file_contiguously(core, vol.0, fh.0, &extents, dst_lcn)?;
            if moved_clusters > 0 {
                let after = file_extents_all(fh.0).len() as u64;
                files_consolidated += 1;
                extents_before += before;
                extents_after += after;
                bytes_written =
                    bytes_written.saturating_add(moved_clusters.saturating_mul(cluster));
                free_hint = dst_lcn.saturating_add(need_clusters);
            }
        }
        drop(vol);

        cancelled(core)?;
        phase_bi(
            core,
            "3/3 · SSD ReTrim (defrag /L) uygulanıyor",
            "3/3 · Applying SSD ReTrim (defrag /L)",
        );
        {
            let mut job = lock(&core.job);
            job["completed"] = json!(80);
            job["progress"] = json!(80);
            job["write_bytes"] = json!(bytes_written);
        }
        let retrim_res = process::run(
            &platform::system_executable("defrag.exe"),
            &[format!("{}:", request.letter), "/L".into(), "/V".into()],
            Duration::from_secs(600),
            &core.job_cancel,
        );
        let retrim_ok = match retrim_res {
            Ok(out) => out.code == 0,
            Err(e) if e == process::CANCELLED => return Err(e),
            Err(_) => false,
        };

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
            "scope": if core.is_en() { "SSD Smart Extent Consolidation: only user files with >=50 extents were consolidated (2 GiB write cap) and ReTrim (/L) was applied; no classic defrag was run." } else { "SSD Akıllı Parça Temizliği: Yalnız >=50 parçalı kullanıcı dosyaları (en fazla 2 GiB yazma sınırı) birleştirildi ve ReTrim (/L) uygulandı; klasik defrag yapılmadı." }
        });
        Ok(())
    }

    pub fn run_hdd_outer_optimize(
        core: &Core,
        request: &JobRequest,
        root: &Path,
    ) -> Result<(), String> {
        let vol = open_volume_rw(&request.letter)?;
        let cluster = cluster_bytes(&request.letter);
        lock(&core.job)["total"] = json!(100);
        phase_bi(
            core,
            "1/3 · Sıcak ve parçalanmış HDD dosyaları taranıyor",
            "1/3 · Scanning hot and fragmented HDD files",
        );

        let files = collect_safe_user_files(core, root, 64 * 1024, GIB, 25_000)?;
        // (priority, path, before_extents, first_lcn)
        let mut candidates: Vec<(u32, PathBuf, usize, u64)> = Vec::new();
        for (idx, (path, _, days)) in files.iter().enumerate() {
            if idx.is_multiple_of(64) {
                cancelled(core)?;
                let pct = ((idx as u64) * 30 / files.len().max(1) as u64).min(30);
                let mut job = lock(&core.job);
                job["completed"] = json!(pct);
                job["progress"] = json!(pct);
            }
            let Some(fh) = open_file_for_extents(path) else {
                continue;
            };
            let extents = file_extents_all(fh.0);
            if extents.is_empty() {
                continue;
            }
            let first_lcn = extents[0].1.max(0) as u64;
            let is_fragmented = extents.len() >= 2;
            let is_hot = *days <= 14;
            if !is_fragmented && !is_hot {
                continue;
            }
            let mut priority = 0u32;
            if is_hot {
                priority += 60u32.saturating_sub((*days as u32).saturating_mul(3));
            }
            if is_fragmented {
                priority += (extents.len() as u32).min(40);
            }
            candidates.push((priority, path.clone(), extents.len(), first_lcn));
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.2.cmp(&a.2)));

        phase_bi(
            core,
            "2/3 · Sıcak ve parçalanmış dosyalar en hızlı dış izlere (LCN 0+) yerleştiriliyor",
            "2/3 · Placing hot and fragmented files on the fastest outer tracks (LCN 0+)",
        );
        let mut files_placed_outer = 0u64;
        let mut extents_before = 0u64;
        let mut extents_after = 0u64;
        let mut bytes_moved = 0u64;
        let mut outer_cursor = 0u64;
        let total = candidates.len().max(1) as u64;

        for (i, (_, path, _, _)) in candidates.iter().enumerate() {
            cancelled(core)?;
            if bytes_moved >= HDD_OUTER_MOVE_BUDGET_BYTES {
                break;
            }
            let pct = 30 + ((i as u64) * 65 / total).min(65);
            {
                let mut job = lock(&core.job);
                job["completed"] = json!(pct);
                job["progress"] = json!(pct);
                job["write_bytes"] = json!(bytes_moved);
            }
            let Some(fh) = open_file_for_extents(path) else {
                continue;
            };
            let extents = file_extents_all(fh.0);
            if extents.is_empty() {
                continue;
            }
            let before = extents.len() as u64;
            let current_first_lcn = extents[0].1.max(0) as u64;
            let need_clusters: u64 = extents.iter().map(|&(_, _, n)| n as u64).sum();
            let file_bytes = need_clusters.saturating_mul(cluster);
            if need_clusters == 0
                || bytes_moved.saturating_add(file_bytes) > HDD_OUTER_MOVE_BUDGET_BYTES
            {
                continue;
            }
            // If already contiguous, only move strictly outward (target_lcn < current_first_lcn).
            let limit = if before == 1 {
                current_first_lcn
            } else {
                u64::MAX
            };
            let Some(target_lcn) = find_free_run_from(vol.0, need_clusters, outer_cursor, limit)
            else {
                continue;
            };
            let moved_clusters = move_file_contiguously(core, vol.0, fh.0, &extents, target_lcn)?;
            if moved_clusters > 0 {
                let after = file_extents_all(fh.0).len() as u64;
                files_placed_outer += 1;
                extents_before += before;
                extents_after += after;
                bytes_moved = bytes_moved.saturating_add(moved_clusters.saturating_mul(cluster));
                outer_cursor = target_lcn.saturating_add(need_clusters);
            }
        }
        drop(vol);

        phase_bi(
            core,
            "3/3 · HDD dış-iz yerleşim özeti kaydediliyor",
            "3/3 · Saving the HDD outer-track placement summary",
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
            "scope": if core.is_en() { "HDD Outer-Track Placement: SMART safety guard verified; hot and fragmented files were placed contiguously on the fastest outer ZBR tracks (LCN 0+, up to 4 GiB)." } else { "HDD Dış-İz Hızlı Yerleşim: SMART güvenlik koruması doğrulandı; sıcak ve parçalanmış dosyalar en hızlı dış ZBR izlerine (LCN 0+, en fazla 4 GiB) kesintisiz yerleştirildi." }
        });
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux_tier {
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
            if is_existing_reparse(&dir) || is_forbidden_path(&dir) {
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
                if let Ok(rel) = p.strip_prefix(root) {
                    if has_forbidden_components(rel, None) {
                        continue;
                    }
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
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

    fn rewrite_file_contiguously(path: &Path, meta: &std::fs::Metadata) -> Result<u64, String> {
        let parent = path.parent().ok_or("Üst klasör bulunamadı.")?;
        let tmp = parent.join(format!(
            ".sentinel-extent-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let res = (|| -> Result<u64, String> {
            let mut src = File::open(path).map_err(|e| e.to_string())?;
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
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
            let _ = std::fs::set_permissions(&tmp, meta.permissions());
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
                let after =
                    crate::platform_linux::fiemap_extents(path).map_or(1, |v| v.len()) as u64;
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
        request: &JobRequest,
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
                let after =
                    crate::platform_linux::fiemap_extents(path).map_or(1, |v| v.len()) as u64;
                files_placed_outer += 1;
                extents_before += *ext_cnt as u64;
                extents_after += after;
                bytes_moved = bytes_moved.saturating_add(*sz);
            }
        }

        let fs = disk
            .volumes
            .iter()
            .find(|v| v["letter"] == request.letter)
            .and_then(|v| v["filesystem"].as_str())
            .unwrap_or("")
            .to_owned();
        if !fs.is_empty() {
            let _ = crate::linux_priv::call(crate::linux_priv::HelperOp::FsDefrag {
                path: request.letter.clone(),
                fstype: fs,
            });
        }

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Health;

    fn mock_disk(id: &str, kind: &str, model: &str, volumes: Vec<Value>) -> Disk {
        Disk {
            id: id.into(),
            stable_identity: true,
            device: "/dev/sda".into(),
            device_type: "sat".into(),
            model: model.into(),
            serial: Some("SER123".into()),
            firmware: None,
            kind: kind.into(),
            protocol: Some("ATA".into()),
            metrics: json!({}),
            health: Health {
                percent: Some(98),
                status: "ok".into(),
                method: None,
                explanation: String::new(),
            },
            smart: Vec::new(),
            alerts: Vec::new(),
            capabilities: json!({}),
            interface: None,
            logical_block_size: Some(512),
            physical_block_size: Some(4096),
            rotation_rate: Some(if kind == "HDD" { 7200 } else { 0 }),
            nvme_eui64: Vec::new(),
            nvme_nguid: Vec::new(),
            wwn: None,
            source_time: None,
            os_disk_number: Some(0),
            os_serial: Some("SER123".into()),
            os_model: Some(model.into()),
            volumes,
            bus_link: Value::Null,
            optimization: Value::Null,
            read_incomplete: false,
            read_warning: None,
        }
    }

    #[test]
    fn forbidden_paths_are_strictly_rejected() {
        let forbidden = [
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\Program Files\\App\\app.exe",
            "C:\\Program Files (x86)\\Tool\\tool.bin",
            "C:\\ProgramData\\Cache\\big.dat",
            "C:\\Users\\ali\\AppData\\Local\\cache.bin",
            "C:\\$Recycle.Bin\\S-1-5\\file.mkv",
            "C:\\System Volume Information\\snap.bin",
            "C:\\Recovery\\WindowsRE\\winre.wim",
            "C:\\PerfLogs\\trace.etl",
            "C:\\MSOCache\\pkg.cab",
            "C:\\Config.Msi\\a.rbf",
            "D:\\SSD-Sentinel-Arsiv\\C\\Videos\\movie.mkv",
            "C:\\.ssd-sentinel-quarantine\\q.bin",
            "C:\\pagefile.sys",
            "C:\\hiberfil.sys",
            "C:\\swapfile.sys",
            "C:\\Users\\ali\\..\\Windows\\foo.bin",
            "C:\\",
            "C:\\Users",
        ];
        for p in forbidden {
            assert!(
                is_forbidden_path(Path::new(p)),
                "Expected forbidden path to be rejected: {p}"
            );
            assert!(
                score_tier_candidate(Path::new(p), false, 200 * MIB, 120, true).is_none(),
                "score_tier_candidate must return None for forbidden path: {p}"
            );
        }
        // Moving an entire user profile directory is also rejected.
        assert!(
            score_tier_candidate(Path::new("C:\\Users\\ali"), true, 2 * GIB, 120, true).is_none()
        );
    }

    #[test]
    fn cold_and_hot_scoring_ranks_media_code_and_games_accurately() {
        let cold_movie = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Videos\\tatil-4k.mkv"),
            false,
            4 * GIB,
            100,
            true,
        )
        .unwrap();
        assert!(
            cold_movie.cold_score >= 90,
            "cold_movie={}",
            cold_movie.cold_score
        );
        assert_eq!(cold_movie.category, "video");
        assert_eq!(cold_movie.recommended_direction, "to_hdd");

        let cold_iso = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Downloads\\ubuntu.iso"),
            false,
            2 * GIB,
            60,
            true,
        )
        .unwrap();
        assert!(cold_iso.cold_score >= 85);
        assert_eq!(cold_iso.category, "iso");

        let cold_installer = score_tier_candidate(
            Path::new("C:\\Users\\ali\\Downloads\\setup.exe"),
            false,
            300 * MIB,
            45,
            true,
        )
        .unwrap();
        assert!(cold_installer.cold_score >= 65);
        assert_eq!(cold_installer.category, "installer");

        let active_code = score_tier_candidate(
            Path::new("C:\\Projeler\\app\\src\\main.rs"),
            false,
            80 * MIB,
            20,
            true,
        )
        .unwrap();
        assert!(
            active_code.cold_score <= 15,
            "active_code cold_score should be low, got {}",
            active_code.cold_score
        );

        let active_db = score_tier_candidate(
            Path::new("C:\\Data\\app.sqlite3"),
            false,
            200 * MIB,
            10,
            true,
        )
        .unwrap();
        assert!(
            active_db.cold_score <= 15,
            "active_db cold_score should be low, got {}",
            active_db.cold_score
        );

        let hot_game = score_tier_candidate(
            Path::new("D:\\Games\\Cyberpunk2077"),
            true,
            12 * GIB,
            2,
            false,
        )
        .unwrap();
        assert!(hot_game.hot_score >= 85, "hot_game={}", hot_game.hot_score);
        assert_eq!(hot_game.category, "game");
        assert_eq!(hot_game.recommended_direction, "to_ssd");

        let stale_game =
            score_tier_candidate(Path::new("D:\\Games\\OldGame"), true, 12 * GIB, 90, false)
                .unwrap();
        assert!(stale_game.hot_score <= 35);
    }

    #[test]
    fn analyze_volume_root_detects_companion_slc_pressure_and_ranks_candidates() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\Videos")).unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\Downloads")).unwrap();
        std::fs::create_dir_all(root.path().join("Windows\\System32")).unwrap();
        std::fs::create_dir_all(root.path().join("Users\\demo\\AppData\\Local")).unwrap();

        std::fs::write(
            root.path().join("Users\\demo\\Videos\\old_film.mkv"),
            vec![0xABu8; 256 * 1024],
        )
        .unwrap();
        std::fs::write(
            root.path().join("Users\\demo\\Downloads\\archive.zip"),
            vec![0xCDu8; 128 * 1024],
        )
        .unwrap();
        // Forbidden files must never appear in candidates!
        std::fs::write(
            root.path().join("Windows\\System32\\kernel.bin"),
            vec![0xEEu8; 512 * 1024],
        )
        .unwrap();
        std::fs::write(
            root.path().join("Users\\demo\\AppData\\Local\\secret.mkv"),
            vec![0xEEu8; 512 * 1024],
        )
        .unwrap();

        let ssd = mock_disk(
            "ssd-1",
            "NVMe SSD",
            "Samsung 980 PRO",
            vec![json!({
                "letter": "C",
                "filesystem": "NTFS",
                "size_bytes": 500 * GIB,
                "free_bytes": 80 * GIB // 84% full -> high SLC pressure
            })],
        );
        let hdd = mock_disk(
            "hdd-1",
            "HDD",
            "Seagate Barracuda 2TB",
            vec![json!({
                "letter": "D",
                "filesystem": "NTFS",
                "size_bytes": 2000 * GIB,
                "free_bytes": 1200 * GIB
            })],
        );
        let disks = vec![ssd.clone(), hdd.clone()];

        let analysis = analyze_volume_root(root.path(), &disks, &ssd, "C", &[], 64 * 1024).unwrap();
        assert_eq!(analysis["is_ssd"], true);
        assert_eq!(analysis["slc_pressure"], "high");
        assert!(analysis["fill_percent"].as_f64().unwrap() > 75.0);
        assert_eq!(analysis["companion_role"], "hdd_archive");
        assert_eq!(analysis["companion"]["letter"], "D");

        let candidates = analysis["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 2);
        for c in candidates {
            let rel = Path::new(c["path"].as_str().unwrap())
                .strip_prefix(root.path())
                .unwrap()
                .to_string_lossy();
            assert!(
                !rel.contains("Windows"),
                "Forbidden Windows path leaked: {rel}"
            );
            assert!(
                !rel.contains("AppData"),
                "Forbidden AppData path leaked: {rel}"
            );
            assert!(!rel.contains("kernel.bin"));
            assert!(!rel.contains("secret.mkv"));
        }
        assert_eq!(candidates[0]["name"], "old_film.mkv");
        assert_eq!(candidates[0]["recommended_direction"], "to_hdd");
        assert_eq!(
            analysis["total_reclaimable_bytes"].as_u64().unwrap(),
            (256 + 128) * 1024
        );

        // When no HDD is attached, companion must be null honestly.
        let solo = analyze_volume_root(
            root.path(),
            std::slice::from_ref(&ssd),
            &ssd,
            "C",
            &[],
            64 * 1024,
        )
        .unwrap();
        assert!(solo["companion"].is_null());
        assert!(solo["companion_role"].is_null());

        // For HDD with >= 20 GiB free SSD, companion is ssd_boost.
        let hdd_replay = analyze_volume_replay(&disks, &hdd, "D", &[]);
        assert_eq!(hdd_replay["replay"], true);
        assert_eq!(hdd_replay["companion_role"], "ssd_boost");
        assert_eq!(hdd_replay["companion"]["letter"], "C");
    }

    #[test]
    fn standalone_file_relocate_and_rollback_sha256_roundtrip() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let file_path = src_dir.path().join("movie_sample.mkv");
        let payload: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&file_path, &payload).unwrap();

        let rec = relocate_item_into_dir(&file_path, dst_dir.path(), "to_hdd", false, 0).unwrap();
        assert_eq!(rec["is_dir"], false);
        assert_eq!(rec["junction_created"], false);
        assert_eq!(rec["size_bytes"], payload.len() as u64);
        assert_eq!(rec["file_count"], 1);
        assert!(!file_path.exists());
        let moved_path = PathBuf::from(rec["target_path"].as_str().unwrap());
        assert_eq!(std::fs::read(&moved_path).unwrap(), payload);

        let rb = rollback_move(&rec).unwrap();
        assert_eq!(rb["rolled_back"], true);
        assert!(!moved_path.exists());
        assert_eq!(std::fs::read(&file_path).unwrap(), payload);
    }

    #[test]
    fn directory_relocate_with_ntfs_junction_and_safe_rollback_roundtrip() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let folder = src_parent.path().join("MyVideos");
        let sub = folder.join("2025");
        std::fs::create_dir_all(&sub).unwrap();
        let f1 = folder.join("clip1.mp4");
        let f2 = sub.join("clip2.mkv");
        let data1 = b"SSD Sentinel v1.8.0 verified video payload alpha".to_vec();
        let data2 = vec![0x42u8; 65_536];
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let rec = relocate_item_into_dir(&folder, dst_parent.path(), "to_hdd", true, 0).unwrap();
        assert_eq!(rec["is_dir"], true);
        assert_eq!(rec["junction_created"], true);
        assert_eq!(rec["file_count"], 2);
        assert_eq!(rec["size_bytes"], (data1.len() + data2.len()) as u64);

        // Source path is now a transparent NTFS Junction (or symlink) resolving to target!
        assert!(is_existing_reparse(&folder));
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);

        let target_folder = PathBuf::from(rec["target_path"].as_str().unwrap());
        assert!(target_folder.is_dir());
        assert!(!is_existing_reparse(&target_folder));
        assert_eq!(
            std::fs::read(target_folder.join("clip1.mp4")).unwrap(),
            data1
        );

        // Reject relocating an already-junctioned folder a second time.
        assert!(relocate_item_into_dir(&folder, dst_parent.path(), "to_hdd", true, 0).is_err());

        // 1-Click Rollback removes ONLY the junction, restores real folder + files with SHA-256!
        let rb = rollback_move(&rec).unwrap();
        assert_eq!(rb["rolled_back"], true);
        assert!(!target_folder.exists());
        assert!(folder.is_dir());
        assert!(!is_existing_reparse(&folder));
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    #[test]
    fn relocate_rejects_forbidden_folder_inside_sandbox() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let win_dir = src_parent.path().join("Windows");
        std::fs::create_dir_all(&win_dir).unwrap();
        std::fs::write(win_dir.join("test.bin"), b"nope").unwrap();

        assert!(relocate_item_into_dir(&win_dir, dst_parent.path(), "to_hdd", true, 0).is_err());
        assert!(win_dir.join("test.bin").exists());
    }

    #[test]
    fn relocate_rejects_insufficient_reserve_and_invalid_inputs_without_touching_source() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let sample = src_parent.path().join("keep_me.mkv");
        std::fs::write(&sample, b"precious-data").unwrap();

        #[cfg(windows)]
        {
            assert!(relocate_item_into_dir(
                &sample,
                dst_parent.path(),
                "to_hdd",
                false,
                u64::MAX / 2,
            )
            .is_err());
            assert_eq!(std::fs::read(&sample).unwrap(), b"precious-data");
        }

        assert!(relocate_item(Path::new("C:\\Windows\\notepad.exe"), "D", "to_hdd").is_err());
        assert!(relocate_item(&sample, "c", "to_hdd").is_err());
        assert!(relocate_item(&sample, "C", "invalid").is_err());
        assert_eq!(std::fs::read(&sample).unwrap(), b"precious-data");
    }

    #[test]
    fn smart_tier_job_guards_disk_type_and_failing_hdd_smart() {
        use crate::core::Config;
        use crate::model::SmartRow;

        let tmp = tempfile::tempdir().unwrap();
        let core = Core::new(Config {
            smartctl: "missing.exe".into(),
            data_dir: tmp.path().into(),
            snapshot_dir: None,
        })
        .unwrap();

        let ssd = mock_disk("ssd-1", "NVMe SSD", "Samsung", vec![]);
        let mut failing_hdd = mock_disk("hdd-bad", "HDD", "OldHDD", vec![]);
        failing_hdd.smart.push(SmartRow {
            id: "197".into(),
            name: "Bekleyen sektör".into(),
            original: "Current_Pending_Sector".into(),
            raw: "2".into(),
            value: Some(100.0),
            worst: Some(100.0),
            threshold: Some(0.0),
            description: String::new(),
            level: "warning".into(),
        });

        let ssd_on_hdd = JobRequest {
            kind: "smart_tier".into(),
            disk_id: failing_hdd.id.clone(),
            letter: "D".into(),
            confirmation: String::new(),
            options: json!({"mode": "ssd_extent_optimize"}),
        };
        assert!(run_smart_tier_job(&core, &ssd_on_hdd, &failing_hdd, tmp.path()).is_err());

        let hdd_on_ssd = JobRequest {
            kind: "smart_tier".into(),
            disk_id: ssd.id.clone(),
            letter: "C".into(),
            confirmation: String::new(),
            options: json!({"mode": "hdd_outer_optimize"}),
        };
        assert!(run_smart_tier_job(&core, &hdd_on_ssd, &ssd, tmp.path()).is_err());

        let bad_hdd_req = JobRequest {
            kind: "smart_tier".into(),
            disk_id: failing_hdd.id.clone(),
            letter: "D".into(),
            confirmation: String::new(),
            options: json!({"mode": "hdd_outer_optimize"}),
        };
        let err = run_smart_tier_job(&core, &bad_hdd_req, &failing_hdd, tmp.path()).unwrap_err();
        assert!(
            err.contains("#197"),
            "Expected SMART #197 guard, got: {err}"
        );
    }

    #[test]
    fn relocate_with_progress_streams_updates_and_honors_cancellation_cleanly() {
        let src_parent = tempfile::tempdir().unwrap();
        #[cfg_attr(not(windows), allow(unused_variables))]
        let dst_parent = tempfile::tempdir().unwrap();
        let folder = src_parent.path().join("BigFolder");
        std::fs::create_dir_all(&folder).unwrap();
        let buf_a = vec![0x11u8; 2 * 1024 * 1024];
        let buf_b = vec![0x22u8; 2 * 1024 * 1024];
        let buf_c = vec![0x33u8; 2 * 1024 * 1024];
        std::fs::write(folder.join("a.bin"), &buf_a).unwrap();
        std::fs::write(folder.join("b.bin"), &buf_b).unwrap();
        std::fs::write(folder.join("c.bin"), &buf_c).unwrap();

        let cancel = AtomicBool::new(false);
        let mut updates: Vec<(u64, u64)> = Vec::new();
        let rec = relocate_item_into_dir_with_cancel(
            &folder,
            dst_parent.path(),
            "to_hdd",
            true,
            0,
            &cancel,
            &mut |done, total, _, _, _| {
                updates.push((done, total));
            },
        )
        .unwrap();
        assert!(updates.len() >= 3, "Expected streamed progress updates");
        assert!(updates.windows(2).all(|w| w[0].0 <= w[1].0));
        assert_eq!(updates.last().unwrap().0, updates.last().unwrap().1);

        rollback_move(&rec).unwrap();
        assert!(folder.is_dir());
        assert!(!is_existing_reparse(&folder));

        let mut saw_progress = false;
        let err = relocate_item_into_dir_with_cancel(
            &folder,
            dst_parent.path(),
            "to_hdd",
            true,
            0,
            &cancel,
            &mut |_, _, _, _, _| {
                saw_progress = true;
                cancel.store(true, Ordering::SeqCst);
            },
        )
        .unwrap_err();
        assert_eq!(err, process::CANCELLED);
        assert!(saw_progress);
        assert!(!dst_parent.path().join("BigFolder").exists());
        assert_eq!(std::fs::read(folder.join("a.bin")).unwrap(), buf_a);
        assert_eq!(std::fs::read(folder.join("b.bin")).unwrap(), buf_b);
        assert_eq!(std::fs::read(folder.join("c.bin")).unwrap(), buf_c);
    }

    #[test]
    fn analyze_volume_root_deduplicates_hardlinked_candidate_sizes() {
        let root = tempfile::tempdir().unwrap();
        let downloads = root.path().join("Users").join("demo").join("Downloads");
        let pack = downloads.join("ArchivePack");
        std::fs::create_dir_all(&pack).unwrap();

        let p1 = pack.join("blob_1.iso");
        let p2 = pack.join("blob_2.iso");
        std::fs::write(&p1, vec![0x5Au8; 64 * 1024]).unwrap();
        std::fs::hard_link(&p1, &p2).unwrap();

        let disk = Disk {
            id: "ssd-cow-test".into(),
            stable_identity: true,
            device: "/dev/nvme0n1".into(),
            device_type: "nvme".into(),
            model: "Demo NVMe".into(),
            serial: Some("SN-COW-1".into()),
            firmware: None,
            kind: "NVMe SSD".into(),
            protocol: Some("NVMe".into()),
            metrics: json!({}),
            health: crate::model::Health {
                percent: Some(95),
                status: "ok".into(),
                method: None,
                explanation: "ok".into(),
            },
            smart: Vec::new(),
            alerts: Vec::new(),
            capabilities: json!({}),
            interface: None,
            logical_block_size: None,
            physical_block_size: None,
            rotation_rate: Some(0),
            nvme_eui64: Vec::new(),
            nvme_nguid: Vec::new(),
            wwn: None,
            source_time: None,
            os_disk_number: None,
            os_serial: None,
            os_model: None,
            volumes: vec![json!({
                "letter": "/",
                "filesystem": "btrfs",
                "size_bytes": 500_000_000_000_u64,
                "free_bytes": 100_000_000_000_u64
            })],
            bus_link: Value::Null,
            optimization: Value::Null,
            read_incomplete: false,
            read_warning: None,
        };

        let res = analyze_volume_root(
            root.path(),
            std::slice::from_ref(&disk),
            &disk,
            "/",
            &[],
            1024,
        )
        .unwrap();
        let cands = res["candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0]["size_bytes"], 64 * 1024);
        assert_eq!(cands[0]["apparent_size_bytes"], 128 * 1024);
        assert_eq!(cands[0]["reclaimable_bytes"], 64 * 1024);
        assert_eq!(cands[0]["hardlinked_files"], 2);
        assert_eq!(res["total_reclaimable_bytes"], 64 * 1024);
    }
}
