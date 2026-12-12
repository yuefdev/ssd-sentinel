use super::*;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetVolumeInformationW, RemoveDirectoryW,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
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
    let ok =
        unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free_avail, &mut total, &mut total_free) };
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
    let ok = unsafe { GetDiskFreeSpaceW(root_w.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) };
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
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if has_forbidden_components(rel, Some(meta.is_dir()))
                && !(meta.is_dir() && firewall::is_traversal_only_container(rel))
            {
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
        if need_clusters == 0 || bytes_written.saturating_add(file_bytes) > SSD_WRITE_BUDGET_BYTES {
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
            bytes_written = bytes_written.saturating_add(moved_clusters.saturating_mul(cluster));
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
        let Some(target_lcn) = find_free_run_from(vol.0, need_clusters, outer_cursor, limit) else {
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
