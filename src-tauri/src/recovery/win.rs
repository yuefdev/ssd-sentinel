use super::*;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceW, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_FLAG_NO_BUFFERING,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const GENERIC_READ: u32 = 0x8000_0000;
const FSCTL_GET_VOLUME_BITMAP: u32 = 0x0009_006F;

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

struct PageBuf {
    ptr: *mut u8,
    len: usize,
}
impl PageBuf {
    fn alloc(len: usize) -> Result<Self, String> {
        let ptr = unsafe { VirtualAlloc(null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) }
            as *mut u8;
        if ptr.is_null() {
            return Err("Doğrudan disk okuma tamponu ayrılamadı.".into());
        }
        Ok(Self { ptr, len })
    }
    fn as_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}
impl Drop for PageBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                VirtualFree(self.ptr.cast(), 0, MEM_RELEASE);
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn open_vol(letter: &str) -> Result<WinHandle, String> {
    let w = wide(&format!("\\\\.\\{letter}:"));
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING,
            null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Bölüm ham erişimle açılamadı: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(WinHandle(h))
}

fn read_at(h: HANDLE, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
    let mut pos = 0i64;
    if unsafe { SetFilePointerEx(h, offset as i64, &mut pos, FILE_BEGIN) } == 0 {
        return Err(format!(
            "Konumlanamadı: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut got = 0u32;
    if unsafe {
        ReadFile(
            h,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut got,
            null_mut(),
        )
    } == 0
    {
        return Err(format!("Okuma hatası: {}", std::io::Error::last_os_error()));
    }
    Ok(got as usize)
}

fn read_runs_into_vec(
    vh: HANDLE,
    runs: &[(i64, u64)],
    cluster_bytes: u64,
    max_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_bytes.min(256 * 1024));
    let chunk_cap = (512 * 1024usize)
        .min(max_bytes.div_ceil(4096) * 4096)
        .max(4096);
    let Ok(mut pbuf) = PageBuf::alloc(chunk_cap) else {
        return out;
    };
    let mut remaining = max_bytes;
    for &(lcn, cnt) in runs {
        if remaining == 0 {
            break;
        }
        if lcn < 0 || cnt == 0 {
            continue;
        }
        let mut run_rem = (cnt.saturating_mul(cluster_bytes) as usize).min(remaining);
        let Some(mut run_off) = (lcn as u64).checked_mul(cluster_bytes) else {
            continue;
        };
        while run_rem > 0 {
            let aligned_off = (run_off / 4096) * 4096;
            let skip = (run_off - aligned_off) as usize;
            let want = run_rem.min(chunk_cap.saturating_sub(skip));
            if want == 0 {
                break;
            }
            let aligned = (want + skip).div_ceil(4096) * 4096;
            let Ok(got) = read_at(vh, aligned_off, &mut pbuf.as_mut()[..aligned]) else {
                return out;
            };
            if got <= skip {
                return out;
            }
            let take = (got - skip).min(want);
            if take == 0 {
                return out;
            }
            out.extend_from_slice(&pbuf.as_mut()[skip..skip + take]);
            run_off += take as u64;
            run_rem -= take;
            remaining -= take;
        }
    }
    out
}

pub fn read_raw_bytes_from_volume(
    letter: char,
    item: &Value,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let vh = open_vol(&letter.to_string())?;
    let reported = item["size_bytes"]
        .as_u64()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    if reported == 0 {
        return Ok(Vec::new());
    }
    let chunk_cap = 1024 * 1024usize;
    let mut buf = PageBuf::alloc(chunk_cap)?;
    let mut out = Vec::with_capacity(reported);

    if item["source"] == "carved" {
        let offset = item["locator"]["offset_bytes"]
            .as_u64()
            .ok_or("Kazınmış veri ofseti eksik.")?;
        let mut cur_off = offset;
        let mut remaining = reported;
        while remaining > 0 {
            let aligned_off = (cur_off / 4096) * 4096;
            let skip = (cur_off - aligned_off) as usize;
            let want = remaining.min(chunk_cap - skip);
            let aligned_len = (want + skip).div_ceil(4096) * 4096;
            let got = read_at(vh.0, aligned_off, &mut buf.as_mut()[..aligned_len])?;
            if got <= skip {
                break;
            }
            let take = (got - skip).min(want);
            if take == 0 {
                break;
            }
            out.extend_from_slice(&buf.as_mut()[skip..skip + take]);
            cur_off += take as u64;
            remaining -= take;
        }
    } else {
        let cluster_bytes = item["locator"]["cluster_bytes"]
            .as_u64()
            .unwrap_or(4096)
            .max(512);
        let runs_json = item["locator"]["runs"]
            .as_array()
            .ok_or("MFT küme haritası eksik.")?;
        let runs: Vec<(i64, u64)> = runs_json
            .iter()
            .filter_map(|r| {
                let arr = r.as_array()?;
                Some((arr.first()?.as_i64()?, arr.get(1)?.as_u64()?))
            })
            .collect();
        out = read_runs_into_vec(vh.0, &runs, cluster_bytes, reported);
    }
    Ok(out)
}

fn query_full_volume_bitmap(vh: HANDLE) -> Option<Vec<u8>> {
    let mut bits = Vec::new();
    let mut chunk = vec![0u8; 16 + 1024 * 1024];
    let mut start_lcn = 0i64;
    let max_bytes = 64 * 1024 * 1024usize;
    loop {
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                vh,
                FSCTL_GET_VOLUME_BITMAP,
                (&start_lcn as *const i64).cast(),
                8,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut ret,
                null_mut(),
            )
        };
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        let hdr_sz = 16usize;
        if (ok == 0 && err != ERROR_MORE_DATA) || (ret as usize) <= hdr_sz {
            break;
        }
        let copied = (ret as usize).min(chunk.len()) - hdr_sz;
        if copied == 0 {
            break;
        }
        bits.extend_from_slice(&chunk[hdr_sz..hdr_sz + copied]);
        if ok != 0 || bits.len() >= max_bytes {
            break;
        }
        start_lcn = bits.len() as i64 * 8;
    }
    if bits.is_empty() {
        None
    } else {
        Some(bits)
    }
}

fn cluster_is_free(bitmap: Option<&[u8]>, lcn: i64) -> bool {
    let Some(bits) = bitmap else {
        return true;
    };
    if lcn < 0 {
        return false;
    }
    let idx = lcn as usize;
    let byte_i = idx / 8;
    if byte_i >= bits.len() {
        // If the bitmap hit our 64 MiB cap (>2 TiB volume), don't falsely treat tail clusters as allocated.
        return bits.len() >= 64 * 1024 * 1024;
    }
    (bits[byte_i] >> (idx % 8)) & 1 == 0
}

fn window_has_free_clusters(bitmap: Option<&[u8]>, start_lcn: i64, count: u64) -> bool {
    let Some(bits) = bitmap else {
        return true;
    };
    if start_lcn < 0 {
        return false;
    }
    let start_byte = (start_lcn as usize) / 8;
    if start_byte >= bits.len() {
        return bits.len() >= 64 * 1024 * 1024;
    }
    let end_byte = ((start_lcn as usize)
        .saturating_add(count as usize)
        .div_ceil(8))
    .min(bits.len());
    bits[start_byte..end_byte].iter().any(|&b| b != 0xFF)
}

fn probe_pe_rsrc_at_volume_offset(
    vh: HANDLE,
    base_vol_off: u64,
    rsrc_off: u64,
    rsrc_sz: u64,
    info: &mut PeIntelligence,
) {
    if rsrc_off >= MAX_RESTORE_BYTES {
        return;
    }
    let target = base_vol_off.saturating_add(rsrc_off);
    let aligned = (target / 4096) * 4096;
    let skip = (target - aligned) as usize;
    let read_len = ((rsrc_sz as usize).clamp(4096, 128 * 1024) + skip).div_ceil(4096) * 4096;
    let Ok(mut pbuf) = PageBuf::alloc(read_len.min(256 * 1024)) else {
        return;
    };
    if let Ok(got) = read_at(vh, aligned, pbuf.as_mut()) {
        if got > skip {
            extract_pe_metadata(&pbuf.as_mut()[skip..got], info);
        }
    }
}

fn probe_carved_media_window(vh: HANDLE, abs_off: u64, max_len: usize) -> Option<Vec<u8>> {
    let aligned_off = (abs_off / 4096) * 4096;
    let skip = (abs_off - aligned_off) as usize;
    let aligned_len = (max_len + skip).div_ceil(4096) * 4096;
    let mut pbuf = PageBuf::alloc(aligned_len).ok()?;
    let got = read_at(vh, aligned_off, pbuf.as_mut()).ok()?;
    if got <= skip {
        return None;
    }
    let end = (skip + max_len).min(got);
    Some(pbuf.as_mut()[skip..end].to_vec())
}

pub type MftScanResult = (Vec<RecoveredItem>, u64, HashMap<u64, (u64, String)>);

pub fn scan_ntfs_mft(
    core: &Core,
    letter: &str,
    apps_only: bool,
    dev_only: bool,
    is_ssd: bool,
    max_records: usize,
) -> Result<MftScanResult, String> {
    let vh = open_vol(letter)?;
    let mut bpb = PageBuf::alloc(4096)?;
    read_at(vh.0, 0, bpb.as_mut())?;
    let slice = &bpb.as_mut()[..512];
    if &slice[3..11] != b"NTFS    " {
        return Err("Bölüm geçerli bir NTFS başlığı taşımıyor.".into());
    }
    let bps = u64::from(u16::from_le_bytes([slice[11], slice[12]])).max(512);
    let raw_spc = slice[13];
    let spc = if raw_spc > 128 {
        let shift = (256u32 - u32::from(raw_spc)).min(20);
        1u64 << shift
    } else {
        u64::from(raw_spc).max(1)
    };
    let cluster_bytes = bps.saturating_mul(spc);
    let mft_lcn = u64::from_le_bytes(slice[48..56].try_into().map_err(|_| "BPB hatası")?);
    let mft_start_byte = mft_lcn.saturating_mul(cluster_bytes);

    let mut rec0 = PageBuf::alloc(4096)?;
    let mft_runs = match read_at(vh.0, mft_start_byte, rec0.as_mut()) {
        Ok(n) if n >= 1024 => extract_mft_runs(&rec0.as_mut()[..1024], cluster_bytes)
            .unwrap_or_else(|| {
                vec![(
                    mft_lcn as i64,
                    (max_records as u64 * 1024).div_ceil(cluster_bytes),
                )]
            }),
        _ => vec![(
            mft_lcn as i64,
            (max_records as u64 * 1024).div_ceil(cluster_bytes),
        )],
    };

    let bitmap = query_full_volume_bitmap(vh.0);
    let chunk_bytes = 1024 * 1024usize;
    let mut buf = PageBuf::alloc(chunk_bytes)?;
    let mut dirs: HashMap<u64, (u64, String)> = HashMap::new();
    let mut raw_deleted: Vec<ParsedMftDeleted> = Vec::new();
    let mut scanned = 0u64;
    let mut total_read = 0u64;
    let mut last_ui = Instant::now();

    'extents: for (lcn, cluster_cnt) in mft_runs {
        if lcn < 0 || cluster_cnt == 0 {
            continue;
        }
        let run_bytes = cluster_cnt.saturating_mul(cluster_bytes);
        let mut off_in_run = 0u64;
        while off_in_run < run_bytes && (scanned as usize) < max_records {
            if cancelled(core).is_err() {
                break 'extents;
            }
            let rem = (run_bytes - off_in_run) as usize;
            let wanted = rem.min(chunk_bytes);
            let aligned_wanted = wanted.div_ceil(4096) * 4096;
            let disk_off = (lcn as u64) * cluster_bytes + off_in_run;
            let Ok(got) = read_at(vh.0, disk_off, &mut buf.as_mut()[..aligned_wanted]) else {
                break;
            };
            let valid = got.min(wanted);
            if valid < 1024 {
                break;
            }
            total_read = total_read.saturating_add(valid as u64);
            let recs = valid / 1024;
            for r in 0..recs {
                let rec_idx = scanned + r as u64;
                let rec = &buf.as_mut()[r * 1024..(r + 1) * 1024];
                if let Some(entry) = parse_mft_entry(rec, rec_idx, cluster_bytes) {
                    match entry {
                        MftEntry::Directory {
                            record_index,
                            parent_record,
                            name,
                        } => {
                            if dirs.len() < MAX_MFT_DIRS {
                                dirs.insert(record_index, (parent_record, name));
                            }
                        }
                        MftEntry::DeletedFile(f) => {
                            if raw_deleted.len() < MAX_MFT_COLLECT * 3 {
                                raw_deleted.push(f);
                            }
                        }
                    }
                }
            }
            scanned += recs as u64;
            off_in_run += valid as u64;
            if last_ui.elapsed().as_millis() >= 200 {
                last_ui = Instant::now();
                let mut job = lock(&core.job);
                job["read_bytes"] = json!(total_read);
                job["progress"] = json!(15 + ((scanned * 25) / max_records.max(1) as u64).min(25));
                job["phase"] = json!(if core.is_en() {
                    format!(
                        "2/5 · Scanning $MFT ({} records · {} deleted candidates)",
                        scanned,
                        raw_deleted.len()
                    )
                } else {
                    format!(
                        "2/5 · $MFT taranıyor ({} kayıt · {} silinen aday)",
                        scanned,
                        raw_deleted.len()
                    )
                });
            }
        }
    }

    let mut candidates: Vec<MftCandidate> = raw_deleted
        .into_iter()
        .filter_map(|parsed| {
            let full_path = reconstruct_mft_path(letter, parsed.parent_record, &parsed.name, &dirs);
            let ext = extension_of(&parsed.name);
            if is_junk_noise_path(&full_path, &ext) {
                return None;
            }
            if apps_only && !matches!(ext.as_str(), "exe" | "msi" | "msix") {
                return None;
            }
            if dev_only && !is_dev_project_file(&full_path, &ext) {
                return None;
            }
            let priority =
                candidate_priority(&parsed.name, &full_path, &ext, parsed.real_size, dev_only);
            Some(MftCandidate {
                parsed,
                full_path,
                priority,
            })
        })
        .collect();

    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.parsed.deleted_at.cmp(&a.parsed.deleted_at))
    });
    limit_mft_candidates(&mut candidates, !apps_only && !dev_only);

    let mut probe = PageBuf::alloc(64 * 1024)?;
    let mut out = Vec::with_capacity(candidates.len());
    let mut media_probes = 0usize;
    for cand in candidates {
        if cancelled(core).is_err() {
            break;
        }
        let parsed = cand.parsed;
        let ext = extension_of(&parsed.name);
        let (src_kind, sample_slice, locator, is_free, intact_pct, mut pe) =
            if let Some(res_bytes) = &parsed.resident_bytes {
                (
                    "mft_resident",
                    res_bytes.clone(),
                    json!({"resident_hex": encode_hex(res_bytes)}),
                    true,
                    100u32,
                    analyze_pe_binary(res_bytes),
                )
            } else if let Some((lcn0, _)) = parsed.runs.first().copied() {
                let mut checked = 0u64;
                let mut free_c = 0u64;
                for &(rlcn, rcnt) in &parsed.runs {
                    for off in 0..rcnt.min(64) {
                        if checked >= 64 {
                            break;
                        }
                        checked += 1;
                        if cluster_is_free(bitmap.as_deref(), rlcn + off as i64) {
                            free_c += 1;
                        }
                    }
                    if checked >= 64 {
                        break;
                    }
                }
                let ratio = (free_c * 100)
                    .checked_div(checked)
                    .map_or(100, |r| r as u32);
                let free_ok = ratio >= 75;
                let first_vol_off = (lcn0 as u64) * cluster_bytes;
                let got_probe = read_at(vh.0, first_vol_off, probe.as_mut()).unwrap_or(0);
                total_read = total_read.saturating_add(got_probe as u64);
                let mut pe_info = analyze_pe_binary(&probe.as_mut()[..got_probe]);
                if let Some(ref mut p_info) = pe_info {
                    if let Some((rsrc_off, rsrc_sz)) = p_info.rsrc_offset {
                        if rsrc_off >= got_probe as u64 {
                            probe_pe_rsrc_at_volume_offset(
                                vh.0,
                                first_vol_off,
                                rsrc_off,
                                rsrc_sz,
                                p_info,
                            );
                        }
                    }
                }
                (
                    "mft_nonresident",
                    probe.as_mut()[..got_probe.min(8192)].to_vec(),
                    json!({"cluster_bytes": cluster_bytes, "runs": parsed.runs}),
                    free_ok,
                    ratio,
                    pe_info,
                )
            } else {
                continue;
            };

        let (_, mut conf, trim_zeroed, mut ai_summary) =
            classify_buffer_ai(&sample_slice, &ext, src_kind, is_free, is_ssd);
        if src_kind == "mft_nonresident" && intact_pct < 75 && !trim_zeroed {
            conf = conf.min(40 + intact_pct / 3);
            ai_summary = format!(
                "Küme bütünlüğü %{intact_pct}; dosyanın bir bölümü yeni verilerle çakışmış olabilir."
            );
        }
        let (refined_cat, mut sub_type) =
            category_for_file(&ext, &cand.full_path, &sample_slice, pe.as_ref());
        let cat = refined_cat.to_owned();
        if let Some(ref prod) = pe.as_ref().and_then(|p| p.product_name.clone()) {
            ai_summary = format!("{sub_type} · Ürün: {prod}. {ai_summary}");
        }

        // Media inspect for MFT-recovered photos & videos
        let (media_status, openable, repair_note) = if trim_zeroed {
            if media_repair::is_supported_media_ext(&ext) {
                (
                    Some("unrecoverable".into()),
                    false,
                    Some("Sektörler SSD TRIM tarafından sıfırlandı; açılamaz.".into()),
                )
            } else {
                (None, false, None)
            }
        } else if media_repair::is_supported_media_ext(&ext) {
            let media_buf = if src_kind == "mft_nonresident"
                && parsed.real_size > sample_slice.len() as u64
                && media_probes < 120
            {
                media_probes += 1;
                let cap = (parsed.real_size as usize).min(2 * 1024 * 1024);
                read_runs_into_vec(vh.0, &parsed.runs, cluster_bytes, cap)
            } else {
                sample_slice.clone()
            };
            let (st, op, note, dims) =
                inspect_media_bytes(&ext, &media_buf, parsed.real_size, false);
            if let Some((w, h)) = dims {
                if !sub_type.contains('×') {
                    sub_type = format!("{sub_type} ({w}×{h})");
                }
            }
            if !op {
                conf = conf.min(10);
            }
            if let Some(ref n) = note {
                ai_summary = format!("{n} {ai_summary}");
            }
            (st, op, note)
        } else {
            (None, true, None)
        };

        let status_label = if trim_zeroed {
            "TRIM Sıfırlanmış".into()
        } else {
            match media_status.as_deref() {
                Some("repaired") => "Otomatik Onarılacak ($MFT)".into(),
                Some("thumbnail_rescued") => "Önizleme Kurtarılabilir ($MFT)".into(),
                Some("unrecoverable") => "Bozuk Medya (Açılamaz)".into(),
                _ if conf >= 80 => "Yüksek Bütünlük ($MFT)".into(),
                _ => "Kısmi Riskli ($MFT)".into(),
            }
        };

        out.push(RecoveredItem {
            id: format!("mft-{}", parsed.record_index),
            name: parsed.name,
            original_path: cand.full_path,
            extension: ext,
            category: cat,
            sub_type,
            product_name: pe.as_mut().and_then(|p| p.product_name.take()),
            publisher: pe.as_mut().and_then(|p| p.company_name.take()),
            size_bytes: parsed.real_size,
            deleted_at: parsed.deleted_at,
            source: src_kind.into(),
            confidence: conf,
            status_label,
            entropy: shannon_entropy(&sample_slice),
            trim_zeroed,
            ai_summary,
            source_letter: letter.to_owned(),
            locator,
            media_status,
            openable,
            repair_note,
        });
    }
    lock(&core.job)["read_bytes"] = json!(total_read);
    Ok((out, scanned, dirs))
}

pub fn scan_signature_carving(
    core: &Core,
    letter: &str,
    budget_bytes: u64,
    apps_only: bool,
    is_ssd: bool,
    dirs: &HashMap<u64, (u64, String)>,
) -> Result<(Vec<RecoveredItem>, usize), String> {
    let vh = open_vol(letter)?;
    let root_w = wide(&format!("{letter}:\\"));
    let (mut spc, mut bps, mut fc, mut tc) = (0u32, 0u32, 0u32, 0u32);
    let ok = unsafe { GetDiskFreeSpaceW(root_w.as_ptr(), &mut spc, &mut bps, &mut fc, &mut tc) };
    let (cluster_bytes, total_clusters) = if ok != 0 && spc > 0 && bps > 0 && tc > 0 {
        (u64::from(spc) * u64::from(bps), u64::from(tc))
    } else {
        (4096, (budget_bytes / 4096).max(1))
    };
    let free_bytes_total = u64::from(fc).saturating_mul(cluster_bytes).max(1);
    let target_scan_bytes = budget_bytes.min(free_bytes_total).max(4096);

    let bitmap = query_full_volume_bitmap(vh.0);
    let chunk_size = 2 * 1024 * 1024usize;
    let clusters_per_chunk = (chunk_size as u64 / cluster_bytes).max(1);
    let mut buf = PageBuf::alloc(chunk_size)?;
    let mut out = Vec::new();
    let mut sys_count = 0usize;
    let mut exe_count = 0usize;
    let mut indx_ghosts = 0usize;
    let mut media_extra_probes = 0usize;
    let mut seen_ghosts: HashSet<String> = HashSet::new();
    let mut cur_lcn = 0i64;
    let mut scanned_free_bytes = 0u64;
    let mut total_read = lock(&core.job)["read_bytes"].as_u64().unwrap_or(0);
    let mut skip_until_vol_off = 0u64;
    let started_at = Instant::now();
    let mut last_ui = Instant::now();

    while (cur_lcn as u64) < total_clusters
        && scanned_free_bytes < target_scan_bytes
        && out.len() < MAX_CARVED_ITEMS
    {
        if cancelled(core).is_err() {
            break;
        }
        if !window_has_free_clusters(bitmap.as_deref(), cur_lcn, clusters_per_chunk) {
            cur_lcn += clusters_per_chunk as i64;
            continue;
        }
        let vol_off = (cur_lcn as u64) * cluster_bytes;
        if vol_off + (chunk_size as u64) <= skip_until_vol_off {
            cur_lcn += clusters_per_chunk as i64;
            continue;
        }
        let Ok(got) = read_at(vh.0, vol_off, buf.as_mut()) else {
            cur_lcn += clusters_per_chunk as i64;
            continue;
        };
        if got < 4096 {
            break;
        }
        total_read = total_read.saturating_add(got as u64);
        let slice = &buf.as_mut()[..got];
        let step = cluster_bytes.max(4096) as usize;
        let mut offset = 0usize;

        while offset + 4096 <= slice.len()
            && out.len() < MAX_CARVED_ITEMS
            && scanned_free_bytes < target_scan_bytes
        {
            let c_lcn = cur_lcn + ((offset as u64) / cluster_bytes) as i64;
            if !cluster_is_free(bitmap.as_deref(), c_lcn) {
                offset += step;
                continue;
            }
            scanned_free_bytes = scanned_free_bytes.saturating_add(step as u64);
            let abs_off = vol_off + offset as u64;
            if abs_off < skip_until_vol_off {
                offset += step;
                continue;
            }

            // Quick two-byte precheck before deep structural inspection.
            let b0 = slice[offset];
            let b1 = slice[offset + 1];
            if b0 == b'I' && b1 == b'N' && &slice[offset..offset + 4] == b"INDX" && indx_ghosts < 40
            {
                for ghost in forensics::parse_indx_slack(&slice[offset..offset + 4096]) {
                    if indx_ghosts >= 40 || out.len() >= MAX_CARVED_ITEMS {
                        break;
                    }
                    let ext = extension_of(&ghost.file_name);
                    let full_path =
                        reconstruct_mft_path(letter, ghost.parent_ref, &ghost.file_name, dirs);
                    if is_junk_noise_path(&full_path, &ext) {
                        continue;
                    }
                    let (cat, sub_type) = category_for_file(&ext, &full_path, &[], None);
                    if cat == "system_lib" || cat == "other" {
                        continue;
                    }
                    if apps_only && !matches!(cat, "exe_setup" | "game_portable") {
                        continue;
                    }
                    if seen_ghosts.insert(full_path.to_ascii_lowercase()) {
                        indx_ghosts += 1;
                        out.push(RecoveredItem {
                            id: format!("indx-{abs_off}-{indx_ghosts}"),
                            name: ghost.file_name,
                            original_path: full_path,
                            extension: ext,
                            category: cat.to_owned(),
                            sub_type,
                            product_name: None,
                            publisher: None,
                            size_bytes: ghost.real_size,
                            deleted_at: ghost.modified_at,
                            source: "indx_slack".into(),
                            confidence: 40,
                            status_label: "$I30 Dizin Slack Hayalet Kaydı".into(),
                            entropy: 0.0,
                            trim_zeroed: false,
                            ai_summary: "NTFS $I30 (INDX) dizin tamponunun slack alanında eski kayıt tespit edildi (NTFS $I30 analizi).".into(),
                            source_letter: letter.to_owned(),
                            locator: json!({"metadata_only": true, "offset_bytes": abs_off}),
                            media_status: None,
                            openable: true,
                            repair_note: None,
                        });
                    }
                }
                offset += step;
                continue;
            }
            let maybe_sig = matches!(
                (b0, b1),
                (b'M', b'Z')
                    | (0xD0, 0xCF)
                    | (b'P', b'K')
                    | (b'7', b'z')
                    | (b'R', b'a')
                    | (b'%', b'P')
                    | (0x89, b'P')
                    | (0xFF, 0xD8)
                    | (b'G', b'I')
                    | (b'B', b'M')
                    | (b'R', b'I')
                    | (b'S', b'Q')
            ) || (offset + 8 <= slice.len()
                && &slice[offset + 4..offset + 8] == b"ftyp");

            if maybe_sig {
                if let Some(mut sig) = detect_carved_signature(&slice[offset..]) {
                    if let Some((rsrc_off, rsrc_sz)) = sig.rsrc_offset {
                        if sig.product_name.is_none() || sig.original_filename_missing() {
                            if let Some(mut pe) =
                                analyze_pe_binary(&slice[offset..slice.len().min(offset + 65536)])
                            {
                                if rsrc_off >= (slice.len() - offset) as u64 {
                                    probe_pe_rsrc_at_volume_offset(
                                        vh.0, abs_off, rsrc_off, rsrc_sz, &mut pe,
                                    );
                                    if let Some(orig) = pe.original_filename.clone() {
                                        let clean = sanitize_filename(&orig);
                                        if clean.len() >= 4 {
                                            sig.suggested_name = Some(clean);
                                        }
                                    } else if let Some(prod) = pe.product_name.clone() {
                                        let clean = sanitize_filename(&prod);
                                        if clean.len() >= 3 {
                                            sig.suggested_name =
                                                Some(format!("{clean}.{}", sig.ext));
                                        }
                                    }
                                    sig.product_name = pe.product_name;
                                    sig.publisher = pe.company_name;
                                    if let Some(inst) = pe.installer_kind {
                                        sig.sub_type = format!(
                                            "{} {inst}",
                                            if pe.is_64bit { "64-bit" } else { "32-bit" }
                                        );
                                    }
                                }
                            }
                        }
                    }

                    if apps_only && !matches!(sig.category, "exe_setup" | "game_portable") {
                        offset += step;
                        continue;
                    }
                    if sig.category == "system_lib" {
                        if sys_count >= MAX_SYSTEM_CARVED {
                            offset += step;
                            continue;
                        }
                        sys_count += 1;
                    }
                    if matches!(sig.category, "exe_setup" | "game_portable") {
                        exe_count += 1;
                    }

                    // For carved photos/videos near the tail of the 2 MiB window, read a clean
                    // 4 MiB window directly from volume so true end & moov/IEND/EOI aren't missed!
                    let avail_in_chunk = slice.len() - offset;
                    let mut media_owned: Option<Vec<u8>> = None;
                    if media_repair::is_supported_media_ext(sig.ext)
                        && (sig.estimated_size as usize >= avail_in_chunk
                            || matches!(sig.ext, "mp4" | "mov" | "jpg"))
                        && media_extra_probes < 100
                    {
                        let want_probe =
                            (sig.estimated_size as usize).clamp(avail_in_chunk, 4 * 1024 * 1024);
                        if want_probe > avail_in_chunk {
                            media_extra_probes += 1;
                            if let Some(extra) =
                                probe_carved_media_window(vh.0, abs_off, want_probe)
                            {
                                // Re-run accurate boundary detection on the full probed window
                                let refined = match sig.ext {
                                    "jpg" => media_repair::find_jpeg_end(&extra),
                                    "png" => media_repair::find_png_end(&extra),
                                    "mp4" | "mov" => media_repair::find_mp4_size(&extra),
                                    "webp" | "avi" | "wav" => media_repair::find_riff_size(&extra),
                                    _ => None,
                                };
                                if let Some(exact_sz) = refined {
                                    sig.estimated_size =
                                        (exact_sz as u64).clamp(4096, MAX_RESTORE_BYTES);
                                }
                                media_owned = Some(extra);
                            }
                        }
                    }

                    let idx = out.len() + 1;
                    let sample_end = (offset + 8192).min(slice.len());
                    let sample_bytes = &slice[offset..sample_end];
                    let name = sig
                        .suggested_name
                        .clone()
                        .unwrap_or_else(|| semantic_name_from_bytes(sample_bytes, sig.ext, idx));
                    let (_, mut conf, trim_zeroed, mut ai_summary) =
                        classify_buffer_ai(sample_bytes, sig.ext, "carved", true, is_ssd);
                    if let Some(ref pub_name) = sig.publisher {
                        ai_summary =
                            format!("{} · Yayıncı: {pub_name}. {ai_summary}", sig.sub_type);
                    } else {
                        ai_summary = format!("{}. {ai_summary}", sig.sub_type);
                    }

                    let (media_status, openable, repair_note) =
                        if media_repair::is_supported_media_ext(sig.ext) {
                            let inspect_slice = if let Some(ref full_buf) = media_owned {
                                let end = (sig.estimated_size as usize).min(full_buf.len());
                                &full_buf[..end]
                            } else {
                                let end = (offset + sig.estimated_size as usize).min(slice.len());
                                &slice[offset..end]
                            };
                            let (st, op, note, dims) = inspect_media_bytes(
                                sig.ext,
                                inspect_slice,
                                sig.estimated_size,
                                false,
                            );
                            if let Some((w, h)) = dims {
                                if !sig.sub_type.contains('×') {
                                    sig.sub_type = format!("{} ({w}×{h})", sig.sub_type);
                                }
                            }
                            if !op {
                                conf = conf.min(10);
                            }
                            if let Some(ref n) = note {
                                ai_summary = format!("{n} {ai_summary}");
                            }
                            (st, op, note)
                        } else {
                            (None, true, None)
                        };

                    let status_label = match media_status.as_deref() {
                        Some("intact") => "Derin Kazıma · Sağlam Medya".into(),
                        Some("repaired") => "Otomatik Onarılacak (Derin Kazıma)".into(),
                        Some("thumbnail_rescued") => "Önizleme Kurtarılabilir (EXIF)".into(),
                        Some("unrecoverable") => "Bozuk Medya (Açılamaz)".into(),
                        _ => "Derin İmza Kazıma (Yapı Doğrulandı)".into(),
                    };

                    let aligned_sz = sig.estimated_size.div_ceil(4096) * 4096;
                    skip_until_vol_off = abs_off.saturating_add(aligned_sz);

                    out.push(RecoveredItem {
                        id: format!("carv-{abs_off}"),
                        name: name.clone(),
                        original_path: format!("{letter}:\\{name}"),
                        extension: sig.ext.into(),
                        category: sig.category.into(),
                        sub_type: sig.sub_type,
                        product_name: sig.product_name,
                        publisher: sig.publisher,
                        size_bytes: sig.estimated_size,
                        deleted_at: None,
                        source: "carved".into(),
                        confidence: conf,
                        status_label,
                        entropy: shannon_entropy(sample_bytes),
                        trim_zeroed,
                        ai_summary,
                        source_letter: letter.to_owned(),
                        locator: json!({"offset_bytes": abs_off, "size_bytes": sig.estimated_size}),
                        media_status,
                        openable,
                        repair_note,
                    });
                    offset += aligned_sz.min(slice.len() as u64) as usize;
                    continue;
                }
            }
            offset += step;
        }

        if last_ui.elapsed().as_millis() >= 200 {
            last_ui = Instant::now();
            let secs = started_at.elapsed().as_secs_f64().max(0.1);
            let mb_s = (total_read as f64 / 1_000_000.0) / secs;
            let scanned_gib = scanned_free_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let target_gib = target_scan_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let mut job = lock(&core.job);
            job["read_bytes"] = json!(total_read);
            job["progress"] = json!(45 + ((scanned_free_bytes * 38) / target_scan_bytes).min(38));
            job["phase"] = json!(if core.is_en() {
                format!(
                    "3/5 · Deep carving: {scanned_gib:.2} / {target_gib:.2} GiB · {mb_s:.0} MB/s · {exe_count} EXE · {indx_ghosts} $I30 · {} files",
                    out.len()
                )
            } else {
                format!(
                    "3/5 · Derin kazıma: {scanned_gib:.2} / {target_gib:.2} GiB · {mb_s:.0} MB/sn · {exe_count} EXE · {indx_ghosts} $I30 · {} dosya",
                    out.len()
                )
            });
        }
        cur_lcn += clusters_per_chunk as i64;
    }
    lock(&core.job)["read_bytes"] = json!(total_read);
    Ok((out, indx_ghosts))
}

/// Scans MuiCache & Program Compatibility Assistant across ALL local drive letters.
pub fn scan_deleted_app_registry() -> Vec<(String, String)> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let subkeys = [
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
    ];
    for sub_str in subkeys {
        let sub = wide(sub_str);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            continue;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut data_buf = [0u8; 512];
            let mut data_len = data_buf.len() as u32;
            let mut val_type = 0u32;
            let rc_enum = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null_mut(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if rc_enum == ERROR_MORE_DATA {
                idx += 1;
                continue;
            }
            if rc_enum != 0 {
                break;
            }
            idx += 1;
            let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if forensics::extract_drive_letter(&val_name).is_none() {
                continue;
            }
            let exe_path = val_name
                .split(".FriendlyAppName")
                .next()
                .unwrap_or(&val_name)
                .split(".ApplicationCompany")
                .next()
                .unwrap_or(&val_name)
                .to_owned();
            if !exe_path.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            if !Path::new(&exe_path).exists() && seen.insert(exe_path.to_ascii_lowercase()) {
                let friendly = if val_type == 1 && !val_name.contains(".ApplicationCompany") {
                    decode_utf16le(&data_buf[..data_len as usize])
                } else {
                    String::new()
                };
                results.push((exe_path, friendly));
                if results.len() >= MAX_APPS * 2 {
                    break;
                }
            }
        }
        unsafe {
            RegCloseKey(hkey);
        }
        if results.len() >= MAX_APPS * 2 {
            break;
        }
    }
    results
}

pub fn restore_raw_from_volume(
    letter: char,
    item: &Value,
    tmp_path: &Path,
    hasher: &mut Sha256,
) -> Result<u64, String> {
    let vh = open_vol(&letter.to_string())?;
    let mut wf = File::create(tmp_path).map_err(|e| e.to_string())?;
    let mut remaining = item["size_bytes"]
        .as_u64()
        .unwrap_or(0)
        .min(MAX_RESTORE_BYTES);
    let mut written = 0u64;
    let chunk_cap = 4 * 1024 * 1024usize;
    let mut buf = PageBuf::alloc(chunk_cap)?;

    if item["source"] == "carved" {
        let offset = item["locator"]["offset_bytes"]
            .as_u64()
            .ok_or("Kazınmış veri ofseti eksik.")?;
        let mut cur_off = offset;
        while remaining > 0 {
            let aligned_off = (cur_off / 4096) * 4096;
            let skip = (cur_off - aligned_off) as usize;
            let want_bytes = (remaining as usize).min(chunk_cap - skip);
            let aligned_len = (want_bytes + skip).div_ceil(4096) * 4096;
            let got = read_at(vh.0, aligned_off, &mut buf.as_mut()[..aligned_len])?;
            if got <= skip {
                break;
            }
            let take = (got - skip).min(want_bytes);
            if take == 0 {
                break;
            }
            let slice = &buf.as_mut()[skip..skip + take];
            wf.write_all(slice).map_err(|e| e.to_string())?;
            hasher.update(slice);
            written += slice.len() as u64;
            cur_off += slice.len() as u64;
            remaining = remaining.saturating_sub(slice.len() as u64);
        }
    } else {
        let cluster_bytes = item["locator"]["cluster_bytes"]
            .as_u64()
            .unwrap_or(4096)
            .max(512);
        let runs = item["locator"]["runs"]
            .as_array()
            .ok_or("MFT küme haritası eksik.")?;
        for run in runs {
            if remaining == 0 {
                break;
            }
            let arr = run.as_array().ok_or("Geçersiz küme kaydı.")?;
            let lcn = arr.first().and_then(Value::as_i64).unwrap_or(-1);
            let cnt = arr.get(1).and_then(Value::as_u64).unwrap_or(0);
            if lcn < 0 || cnt == 0 {
                continue;
            }
            let mut run_rem = cnt.saturating_mul(cluster_bytes).min(remaining);
            let Some(mut run_off) = (lcn as u64).checked_mul(cluster_bytes) else {
                continue;
            };
            while run_rem > 0 {
                let aligned_off = (run_off / 4096) * 4096;
                let skip = (run_off - aligned_off) as usize;
                let want = (run_rem as usize).min(chunk_cap.saturating_sub(skip));
                if want == 0 {
                    break;
                }
                let aligned_len = (want + skip).div_ceil(4096) * 4096;
                let got = read_at(vh.0, aligned_off, &mut buf.as_mut()[..aligned_len])?;
                if got <= skip {
                    break;
                }
                let take = (got - skip).min(want);
                if take == 0 {
                    break;
                }
                let slice = &buf.as_mut()[skip..skip + take];
                wf.write_all(slice).map_err(|e| e.to_string())?;
                hasher.update(slice);
                written += slice.len() as u64;
                run_off += slice.len() as u64;
                run_rem = run_rem.saturating_sub(slice.len() as u64);
                remaining = remaining.saturating_sub(slice.len() as u64);
            }
        }
    }
    wf.sync_all().map_err(|e| e.to_string())?;
    Ok(written)
}
