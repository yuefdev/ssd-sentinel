use super::*;
use crate::linux_priv::{self, HelperOp};
use std::fs::OpenOptions;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;

const MAX_HELPER_READ_CHUNK: usize = 2 * 1024 * 1024;
const BLKGETSIZE64: libc::Ioctl = 0x8008_1272u32 as libc::Ioctl;

pub fn parse_trashinfo(text: &str) -> Option<(String, Option<String>)> {
    let mut in_section = false;
    let mut raw_path: Option<String> = None;
    let mut deleted_at: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_section = line == "[Trash Info]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(val) = line.strip_prefix("Path=") {
            raw_path = Some(percent_decode_utf8(val.trim()));
        } else if let Some(val) = line.strip_prefix("DeletionDate=") {
            let d = val.trim();
            if !d.is_empty() {
                let norm = if d.ends_with('Z') || d.contains('+') {
                    d.to_owned()
                } else if d.len() == 19 {
                    format!("{d}Z")
                } else {
                    d.to_owned()
                };
                deleted_at = Some(norm);
            }
        }
    }
    raw_path.filter(|p| !p.is_empty()).map(|p| (p, deleted_at))
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn resolve_block_device_for_source(source_id: &str) -> Option<String> {
    let trimmed = source_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("/dev/") {
        let canon = std::fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
        let s = canon.to_string_lossy().into_owned();
        if s.starts_with("/dev/") && !s.contains("..") {
            return Some(s);
        }
        return None;
    }
    let target_norm = platform::normalize_volume_id(trimmed);
    let entries = crate::platform_linux::mounted_volumes();
    let best = entries
        .into_iter()
        .filter(|m| m.source.starts_with("/dev/"))
        .find(|m| platform::normalize_volume_id(&m.mount_point) == target_norm)?;
    let canon = std::fs::canonicalize(&best.source).unwrap_or_else(|_| PathBuf::from(&best.source));
    let dev = canon.to_string_lossy().into_owned();
    if dev.starts_with("/dev/") {
        Some(dev)
    } else {
        Some(best.source)
    }
}

pub fn can_read_volume_device(source_id: &str) -> bool {
    let Some(dev) = resolve_block_device_for_source(source_id) else {
        return false;
    };
    OpenOptions::new().read(true).open(dev).is_ok()
}

fn linux_mount_for_path(path: &str, fallback_letter: &str) -> String {
    if let Some(win_l) = forensics::extract_drive_letter(path) {
        return win_l;
    }
    if !path.starts_with('/') {
        return platform::normalize_volume_id(fallback_letter);
    }
    crate::platform_linux::mounted_volumes()
        .into_iter()
        .filter(|v| {
            let mp = v.mount_point.as_str();
            mp == "/" || path == mp || path.starts_with(&format!("{mp}/"))
        })
        .max_by_key(|v| v.mount_point.len())
        .map(|v| platform::normalize_volume_id(&v.mount_point))
        .unwrap_or_else(|| platform::normalize_volume_id(fallback_letter))
}

pub fn scan_xdg_trash_dir(
    trash_dir: &Path,
    letter: &str,
    is_ssd: bool,
    cancel_fn: &dyn Fn() -> bool,
) -> Vec<RecoveredItem> {
    let mut items = Vec::new();
    let info_dir = trash_dir.join("info");
    let files_dir = trash_dir.join("files");
    let Ok(entries) = std::fs::read_dir(&info_dir) else {
        return items;
    };
    let max_total = 500usize;
    let mut head_buf = vec![0u8; 64 * 1024];

    for entry in entries.flatten() {
        if cancel_fn() || items.len() >= max_total {
            break;
        }
        let info_path = entry.path();
        if platform::reparse(&info_path) {
            continue;
        }
        let Some(fname) = info_path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(item_key) = fname.strip_suffix(".trashinfo") else {
            continue;
        };
        if item_key.is_empty()
            || item_key == "."
            || item_key == ".."
            || item_key.contains('/')
            || item_key.contains('\\')
        {
            continue;
        }
        let data_path = files_dir.join(item_key);
        if !data_path.exists() || platform::reparse(&data_path) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&info_path) else {
            continue;
        };
        let Some((raw_orig, deleted_at)) = parse_trashinfo(&text) else {
            continue;
        };
        let original_path = if raw_orig.starts_with('/') {
            raw_orig
        } else {
            let base = letter.trim_end_matches('/');
            if base.is_empty() {
                format!("/{raw_orig}")
            } else {
                format!("{base}/{raw_orig}")
            }
        };
        let item_letter = linux_mount_for_path(&original_path, letter);
        if data_path.is_file() {
            let sz = std::fs::metadata(&data_path).map(|m| m.len()).unwrap_or(0);
            items.push(build_recycle_file_item(
                &data_path,
                original_path,
                item_key,
                sz,
                deleted_at,
                &item_letter,
                is_ssd,
                &mut head_buf,
            ));
        } else if data_path.is_dir() {
            let mut per_dir = 0usize;
            walk_recycled_dir(
                &data_path,
                &original_path,
                0,
                false,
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
    items
}

pub fn scan_xdg_trash(
    root: &Path,
    letter: &str,
    is_ssd: bool,
    cancel_fn: &dyn Fn() -> bool,
) -> Vec<RecoveredItem> {
    let uid = unsafe { libc::geteuid() };
    let root_dev = std::fs::metadata(root).ok().map(|m| m.dev());
    let mut candidate_dirs = vec![
        root.join(format!(".Trash-{uid}")),
        root.join(".Trash").join(uid.to_string()),
    ];

    let mut home_trash_candidates = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        home_trash_candidates.push(PathBuf::from(xdg).join("Trash"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        home_trash_candidates.push(PathBuf::from(home).join(".local/share/Trash"));
    }
    home_trash_candidates.push(PathBuf::from("/root/.local/share/Trash"));
    if let Ok(homes) = std::fs::read_dir("/home") {
        for ent in homes.flatten() {
            if !platform::reparse(&ent.path()) {
                home_trash_candidates.push(ent.path().join(".local/share/Trash"));
            }
        }
    }

    for td in home_trash_candidates {
        if !td.is_dir() || platform::reparse(&td) {
            continue;
        }
        let same_fs =
            root_dev.is_none_or(|rd| std::fs::metadata(&td).ok().is_some_and(|m| m.dev() == rd));
        if same_fs || letter.trim() == "/" && td.starts_with(root) {
            candidate_dirs.push(td);
        }
    }

    let mut seen = HashSet::new();
    let mut all = Vec::new();
    for dir in candidate_dirs {
        if cancel_fn() || all.len() >= 500 {
            break;
        }
        if !dir.is_dir() || platform::reparse(&dir) {
            continue;
        }
        let Ok(canon) = dir.canonicalize() else {
            continue;
        };
        if seen.insert(canon.clone()) {
            all.extend(scan_xdg_trash_dir(&canon, letter, is_ssd, cancel_fn));
        }
    }
    all.truncate(500);
    all
}

struct LinuxRawReader {
    device: String,
    direct_file: Option<File>,
}

impl LinuxRawReader {
    fn open(device: String) -> Result<Self, String> {
        if !linux_priv::is_valid_block_dev_path(&device) {
            return Err(format!("Invalid block device path: {device}"));
        }
        let direct_file = OpenOptions::new()
            .read(true)
            .open(&device)
            .ok()
            .filter(|f| {
                f.metadata()
                    .map(|m| (m.mode() & libc::S_IFMT) == libc::S_IFBLK)
                    .unwrap_or(false)
            });
        if direct_file.is_none() && !linux_priv::is_elevated() {
            return Err(format!(
                "{device} ham okuması için Yönetici (Polkit) izni veya disk grubu erişimi gereklidir."
            ));
        }
        Ok(Self {
            device,
            direct_file,
        })
    }

    fn size_bytes(&self) -> Result<u64, String> {
        if let Some(ref f) = self.direct_file {
            let mut bytes: u64 = 0;
            let rc = unsafe { libc::ioctl(f.as_raw_fd(), BLKGETSIZE64 as _, &mut bytes) };
            if rc == 0 && bytes > 0 {
                return Ok(bytes);
            }
            if let Ok(m) = f.metadata() {
                if m.len() > 0 {
                    return Ok(m.len());
                }
            }
        }
        let res = linux_priv::call(HelperOp::RawDeviceSize {
            device: self.device.clone(),
        })?;
        Ok(res["bytes"].as_u64().unwrap_or(0))
    }

    fn read_exact_at(&self, offset: u64, dst: &mut [u8]) -> Result<usize, String> {
        if dst.is_empty() {
            return Ok(0);
        }
        if let Some(ref f) = self.direct_file {
            let fd = f.as_raw_fd();
            let mut filled = 0usize;
            while filled < dst.len() {
                let rc = unsafe {
                    libc::pread64(
                        fd,
                        dst[filled..].as_mut_ptr().cast::<libc::c_void>(),
                        dst.len() - filled,
                        offset.saturating_add(filled as u64) as libc::off64_t,
                    )
                };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(format!(
                        "Ham okuma hatası ({} @ {offset}): {err}",
                        self.device
                    ));
                }
                if rc == 0 {
                    break;
                }
                filled += rc as usize;
            }
            return Ok(filled);
        }

        let mut filled = 0usize;
        while filled < dst.len() {
            let chunk = (dst.len() - filled).min(MAX_HELPER_READ_CHUNK);
            let aligned_chunk = chunk.div_ceil(512) * 512;
            let res = linux_priv::call(HelperOp::RawDeviceRead {
                device: self.device.clone(),
                offset: offset.saturating_add(filled as u64),
                len: aligned_chunk,
                direct: false,
                include_data: true,
            })?;
            let hex = res["data_hex"]
                .as_str()
                .ok_or("Yardımcı süreç ham okuma verisi döndürmedi.")?;
            let raw = decode_hex(hex)?;
            let take = raw.len().min(chunk);
            if take == 0 {
                break;
            }
            dst[filled..filled + take].copy_from_slice(&raw[..take]);
            filled += take;
            if take < chunk {
                break;
            }
        }
        Ok(filled)
    }

    fn read_runs(&self, runs: &[(i64, u64)], cluster_bytes: u64, cap: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(cap.min(2 * 1024 * 1024));
        let mut rem = cap;
        for &(lcn, cnt) in runs {
            if lcn < 0 || cnt == 0 || rem == 0 {
                continue;
            }
            let mut run_off = (lcn as u64).saturating_mul(cluster_bytes);
            let mut run_rem = cnt.saturating_mul(cluster_bytes).min(rem as u64) as usize;
            let mut buf = vec![0u8; run_rem.min(512 * 1024)];
            while run_rem > 0 {
                let want = run_rem.min(buf.len());
                let Ok(got) = self.read_exact_at(run_off, &mut buf[..want]) else {
                    return out;
                };
                if got == 0 {
                    return out;
                }
                out.extend_from_slice(&buf[..got]);
                run_off += got as u64;
                run_rem -= got;
                rem -= got;
            }
        }
        out
    }
}

fn device_for_item(source_id: &str, item: &Value) -> Result<String, String> {
    if let Some(dev) = item["locator"]["dev_path"]
        .as_str()
        .filter(|s| linux_priv::is_valid_block_dev_path(s))
    {
        return Ok(dev.to_owned());
    }
    resolve_block_device_for_source(source_id)
        .ok_or_else(|| format!("'{source_id}' bölümü için ham blok aygıtı eşleştirilemedi."))
}

fn stream_raw_item(
    reader: &LinuxRawReader,
    item: &Value,
    max_bytes: u64,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    let mut remaining = item["size_bytes"]
        .as_u64()
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut written = 0u64;
    let mut buf = vec![0u8; 1024 * 1024];

    if item["source"] == "carved" {
        let mut cur_off = item["locator"]["offset_bytes"]
            .as_u64()
            .ok_or("Kazınmış veri ofseti eksik.")?;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let got = reader.read_exact_at(cur_off, &mut buf[..want])?;
            if got == 0 {
                break;
            }
            sink(&buf[..got])?;
            written += got as u64;
            cur_off += got as u64;
            remaining = remaining.saturating_sub(got as u64);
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
            let mut run_off = (lcn as u64).saturating_mul(cluster_bytes);
            while run_rem > 0 {
                let want = (run_rem as usize).min(buf.len());
                let got = reader.read_exact_at(run_off, &mut buf[..want])?;
                if got == 0 {
                    break;
                }
                sink(&buf[..got])?;
                written += got as u64;
                run_off += got as u64;
                run_rem = run_rem.saturating_sub(got as u64);
                remaining = remaining.saturating_sub(got as u64);
            }
        }
    }
    Ok(written)
}

pub fn read_raw_bytes_from_volume(
    source_id: &str,
    item: &Value,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let dev = device_for_item(source_id, item)?;
    let reader = LinuxRawReader::open(dev)?;
    let mut out = Vec::with_capacity(max_bytes.min(1024 * 1024));
    stream_raw_item(&reader, item, max_bytes as u64, &mut |chunk| {
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

pub fn restore_raw_from_volume(
    source_id: &str,
    item: &Value,
    tmp_path: &Path,
    hasher: &mut Sha256,
) -> Result<u64, String> {
    let dev = device_for_item(source_id, item)?;
    let reader = LinuxRawReader::open(dev)?;
    let mut wf = File::create(tmp_path).map_err(|e| e.to_string())?;
    let written = stream_raw_item(&reader, item, MAX_RESTORE_BYTES, &mut |chunk| {
        wf.write_all(chunk).map_err(|e| e.to_string())?;
        hasher.update(chunk);
        Ok(())
    })?;
    wf.sync_all().map_err(|e| e.to_string())?;
    Ok(written)
}

fn probe_pe_rsrc_linux(
    reader: &LinuxRawReader,
    base_vol_off: u64,
    rsrc_off: u64,
    rsrc_sz: u64,
    info: &mut PeIntelligence,
) {
    if rsrc_off >= MAX_RESTORE_BYTES {
        return;
    }
    let target = base_vol_off.saturating_add(rsrc_off);
    let read_len = (rsrc_sz as usize).clamp(4096, 128 * 1024);
    let mut buf = vec![0u8; read_len];
    if let Ok(got) = reader.read_exact_at(target, &mut buf) {
        if got > 0 {
            extract_pe_metadata(&buf[..got], info);
        }
    }
}

fn linux_mft_display_path(
    mount_id: &str,
    parent_ref: u64,
    file_name: &str,
    dirs: &HashMap<u64, (u64, String)>,
) -> String {
    let win_rel = reconstruct_mft_path("X", parent_ref, file_name, dirs);
    let rel = win_rel
        .strip_prefix("X:\\")
        .unwrap_or(&win_rel)
        .replace('\\', "/");
    let base = mount_id.trim_end_matches('/');
    if base.is_empty() {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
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
    let dev_path = resolve_block_device_for_source(letter)
        .ok_or_else(|| format!("'{letter}' bölümü için aygıt bulunamadı."))?;
    let reader = LinuxRawReader::open(dev_path.clone())?;
    let mut bpb = [0u8; 512];
    reader.read_exact_at(0, &mut bpb)?;
    if &bpb[3..11] != b"NTFS    " {
        return Err("Bölüm geçerli bir NTFS başlığı taşımıyor.".into());
    }
    let bps = u64::from(u16::from_le_bytes([bpb[11], bpb[12]])).max(512);
    let spc = u64::from(bpb[13]).max(1);
    let cluster_bytes = bps * spc;
    let mft_lcn = u64::from_le_bytes(bpb[48..56].try_into().map_err(|_| "BPB hatası")?);
    let mft_start_byte = mft_lcn.saturating_mul(cluster_bytes);

    let mut rec0 = [0u8; 1024];
    let mft_runs = match reader.read_exact_at(mft_start_byte, &mut rec0) {
        Ok(n) if n >= 1024 => extract_mft_runs(&rec0, cluster_bytes).unwrap_or_else(|| {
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

    let chunk_bytes = 1024 * 1024usize;
    let mut buf = vec![0u8; chunk_bytes];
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
            let wanted = ((run_bytes - off_in_run) as usize).min(chunk_bytes);
            let Ok(valid) = reader.read_exact_at(
                (lcn as u64) * cluster_bytes + off_in_run,
                &mut buf[..wanted],
            ) else {
                break;
            };
            if valid < 1024 {
                break;
            }
            total_read = total_read.saturating_add(valid as u64);
            let recs = valid / 1024;
            for r in 0..recs {
                let rec_idx = scanned + r as u64;
                let rec = &buf[r * 1024..(r + 1) * 1024];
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
            }
        }
    }

    let mut candidates: Vec<MftCandidate> = raw_deleted
        .into_iter()
        .filter_map(|parsed| {
            let full_path =
                linux_mft_display_path(letter, parsed.parent_record, &parsed.name, &dirs);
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

    let mut probe = vec![0u8; 64 * 1024];
    let mut out = Vec::with_capacity(candidates.len());
    let mut media_probes = 0usize;
    for cand in candidates {
        if cancelled(core).is_err() {
            break;
        }
        let parsed = cand.parsed;
        let ext = extension_of(&parsed.name);
        let (src_kind, sample_slice, locator, mut pe) = if let Some(res_bytes) =
            &parsed.resident_bytes
        {
            (
                "mft_resident",
                res_bytes.clone(),
                json!({"resident_hex": encode_hex(res_bytes)}),
                analyze_pe_binary(res_bytes),
            )
        } else if let Some((lcn0, _)) = parsed.runs.first().copied() {
            let first_vol_off = (lcn0 as u64).saturating_mul(cluster_bytes);
            let got_probe = reader.read_exact_at(first_vol_off, &mut probe).unwrap_or(0);
            total_read = total_read.saturating_add(got_probe as u64);
            let mut pe_info = analyze_pe_binary(&probe[..got_probe]);
            if let Some(ref mut p_info) = pe_info {
                if let Some((rsrc_off, rsrc_sz)) = p_info.rsrc_offset {
                    if rsrc_off >= got_probe as u64 {
                        probe_pe_rsrc_linux(&reader, first_vol_off, rsrc_off, rsrc_sz, p_info);
                    }
                }
            }
            (
                "mft_nonresident",
                probe[..got_probe.min(8192)].to_vec(),
                json!({"cluster_bytes": cluster_bytes, "runs": parsed.runs, "dev_path": dev_path}),
                pe_info,
            )
        } else {
            continue;
        };

        let (_, mut conf, trim_zeroed, mut ai_summary) =
            classify_buffer_ai(&sample_slice, &ext, src_kind, true, is_ssd);
        let (refined_cat, mut sub_type) =
            category_for_file(&ext, &cand.full_path, &sample_slice, pe.as_ref());
        if let Some(ref prod) = pe.as_ref().and_then(|p| p.product_name.clone()) {
            ai_summary = format!("{sub_type} · Ürün: {prod}. {ai_summary}");
        }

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
                reader.read_runs(&parsed.runs, cluster_bytes, cap)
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
            category: refined_cat.to_owned(),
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

fn detect_elf_signature(slice: &[u8]) -> Option<CarvedSignature> {
    if slice.len() < 64 || !slice.starts_with(b"\x7FELF") {
        return None;
    }
    let class = slice[4];
    let endian = slice[5];
    if !matches!(class, 1 | 2) || endian != 1 {
        return None;
    }
    let e_type = u16::from_le_bytes([slice[16], slice[17]]);
    if e_type != 2 {
        return None;
    }
    let est = if class == 2 && slice.len() >= 64 {
        let e_shoff = u64::from_le_bytes(slice[40..48].try_into().ok()?);
        let e_shentsize = u16::from_le_bytes([slice[58], slice[59]]) as u64;
        let e_shnum = u16::from_le_bytes([slice[60], slice[61]]) as u64;
        let end = e_shoff.saturating_add(e_shentsize.saturating_mul(e_shnum));
        if (4096..=64 * 1024 * 1024).contains(&end) {
            end
        } else {
            256 * 1024
        }
    } else {
        128 * 1024
    };
    Some(CarvedSignature {
        ext: "elf",
        category: "exe_setup",
        sub_type: if class == 2 {
            "Linux 64-bit ELF Çalıştırıcı".into()
        } else {
            "Linux 32-bit ELF Çalıştırıcı".into()
        },
        estimated_size: est,
        product_name: None,
        publisher: None,
        suggested_name: None,
        rsrc_offset: None,
    })
}

pub fn scan_signature_carving(
    core: &Core,
    letter: &str,
    budget_bytes: u64,
    apps_only: bool,
    is_ssd: bool,
    _dirs: &HashMap<u64, (u64, String)>,
) -> Result<(Vec<RecoveredItem>, usize), String> {
    let dev_path = resolve_block_device_for_source(letter)
        .ok_or_else(|| format!("'{letter}' bölümü için aygıt bulunamadı."))?;
    let reader = LinuxRawReader::open(dev_path.clone())?;
    let dev_bytes = reader.size_bytes().unwrap_or(budget_bytes).max(4096);
    let target_scan_bytes = budget_bytes.min(dev_bytes).max(4096);

    let chunk_size = 2 * 1024 * 1024usize;
    let mut buf = vec![0u8; chunk_size];
    let mut out = Vec::new();
    let mut sys_count = 0usize;
    let mut exe_count = 0usize;
    let mut media_extra_probes = 0usize;
    let mut vol_off = 0u64;
    let mut total_read = lock(&core.job)["read_bytes"].as_u64().unwrap_or(0);
    let mut skip_until_vol_off = 0u64;
    let started_at = Instant::now();
    let mut last_ui = Instant::now();

    while vol_off < target_scan_bytes && out.len() < MAX_CARVED_ITEMS {
        if cancelled(core).is_err() {
            break;
        }
        if vol_off + (chunk_size as u64) <= skip_until_vol_off {
            vol_off += chunk_size as u64;
            continue;
        }
        let want = ((target_scan_bytes - vol_off) as usize).min(chunk_size);
        let Ok(got) = reader.read_exact_at(vol_off, &mut buf[..want]) else {
            vol_off += chunk_size as u64;
            continue;
        };
        if got < 4096 {
            break;
        }
        total_read = total_read.saturating_add(got as u64);
        let slice = &buf[..got];
        let step = 4096usize;
        let mut offset = 0usize;

        while offset + 4096 <= slice.len() && out.len() < MAX_CARVED_ITEMS {
            let abs_off = vol_off + offset as u64;
            if abs_off < skip_until_vol_off {
                offset += step;
                continue;
            }
            let sector = &slice[offset..offset + 64];
            if sector.iter().all(|&b| b == 0) {
                offset += step;
                continue;
            }
            let b0 = sector[0];
            let b1 = sector[1];
            let is_elf = b0 == 0x7F && b1 == b'E' && sector.starts_with(b"\x7FELF");
            let maybe_sig = is_elf
                || matches!(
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
                )
                || &sector[4..8] == b"ftyp";

            if maybe_sig {
                let sig_opt = detect_carved_signature(&slice[offset..])
                    .or_else(|| detect_elf_signature(&slice[offset..]));
                if let Some(mut sig) = sig_opt {
                    if let Some((rsrc_off, rsrc_sz)) = sig.rsrc_offset {
                        if sig.product_name.is_none() || sig.original_filename_missing() {
                            if let Some(mut pe) =
                                analyze_pe_binary(&slice[offset..slice.len().min(offset + 65536)])
                            {
                                if rsrc_off >= (slice.len() - offset) as u64 {
                                    probe_pe_rsrc_linux(
                                        &reader, abs_off, rsrc_off, rsrc_sz, &mut pe,
                                    );
                                    if let Some(orig) = pe.original_filename.clone() {
                                        let clean = sanitize_filename(&orig);
                                        if clean.len() >= 4 {
                                            sig.suggested_name = Some(clean);
                                        }
                                    }
                                    sig.product_name = pe.product_name;
                                    sig.publisher = pe.company_name;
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
                            let mut extra = vec![0u8; want_probe];
                            if let Ok(n) = reader.read_exact_at(abs_off, &mut extra) {
                                extra.truncate(n);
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
                    let sample_bytes = &slice[offset..(offset + 8192).min(slice.len())];
                    let name = sig
                        .suggested_name
                        .clone()
                        .unwrap_or_else(|| semantic_name_from_bytes(sample_bytes, sig.ext, idx));
                    let (_, mut conf, trim_zeroed, mut ai_summary) =
                        classify_buffer_ai(sample_bytes, sig.ext, "carved", true, is_ssd);
                    ai_summary = format!("{}. {ai_summary}", sig.sub_type);

                    let (media_status, openable, repair_note) =
                        if media_repair::is_supported_media_ext(sig.ext) {
                            let inspect_slice = if let Some(ref full_buf) = media_owned {
                                &full_buf[..(sig.estimated_size as usize).min(full_buf.len())]
                            } else {
                                &slice[offset
                                    ..(offset + sig.estimated_size as usize).min(slice.len())]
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
                    let orig_path = if letter.ends_with('/') {
                        format!("{letter}{name}")
                    } else {
                        format!("{letter}/{name}")
                    };

                    out.push(RecoveredItem {
                        id: format!("carv-{abs_off}"),
                        name,
                        original_path: orig_path,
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
                        locator: json!({
                            "offset_bytes": abs_off,
                            "size_bytes": sig.estimated_size,
                            "dev_path": dev_path
                        }),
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
            let scanned_gib = vol_off as f64 / (1024.0 * 1024.0 * 1024.0);
            let target_gib = target_scan_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let mut job = lock(&core.job);
            job["read_bytes"] = json!(total_read);
            job["progress"] = json!(45 + ((vol_off * 38) / target_scan_bytes).min(38));
            job["phase"] = json!(if core.is_en() {
                format!(
                    "3/5 · Deep carving: {scanned_gib:.2} / {target_gib:.2} GiB · {mb_s:.0} MB/s · {exe_count} apps · {} files",
                    out.len()
                )
            } else {
                format!(
                    "3/5 · Derin kazıma: {scanned_gib:.2} / {target_gib:.2} GiB · {mb_s:.0} MB/sn · {exe_count} uygulama · {} dosya",
                    out.len()
                )
            });
        }
        vol_off += got as u64;
    }
    lock(&core.job)["read_bytes"] = json!(total_read);
    Ok((out, 0))
}
