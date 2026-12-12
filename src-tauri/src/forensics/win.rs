use super::*;
use crate::platform;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDriveTypeW,
    GetVolumeInformationW, GetVolumePathNamesForVolumeNameW, QueryDosDeviceW, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const GENERIC_READ: u32 = 0x8000_0000;
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00BB;
const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 0x0004;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

#[link(name = "ntdll")]
extern "system" {
    fn RtlGetCompressionWorkSpaceSize(
        compression_format_and_engine: u16,
        compress_buffer_work_space_size: *mut u32,
        compress_fragment_work_space_size: *mut u32,
    ) -> i32;
    fn RtlDecompressBufferEx(
        compression_format: u16,
        uncompressed_buffer: *mut u8,
        uncompressed_buffer_size: u32,
        compressed_buffer: *const u8,
        compressed_buffer_size: u32,
        final_uncompressed_size: *mut u32,
        work_space: *mut c_void,
    ) -> i32;
}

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

struct VolumeFindHandle(HANDLE);
impl Drop for VolumeFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                FindVolumeClose(self.0);
            }
        }
    }
}

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn open_reg(root: HKEY, subkey: &str) -> Option<RegKey> {
    let w = wide(subkey);
    let mut h: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ, &mut h) } == 0 && !h.is_null() {
        Some(RegKey(h))
    } else {
        None
    }
}

fn reg_query_bytes(hkey: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
    let w = wide(name);
    let mut val_type = 0u32;
    let mut len = 0u32;
    if unsafe {
        RegQueryValueExW(
            hkey,
            w.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut len,
        )
    } != 0
        || len == 0
        || len > 32 * 1024 * 1024
    {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    if unsafe {
        RegQueryValueExW(
            hkey,
            w.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut len,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(len as usize);
    Some((val_type, buf))
}

fn reg_query_string(hkey: HKEY, name: &str) -> Option<String> {
    let (vt, bytes) = reg_query_bytes(hkey, name)?;
    if vt == 1 || vt == 2 {
        let s = decode_utf16le(&bytes).trim().to_owned();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

fn reg_query_u32(hkey: HKEY, name: &str) -> Option<u32> {
    let (vt, bytes) = reg_query_bytes(hkey, name)?;
    if vt == 4 && bytes.len() >= 4 {
        Some(u32::from_le_bytes(bytes[0..4].try_into().ok()?))
    } else {
        None
    }
}

fn reg_enum_subkeys(hkey: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut buf = [0u16; 260];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
        if out.len() >= 4096 {
            break;
        }
    }
    out
}

fn volume_serial(root_path: &str) -> Option<u32> {
    let w = wide(root_path);
    let mut serial = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            null_mut(),
            0,
            &mut serial,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        )
    };
    (ok != 0 && serial != 0).then_some(serial)
}

fn build_volume_map() -> VolumeMap {
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut map = VolumeMap {
        device_to_drive: Vec::new(),
        guid_to_drive: HashMap::new(),
        serial_to_drive: HashMap::new(),
        system_drive: sys_drive,
    };

    // 1. QueryDosDeviceW + volume_serial for every mounted drive letter
    for ch in 'A'..='Z' {
        let drive = format!("{ch}:");
        let dev = wide(&drive);
        let mut out = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(dev.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
        if n > 0 {
            let s = decode_utf16le(unsafe {
                std::slice::from_raw_parts(out.as_ptr().cast::<u8>(), (n as usize) * 2)
            });
            if s.starts_with("\\Device\\") {
                map.device_to_drive
                    .push((s.to_ascii_lowercase(), drive.clone()));
            }
        }
        let root_w = wide(&format!("{ch}:\\"));
        let dtype = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE {
            if let Some(serial) = volume_serial(&format!("{ch}:\\")) {
                map.serial_to_drive.insert(serial, drive);
            }
        }
    }
    // Sort longest device path first so HarddiskVolume10 matches before HarddiskVolume1.
    map.device_to_drive
        .sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    // 2. FindFirstVolumeW / GetVolumePathNamesForVolumeNameW for \VOLUME{guid}\...
    let mut vol_buf = [0u16; 260];
    let fh = unsafe { FindFirstVolumeW(vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    if !fh.is_null() && fh != INVALID_HANDLE_VALUE {
        let vh = VolumeFindHandle(fh);
        loop {
            let vol_name = decode_utf16le(unsafe {
                std::slice::from_raw_parts(vol_buf.as_ptr().cast::<u8>(), vol_buf.len() * 2)
            });
            let mut paths_buf = [0u16; 512];
            let mut ret_len = 0u32;
            let ok = unsafe {
                GetVolumePathNamesForVolumeNameW(
                    vol_buf.as_ptr(),
                    paths_buf.as_mut_ptr(),
                    paths_buf.len() as u32,
                    &mut ret_len,
                )
            };
            if ok != 0 && ret_len >= 3 {
                let first_mount = decode_utf16le(unsafe {
                    std::slice::from_raw_parts(
                        paths_buf.as_ptr().cast::<u8>(),
                        (ret_len as usize).min(paths_buf.len()) * 2,
                    )
                });
                if let Some(letter) = extract_drive_letter(&first_mount) {
                    if let (Some(lb), Some(rb)) = (vol_name.find('{'), vol_name.find('}')) {
                        if lb < rb {
                            let guid = vol_name[lb..=rb].to_ascii_lowercase();
                            map.guid_to_drive.insert(guid, format!("{letter}:"));
                        }
                    }
                }
            }
            vol_buf.fill(0);
            let next_ok =
                unsafe { FindNextVolumeW(vh.0, vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
            if next_ok == 0 {
                break;
            }
        }
    }

    map
}

fn decompress_mam_prefetch(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 16 || &raw[0..3] != b"MAM" {
        return None;
    }
    let uncomp_sz = u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
    if !(256..=16 * 1024 * 1024).contains(&uncomp_sz) {
        return None;
    }
    let data_off = if (raw[3] & 0x80) != 0 {
        12usize
    } else {
        8usize
    };
    if data_off >= raw.len() {
        return None;
    }
    let mut ws_buf_sz = 0u32;
    let mut ws_frag_sz = 0u32;
    let st1 = unsafe {
        RtlGetCompressionWorkSpaceSize(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            &mut ws_buf_sz,
            &mut ws_frag_sz,
        )
    };
    if st1 != 0 || ws_frag_sz > 16 * 1024 * 1024 {
        return None;
    }
    let ws_len = (ws_buf_sz.max(ws_frag_sz) as usize).clamp(8192, 16 * 1024 * 1024);
    let mut workspace = vec![0u8; ws_len];
    let mut out = vec![0u8; uncomp_sz];
    let mut final_sz = 0u32;
    let st2 = unsafe {
        RtlDecompressBufferEx(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            out.as_mut_ptr(),
            uncomp_sz as u32,
            raw[data_off..].as_ptr(),
            (raw.len() - data_off) as u32,
            &mut final_sz,
            workspace.as_mut_ptr().cast(),
        )
    };
    if st2 == 0 && (final_sz as usize) >= 224 {
        out.truncate(final_sz as usize);
        Some(out)
    } else {
        None
    }
}

fn find_matching_vss_shadows(letter: &str) -> Vec<String> {
    let Some(target_serial) = volume_serial(&format!("{letter}:\\")) else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for idx in 1..=64u32 {
        let root = format!("\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy{idx}\\");
        if volume_serial(&root) == Some(target_serial) {
            matched.push(root);
        }
    }
    matched.reverse(); // Newest shadow copies first.
    matched
}

fn vss_relative_path(shadow_root: &str, abs_path: &str) -> Option<PathBuf> {
    if abs_path.len() < 4
        || abs_path.as_bytes()[1] != b':'
        || !matches!(abs_path.as_bytes()[2], b'\\' | b'/')
    {
        return None;
    }
    let rel = abs_path[3..].trim_start_matches(['\\', '/']);
    if rel.is_empty() {
        return None;
    }
    let p = PathBuf::from(format!("{shadow_root}{rel}"));
    p.is_file().then_some(p)
}

fn dir_contains_live_exe(dir: &Path, depth: usize) -> bool {
    if depth > 2 || platform::reparse(dir) {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten().take(80) {
        let p = entry.path();
        if platform::reparse(&p) {
            continue;
        }
        if p.is_file() {
            if p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("exe"))
                == Some(true)
            {
                let stem = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !stem.starts_with("unins") && stem != "uninstall" && stem != "crashpad_handler" {
                    return true;
                }
            }
        } else if p.is_dir() && depth < 2 && dir_contains_live_exe(&p, depth + 1) {
            return true;
        }
    }
    false
}

fn dir_size_bounded(dir: &Path, max_depth: usize, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut visited = 0usize;
    fn walk(
        dir: &Path,
        depth: usize,
        max_depth: usize,
        max_entries: usize,
        visited: &mut usize,
        total: &mut u64,
    ) {
        if depth > max_depth || *visited >= max_entries || platform::reparse(dir) {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if *visited >= max_entries {
                break;
            }
            *visited += 1;
            let p = entry.path();
            if platform::reparse(&p) {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    *total = total.saturating_add(meta.len());
                } else if meta.is_dir() && depth < max_depth {
                    walk(&p, depth + 1, max_depth, max_entries, visited, total);
                }
            }
        }
    }
    walk(dir, 0, max_depth, max_entries, &mut visited, &mut total);
    total
}

struct InstalledAppIndex {
    keys: HashSet<String>,
    exe_stems: HashSet<String>,
}

impl InstalledAppIndex {
    fn add_name(&mut self, raw: &str) {
        let k = canonical_app_key(raw);
        if k.len() >= 2 {
            self.keys.insert(k);
        }
    }

    fn add_exe(&mut self, path: &str) {
        if let Some(stem) = Path::new(path).file_stem().and_then(|s| s.to_str()) {
            let sl = stem.to_ascii_lowercase();
            if sl.len() >= 2 {
                self.exe_stems.insert(sl);
            }
        }
        self.add_name(path);
    }

    fn build(vol_map: &VolumeMap) -> Self {
        let mut idx = Self {
            keys: HashSet::new(),
            exe_stems: HashSet::new(),
        };

        // 1. Live Uninstall entries
        let uninstall_roots = [
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
            (
                HKEY_CURRENT_USER,
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            ),
        ];
        for (hive, sub) in uninstall_roots {
            let Some(rk) = open_reg(hive, sub) else {
                continue;
            };
            for child in reg_enum_subkeys(rk.0) {
                let Some(ck) = open_reg(hive, &format!("{sub}\\{child}")) else {
                    continue;
                };
                let display = reg_query_string(ck.0, "DisplayName");
                let install_loc = reg_query_string(ck.0, "InstallLocation")
                    .map(|s| s.trim_matches('"').to_owned());
                let icon_exe =
                    reg_query_string(ck.0, "DisplayIcon").and_then(|s| clean_exe_from_command(&s));
                let uninst_exe = reg_query_string(ck.0, "UninstallString")
                    .and_then(|s| clean_exe_from_command(&s));

                let exe_exists = icon_exe.as_deref().is_some_and(|p| Path::new(p).exists())
                    || uninst_exe.as_deref().is_some_and(|p| Path::new(p).exists());
                let dir_exists = install_loc
                    .as_deref()
                    .is_some_and(|d| !d.is_empty() && Path::new(d).is_dir());

                if exe_exists || dir_exists {
                    if let Some(ref d) = display {
                        idx.add_name(d);
                    }
                    if let Some(ref p) = icon_exe {
                        idx.add_exe(p);
                    }
                    if let Some(ref d) = install_loc {
                        if let Some(fname) = Path::new(d).file_name().and_then(|s| s.to_str()) {
                            idx.add_name(fname);
                        }
                    }
                }
            }
        }

        // 2. Live App Paths
        for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            let sub = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
            let Some(rk) = open_reg(hive, sub) else {
                continue;
            };
            for child in reg_enum_subkeys(rk.0) {
                let Some(ck) = open_reg(hive, &format!("{sub}\\{child}")) else {
                    continue;
                };
                if let Some(raw) = reg_query_string(ck.0, "") {
                    if let Some(exe) = clean_exe_from_command(&raw) {
                        if Path::new(&exe).exists() {
                            idx.add_exe(&exe);
                            idx.add_name(&child);
                        }
                    }
                }
            }
        }

        // 3. Top-level directories in Program Files / Games libraries on fixed drives
        let mut drive_letters: HashSet<String> = HashSet::new();
        drive_letters.insert(
            vol_map
                .system_drive
                .trim_end_matches(':')
                .to_ascii_uppercase(),
        );
        for d in vol_map.serial_to_drive.values() {
            drive_letters.insert(d.trim_end_matches(':').to_ascii_uppercase());
        }
        for dl in drive_letters {
            for rel in [
                "Program Files",
                "Program Files (x86)",
                "Games",
                "SteamLibrary\\steamapps\\common",
                "Program Files (x86)\\Steam\\steamapps\\common",
                "Epic Games",
                "Riot Games",
                "XboxGames",
            ] {
                let dir = PathBuf::from(format!("{dl}:\\{rel}"));
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten().take(300) {
                    let p = entry.path();
                    if p.is_dir() {
                        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                            idx.add_name(name);
                        }
                    }
                }
            }
        }

        // 4. LocalAppData\Programs live installs
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let progs = PathBuf::from(format!("{local}\\Programs"));
            if let Ok(entries) = std::fs::read_dir(&progs) {
                for entry in entries.flatten().take(200) {
                    let p = entry.path();
                    if p.is_dir() && dir_contains_live_exe(&p, 0) {
                        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                            idx.add_name(name);
                        }
                    }
                }
            }
        }

        idx
    }

    fn is_installed_name(&self, name: &str) -> bool {
        let k = canonical_app_key(name);
        if k.len() >= 2 && self.keys.contains(&k) {
            return true;
        }
        let stem = Path::new(name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(name)
            .to_ascii_lowercase();
        self.exe_stems.contains(&stem)
    }
}

fn is_os_or_runtime_appdata_folder(folder_name: &str) -> bool {
    let nl = folder_name.trim().to_ascii_lowercase();
    if nl.len() < 3 || nl.starts_with('.') || nl.starts_with('{') || nl.starts_with('$') {
        return true;
    }
    const BLOCKED: &[&str] = &[
        "microsoft",
        "windows",
        "packages",
        "temp",
        "cache",
        "caches",
        "crashdumps",
        "d3dscache",
        "elevateddiagnostics",
        "fontcache",
        "history",
        "iconcache",
        "inetcache",
        "inetsrv",
        "local",
        "locallow",
        "low",
        "package cache",
        "peerdistrepub",
        "publishers",
        "squirreltemp",
        "temporary internet files",
        "virtualstore",
        "windowsapps",
        "assembly",
        "common files",
        "complus applications",
        "dotnet",
        "drivers",
        "intel",
        "amd",
        "nvidia",
        "nvidia corporation",
        "realtek",
        "qualcomm",
        "broadcom",
        "khronos",
        "vulkan",
        "directx",
        "opengl",
        "pip",
        "npm",
        "npm-cache",
        "yarn",
        "pnpm",
        "cargo",
        "rustup",
        "go-build",
        "node-gyp",
        "nuget",
        "uv",
        "ms-playwright",
        "default",
        "public",
        "all users",
        "usoprivate",
        "usoshared",
        "ssh",
        "gnupg",
        "identities",
        "cef",
        "electron",
        "squirrel",
        "updater",
        "diagnostics",
        "telemetry",
        "logs",
        "backup",
        "backups",
        "ssd-sentinel",
        "ssdsentinel",
        "programs",
        "connecteddevicesplatform",
        "comms",
        "dbg",
        "speech",
        "placeholderTileLogoFolder",
        "placeholdertilelogofolder",
        "servicehub",
        "application data",
        "start menu",
        "desktop",
        "documents",
        "downloads",
        "recent",
        "sendto",
        "templates",
        "favorites",
        "links",
    ];
    if BLOCKED.contains(&nl.as_str()) {
        return true;
    }
    nl.starts_with("regid.")
        || nl.starts_with("microsoft.")
        || nl.starts_with("windows.")
        || nl.ends_with("cache")
        || nl.ends_with("temp")
        || nl.ends_with("updater")
}

fn collect_hkcu_software_keys() -> (HashSet<String>, Vec<(String, String)>) {
    let mut key_set = HashSet::new();
    let mut missing_paths = Vec::new();
    let Some(sw) = open_reg(HKEY_CURRENT_USER, "Software") else {
        return (key_set, missing_paths);
    };
    const SKIP_SW: &[&str] = &[
        "classes",
        "clients",
        "microsoft",
        "policies",
        "registeredapplications",
        "odbc",
        "wow6432node",
        "appdatalow",
        "intel",
        "amd",
        "nvidia corporation",
        "realtek",
        "khronos",
        "ssd-sentinel",
    ];
    for child in reg_enum_subkeys(sw.0).into_iter().take(400) {
        let cl = child.to_ascii_lowercase();
        if SKIP_SW.contains(&cl.as_str()) || cl.len() < 3 {
            continue;
        }
        let canon = canonical_app_key(&child);
        if canon.len() >= 2 {
            key_set.insert(canon);
        }
        if let Some(ck) = open_reg(HKEY_CURRENT_USER, &format!("Software\\{child}")) {
            for val_name in [
                "InstallPath",
                "InstallLocation",
                "InstallDir",
                "Path",
                "ExePath",
            ] {
                if let Some(raw_val) = reg_query_string(ck.0, val_name) {
                    if let Some(exe) = clean_exe_from_command(&raw_val) {
                        if !Path::new(&exe).exists() {
                            missing_paths.push((exe, child.clone()));
                            break;
                        }
                    }
                }
            }
        }
    }
    (key_set, missing_paths)
}

#[allow(clippy::too_many_arguments)]
fn fuse_trace(
    map: &mut HashMap<String, ForensicAppTrace>,
    counts: &mut HashMap<String, usize>,
    source_tag: &str,
    exe_path: String,
    friendly_name: Option<String>,
    publisher: Option<String>,
    run_count: Option<u32>,
    last_run_at: Option<String>,
    is_game: bool,
    default_letter: &str,
) {
    if is_noise_app_exe(&exe_path, friendly_name.as_deref()) {
        return;
    }
    let drive_letter =
        extract_drive_letter(&exe_path).unwrap_or_else(|| default_letter.to_ascii_uppercase());
    let install_dir = extract_install_dir(&exe_path);
    let key = exe_path.to_ascii_lowercase();
    *counts.entry(source_tag.to_owned()).or_insert(0) += 1;
    let display = friendly_name
        .clone()
        .filter(|s| s.trim().len() >= 2)
        .map(|s| clean_app_display_name(&s, &exe_path))
        .unwrap_or_else(|| friendly_name_from_path(&exe_path));

    let entry = map.entry(key).or_insert_with(|| ForensicAppTrace {
        name: display.clone(),
        exe_path,
        publisher: publisher.clone(),
        sources: Vec::new(),
        run_count,
        last_run_at: last_run_at.clone(),
        vss_path: None,
        drive_letter,
        is_game,
        install_dir,
        appdata_paths: Vec::new(),
        leftover_bytes: 0,
    });
    if !entry.sources.iter().any(|s| s == source_tag) {
        entry.sources.push(source_tag.to_owned());
    }
    if entry.publisher.is_none() && publisher.is_some() {
        entry.publisher = publisher;
    }
    if friendly_name.is_some() && display.len() > entry.name.len() {
        entry.name = display;
    }
    if is_game {
        entry.is_game = true;
    }
    if let Some(rc) = run_count {
        entry.run_count = Some(entry.run_count.unwrap_or(0).max(rc));
    }
    if let Some(ts) = last_run_at {
        if entry.last_run_at.as_deref().unwrap_or("") < ts.as_str() {
            entry.last_run_at = Some(ts);
        }
    }
}

pub fn collect_windows_forensics(letter: &str) -> ForensicSweep {
    let mut sweep = ForensicSweep::default();
    let selected_upper = letter.trim().trim_end_matches(':').to_ascii_uppercase();
    let selected_prefix = format!("{selected_upper}:\\").to_ascii_lowercase();
    let mut map: HashMap<String, ForensicAppTrace> = HashMap::new();
    let vol_map = build_volume_map();
    let sys_drive = vol_map.system_drive.clone();
    let sys_letter = sys_drive.trim_end_matches(':').to_ascii_uppercase();
    let installed_index = InstalledAppIndex::build(&vol_map);

    // 1. AppCompatCache (ShimCache 10ts) — collect across ALL local drive letters!
    if let Some(key) = open_reg(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
    ) {
        if let Some((_, bin)) = reg_query_bytes(key.0, "AppCompatCache") {
            for (raw_path, mtime) in parse_shimcache_10ts(&bin) {
                let Some(path) = normalize_windows_path(&raw_path, &vol_map, None) else {
                    continue;
                };
                if path.to_ascii_lowercase().ends_with(".exe") && !Path::new(&path).exists() {
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "ShimCache",
                        path,
                        None,
                        None,
                        None,
                        mtime,
                        false,
                        &selected_upper,
                    );
                }
            }
        }
    }

    // 2. UserAssist (ROT13 + 72B run count & timestamp) — all local drives
    if let Some(ua_root) = open_reg(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
    ) {
        for guid in reg_enum_subkeys(ua_root.0) {
            let count_path = format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{guid}\\Count"
            );
            let Some(cnt_key) = open_reg(HKEY_CURRENT_USER, &count_path) else {
                continue;
            };
            let mut idx = 0u32;
            loop {
                let mut nbuf = [0u16; 512];
                let mut nlen = nbuf.len() as u32;
                let mut dbuf = [0u8; 256];
                let mut dlen = dbuf.len() as u32;
                let mut vtype = 0u32;
                let rc = unsafe {
                    RegEnumValueW(
                        cnt_key.0,
                        idx,
                        nbuf.as_mut_ptr(),
                        &mut nlen,
                        null_mut(),
                        &mut vtype,
                        dbuf.as_mut_ptr(),
                        &mut dlen,
                    )
                };
                if rc == 234 {
                    idx += 1;
                    continue;
                }
                if rc != 0 {
                    break;
                }
                idx += 1;
                let encoded = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                let decoded_raw = rot13_decode(&encoded);
                let Some(decoded) = normalize_windows_path(&decoded_raw, &vol_map, None) else {
                    continue;
                };
                if decoded.to_ascii_lowercase().ends_with(".exe") && !Path::new(&decoded).exists() {
                    let (runs, last_ts) = parse_userassist_72(&dbuf[..dlen as usize])
                        .map(|(r, t)| (Some(r), t))
                        .unwrap_or((None, None));
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "UserAssist",
                        decoded,
                        None,
                        None,
                        runs,
                        last_ts,
                        false,
                        &selected_upper,
                    );
                }
            }
        }
    }

    // 3. BAM / DAM (Background Activity Moderator) — full \Device\HarddiskVolumeN mapping
    for svc in ["bam", "dam"] {
        let base = format!("SYSTEM\\CurrentControlSet\\Services\\{svc}\\State\\UserSettings");
        let Some(root_k) = open_reg(HKEY_LOCAL_MACHINE, &base) else {
            continue;
        };
        for sid in reg_enum_subkeys(root_k.0) {
            let Some(sk) = open_reg(HKEY_LOCAL_MACHINE, &format!("{base}\\{sid}")) else {
                continue;
            };
            let mut idx = 0u32;
            loop {
                let mut nbuf = [0u16; 512];
                let mut nlen = nbuf.len() as u32;
                let mut dbuf = [0u8; 64];
                let mut dlen = dbuf.len() as u32;
                let mut vtype = 0u32;
                let rc = unsafe {
                    RegEnumValueW(
                        sk.0,
                        idx,
                        nbuf.as_mut_ptr(),
                        &mut nlen,
                        null_mut(),
                        &mut vtype,
                        dbuf.as_mut_ptr(),
                        &mut dlen,
                    )
                };
                if rc == 234 {
                    idx += 1;
                    continue;
                }
                if rc != 0 {
                    break;
                }
                idx += 1;
                let raw_kpath = String::from_utf16_lossy(&nbuf[..nlen as usize]);
                let Some(dos_path) = normalize_windows_path(&raw_kpath, &vol_map, None) else {
                    continue;
                };
                if dos_path.to_ascii_lowercase().ends_with(".exe") && !Path::new(&dos_path).exists()
                {
                    let last_ts = if dlen >= 8 {
                        let ft = i64::from_le_bytes(dbuf[0..8].try_into().unwrap_or([0; 8]));
                        filetime_to_rfc3339(ft)
                    } else {
                        None
                    };
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "BAM",
                        dos_path,
                        None,
                        None,
                        None,
                        last_ts,
                        false,
                        &selected_upper,
                    );
                }
            }
        }
    }

    // 4. Windows Firewall Rules (survive long after uninstall/deletion!)
    if let Some(fw_key) = open_reg(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
    ) {
        let mut idx = 0u32;
        loop {
            let mut nbuf = [0u16; 256];
            let mut nlen = nbuf.len() as u32;
            let mut dbuf = [0u8; 4096];
            let mut dlen = dbuf.len() as u32;
            let mut vtype = 0u32;
            let rc = unsafe {
                RegEnumValueW(
                    fw_key.0,
                    idx,
                    nbuf.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    &mut vtype,
                    dbuf.as_mut_ptr(),
                    &mut dlen,
                )
            };
            if rc == 234 && idx < 4096 {
                idx += 1;
                continue;
            }
            if rc != 0 || idx >= 4096 {
                break;
            }
            idx += 1;
            if vtype != 1 && vtype != 2 {
                continue;
            }
            let rule_str = decode_utf16le(&dbuf[..dlen as usize]);
            if let Some((exe_path, friendly)) = parse_firewall_rule_value(&rule_str, &vol_map) {
                if !Path::new(&exe_path).exists() {
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "Güvenlik Duvarı",
                        exe_path,
                        friendly,
                        None,
                        None,
                        None,
                        false,
                        &selected_upper,
                    );
                }
            }
        }
    }

    // 5. GameConfigStore (HKCU\System\GameConfigStore\Children\* — catches games & fullscreen apps!)
    if let Some(gcs_root) = open_reg(HKEY_CURRENT_USER, "System\\GameConfigStore\\Children") {
        for child in reg_enum_subkeys(gcs_root.0).into_iter().take(1500) {
            let Some(ck) = open_reg(
                HKEY_CURRENT_USER,
                &format!("System\\GameConfigStore\\Children\\{child}"),
            ) else {
                continue;
            };
            let Some(matched_exe) = reg_query_string(ck.0, "MatchedExeFullPath") else {
                continue;
            };
            let title = reg_query_string(ck.0, "TitleName");
            if let Some(parsed) = parse_game_config_entry(&matched_exe, title.as_deref(), &vol_map)
            {
                if !Path::new(&parsed.exe_path).exists() {
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "GameConfigStore",
                        parsed.exe_path,
                        parsed.title,
                        None,
                        None,
                        None,
                        parsed.is_game,
                        &selected_upper,
                    );
                }
            }
        }
    }

    // 6. Windows 10/11 Prefetch (MAM XPRESS-Huffman + SCCA v30/v31 + .pf filename fallback!)
    let pf_dir = PathBuf::from(format!("{sys_drive}\\Windows\\Prefetch"));
    if let Ok(entries) = std::fs::read_dir(&pf_dir) {
        for entry in entries.flatten().take(1500) {
            let p = entry.path();
            if p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("pf"))
                != Some(true)
            {
                continue;
            }
            let pf_mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(system_time_to_rfc3339);
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();

            let parsed_scca = std::fs::read(&p).ok().and_then(|raw| {
                let uncomp = if raw.starts_with(b"MAM") {
                    decompress_mam_prefetch(&raw)
                } else if raw.len() > 8 && &raw[4..8] == b"SCCA" {
                    Some(raw)
                } else {
                    None
                };
                uncomp.as_deref().and_then(parse_prefetch_scca)
            });

            if let Some(scca) = parsed_scca {
                let ts = scca.last_run_at.clone().or_else(|| pf_mtime.clone());
                if let Some(raw_full) = scca.full_path.as_deref() {
                    if let Some(dos_path) = normalize_windows_path(raw_full, &vol_map, None) {
                        if dos_path.to_ascii_lowercase().ends_with(".exe")
                            && !Path::new(&dos_path).exists()
                        {
                            fuse_trace(
                                &mut map,
                                &mut sweep.source_counts,
                                "Prefetch",
                                dos_path,
                                None,
                                None,
                                Some(scca.run_count),
                                ts,
                                false,
                                &selected_upper,
                            );
                        }
                        continue;
                    }
                }
                // Full path was absent or belonged to an unmapped volume: use exe_name fallback
                // ONLY when confirmed NOT currently installed!
                if !is_noise_app_exe(&scca.exe_name, None)
                    && !installed_index.is_installed_name(&scca.exe_name)
                {
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "Prefetch",
                        scca.exe_name,
                        None,
                        None,
                        Some(scca.run_count),
                        ts,
                        false,
                        &sys_letter,
                    );
                }
            } else if let Some(fb) = parse_prefetch_filename_fallback(&fname, pf_mtime) {
                if !is_noise_app_exe(&fb.exe_name, None)
                    && !installed_index.is_installed_name(&fb.exe_name)
                {
                    fuse_trace(
                        &mut map,
                        &mut sweep.source_counts,
                        "Prefetch",
                        fb.exe_name,
                        None,
                        None,
                        Some(fb.run_count),
                        fb.last_run_at,
                        false,
                        &sys_letter,
                    );
                }
            }
        }
    }

    // 7. Revo / BCUninstaller Style Orphaned Uninstall & App Paths Keys (all local drives)
    let uninstall_roots = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];
    for (hive, sub) in uninstall_roots {
        let Some(rk) = open_reg(hive, sub) else {
            continue;
        };
        for child in reg_enum_subkeys(rk.0) {
            let Some(ck) = open_reg(hive, &format!("{sub}\\{child}")) else {
                continue;
            };
            if reg_query_u32(ck.0, "SystemComponent") == Some(1)
                || reg_query_string(ck.0, "ParentKeyName").is_some()
            {
                continue;
            }
            let display = reg_query_string(ck.0, "DisplayName");
            let publisher = reg_query_string(ck.0, "Publisher");
            let install_loc = reg_query_string(ck.0, "InstallLocation")
                .map(|s| s.trim_matches('"').trim_end_matches('\\').to_owned());
            let icon_exe =
                reg_query_string(ck.0, "DisplayIcon").and_then(|s| clean_exe_from_command(&s));
            let uninst_exe =
                reg_query_string(ck.0, "UninstallString").and_then(|s| clean_exe_from_command(&s));
            let cand_exe = icon_exe.or(uninst_exe).or_else(|| {
                install_loc.as_ref().and_then(|dir| {
                    if dir.is_empty() {
                        return None;
                    }
                    display.as_ref().map(|name| {
                        format!(
                            "{dir}\\{}.exe",
                            name.split_whitespace().next().unwrap_or("app")
                        )
                    })
                })
            });
            let Some(raw_exe) = cand_exe else {
                continue;
            };
            let Some(exe_path) = normalize_windows_path(&raw_exe, &vol_map, None) else {
                continue;
            };
            let missing_exe = !Path::new(&exe_path).exists();
            let dir_still_live = install_loc
                .as_deref()
                .filter(|d| !d.is_empty())
                .is_some_and(|d| Path::new(d).is_dir() && dir_contains_live_exe(Path::new(d), 0));
            if missing_exe && !dir_still_live {
                fuse_trace(
                    &mut map,
                    &mut sweep.source_counts,
                    "Yetim Kayıt",
                    exe_path,
                    display,
                    publisher,
                    None,
                    None,
                    false,
                    &selected_upper,
                );
            }
        }
    }

    // App Paths orphaned check (all local drives)
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let sub = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
        let Some(rk) = open_reg(hive, sub) else {
            continue;
        };
        for child in reg_enum_subkeys(rk.0) {
            let Some(ck) = open_reg(hive, &format!("{sub}\\{child}")) else {
                continue;
            };
            let Some(raw_def) = reg_query_string(ck.0, "") else {
                continue;
            };
            let Some(raw_exe) = clean_exe_from_command(&raw_def) else {
                continue;
            };
            let Some(exe_path) = normalize_windows_path(&raw_exe, &vol_map, None) else {
                continue;
            };
            if !Path::new(&exe_path).exists() {
                fuse_trace(
                    &mut map,
                    &mut sweep.source_counts,
                    "App Paths",
                    exe_path,
                    None,
                    None,
                    None,
                    None,
                    false,
                    &selected_upper,
                );
            }
        }
    }

    // 8. Dead Start Menu & Desktop Shortcuts (User + Public Desktop, MS-SHLLINK `.lnk` parser)
    let mut lnk_roots = Vec::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        lnk_roots.push(PathBuf::from(format!("{up}\\Desktop")));
    }
    if let Ok(pub_dir) = std::env::var("PUBLIC") {
        lnk_roots.push(PathBuf::from(format!("{pub_dir}\\Desktop")));
    }
    if let Ok(ap) = std::env::var("APPDATA") {
        lnk_roots.push(PathBuf::from(format!(
            "{ap}\\Microsoft\\Windows\\Start Menu\\Programs"
        )));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        lnk_roots.push(PathBuf::from(format!(
            "{pd}\\Microsoft\\Windows\\Start Menu\\Programs"
        )));
    }
    for root_dir in lnk_roots {
        scan_lnk_dir(
            &root_dir,
            0,
            &vol_map,
            &selected_upper,
            &mut map,
            &mut sweep.source_counts,
        );
    }

    // 9. Orphaned AppData / ProgramData / LocalAppData\Programs + HKCU\Software correlation
    let (hkcu_sw_keys, hkcu_missing_exes) = collect_hkcu_software_keys();
    for (raw_exe, sw_name) in hkcu_missing_exes {
        if let Some(exe_path) = normalize_windows_path(&raw_exe, &vol_map, None) {
            if !Path::new(&exe_path).exists() {
                fuse_trace(
                    &mut map,
                    &mut sweep.source_counts,
                    "Kayıt Defteri",
                    exe_path,
                    Some(sw_name),
                    None,
                    None,
                    None,
                    false,
                    &selected_upper,
                );
            }
        }
    }

    let mut appdata_roots: Vec<(PathBuf, &str)> = Vec::new();
    if let Ok(ap) = std::env::var("APPDATA") {
        appdata_roots.push((PathBuf::from(ap), "AppData Kalıntısı"));
    }
    if let Ok(lap) = std::env::var("LOCALAPPDATA") {
        appdata_roots.push((
            PathBuf::from(format!("{lap}\\Programs")),
            "AppData Kalıntısı",
        ));
        appdata_roots.push((PathBuf::from(lap), "AppData Kalıntısı"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        appdata_roots.push((PathBuf::from(pd), "ProgramData Kalıntısı"));
    }

    let mut seen_appdata = HashSet::new();
    for (base_dir, scope) in appdata_roots {
        let Ok(entries) = std::fs::read_dir(&base_dir) else {
            continue;
        };
        for entry in entries.flatten().take(350) {
            let p = entry.path();
            if !p.is_dir() || platform::reparse(&p) {
                continue;
            }
            let Some(folder_name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if is_os_or_runtime_appdata_folder(folder_name) {
                continue;
            }
            let path_str = p.to_string_lossy().into_owned();
            if !seen_appdata.insert(path_str.to_ascii_lowercase()) {
                continue;
            }
            let has_live_exe = dir_contains_live_exe(&p, 0);
            let is_installed = has_live_exe || installed_index.is_installed_name(folder_name);
            let canon = canonical_app_key(folder_name);
            if canon.len() < 3 {
                continue;
            }
            let has_reg = hkcu_sw_keys.contains(&canon);
            let size_bytes = dir_size_bounded(&p, 4, 800);
            let modified_at = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(system_time_to_rfc3339);

            sweep.appdata_entries.push(AppDataEntry {
                folder_name: folder_name.to_owned(),
                path: path_str.clone(),
                size_bytes,
                scope: scope.to_owned(),
                is_installed,
                has_registry_key: has_reg,
                modified_at: modified_at.clone(),
            });

            // Standalone orphaned AppData/ProgramData candidate if truly uninstalled and meaningful
            if !is_installed && (size_bytes >= 16 * 1024 || (has_reg && size_bytes >= 4096)) {
                let already_traced = map.values().any(|t| {
                    canonical_app_key(&t.name) == canon || canonical_app_key(&t.exe_path) == canon
                });
                if !already_traced {
                    let key = path_str.to_ascii_lowercase();
                    *sweep.source_counts.entry(scope.to_owned()).or_insert(0) += 1;
                    let mut srcs = vec![scope.to_owned()];
                    if has_reg {
                        srcs.push("Kayıt Defteri".into());
                        *sweep
                            .source_counts
                            .entry("Kayıt Defteri".into())
                            .or_insert(0) += 1;
                    }
                    let clean_name = clean_app_display_name(folder_name, &path_str);
                    map.entry(key).or_insert_with(|| ForensicAppTrace {
                        exe_path: path_str.clone(),
                        name: clean_name,
                        publisher: None,
                        sources: srcs,
                        run_count: None,
                        last_run_at: modified_at,
                        vss_path: None,
                        drive_letter: extract_drive_letter(&path_str)
                            .unwrap_or_else(|| sys_letter.clone()),
                        is_game: false,
                        install_dir: None,
                        appdata_paths: vec![path_str],
                        leftover_bytes: size_bytes,
                    });
                }
            }
        }
    }

    // 10. Downloads folder installers (for correlation with deleted apps!)
    if let Ok(up) = std::env::var("USERPROFILE") {
        let dl_dir = PathBuf::from(format!("{up}\\Downloads"));
        if let Ok(entries) = std::fs::read_dir(&dl_dir) {
            for entry in entries.flatten().take(300) {
                let p = entry.path();
                if !p.is_file() || platform::reparse(&p) {
                    continue;
                }
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !matches!(ext.as_str(), "exe" | "msi" | "msix") {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.len() < 64 * 1024 {
                    continue;
                }
                let Some(file_name) = p.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let path_str = p.to_string_lossy().into_owned();
                if is_noise_app_exe(&path_str, None) {
                    continue;
                }
                sweep.downloads_installers.push(DownloadsInstaller {
                    drive_letter: extract_drive_letter(&path_str)
                        .unwrap_or_else(|| sys_letter.clone()),
                    path: path_str,
                    file_name: file_name.to_owned(),
                    size_bytes: meta.len(),
                    modified_at: meta.modified().ok().and_then(system_time_to_rfc3339),
                });
            }
        }
    }

    // 11. Hidden C:\Windows\Installer\*.msi Cache Scanner
    let inst_dir = PathBuf::from(format!("{sys_drive}\\Windows\\Installer"));
    if let Ok(entries) = std::fs::read_dir(&inst_dir) {
        let mut probe = vec![0u8; 64 * 1024];
        for entry in entries.flatten().take(120) {
            let p = entry.path();
            if p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("msi"))
                != Some(true)
            {
                continue;
            }
            let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if sz < 16 * 1024 {
                continue;
            }
            let got = File::open(&p)
                .and_then(|mut f| f.read(&mut probe))
                .unwrap_or(0);
            if got < 512 {
                continue;
            }
            let prod = crate::recovery::extract_utf16_version_field(&probe[..got], "ProductName")
                .unwrap_or_else(|| {
                    p.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("CachedInstaller")
                        .to_owned()
                });
            let pub_name =
                crate::recovery::extract_utf16_version_field(&probe[..got], "CompanyName");
            sweep.cached_msis.push(CachedMsiFile {
                msi_path: p.to_string_lossy().into_owned(),
                product_name: prod,
                publisher: pub_name,
                size_bytes: sz,
            });
            if sweep.cached_msis.len() >= 25 {
                break;
            }
        }
    }

    // 12. Volume Shadow Copy (VSS) Cross-Recovery Check (bypasses SSD TRIM!)
    let mut shadows_by_letter: HashMap<String, Vec<String>> = HashMap::new();
    let selected_shadows = find_matching_vss_shadows(&selected_upper);
    sweep.vss_shadows_found = selected_shadows.len();
    shadows_by_letter.insert(selected_upper.clone(), selected_shadows);
    if sys_letter != selected_upper {
        shadows_by_letter.insert(sys_letter.clone(), find_matching_vss_shadows(&sys_letter));
    }

    for trace in map.values_mut() {
        let Some(shadows) = shadows_by_letter.get(&trace.drive_letter) else {
            continue;
        };
        for shadow_root in shadows {
            if let Some(vp) = vss_relative_path(shadow_root, &trace.exe_path) {
                let sz = std::fs::metadata(&vp).map(|m| m.len()).unwrap_or(0);
                let vss_str = vp.to_string_lossy().into_owned();
                trace.vss_path = Some(vss_str.clone());
                if !trace.sources.iter().any(|s| s == "VSS Gölge Kopya") {
                    trace.sources.push("VSS Gölge Kopya".into());
                }
                *sweep
                    .source_counts
                    .entry("VSS Gölge Kopya".into())
                    .or_insert(0) += 1;
                sweep.vss_files.push(VssSnapshotFile {
                    original_path: trace.exe_path.clone(),
                    vss_path: vss_str,
                    size_bytes: sz,
                    modified_at: trace.last_run_at.clone(),
                    drive_letter: trace.drive_letter.clone(),
                });
                break;
            }
        }
    }

    // Also scan newest Shadow Copy's Downloads/Desktop/Documents for deleted user files on selected drive.
    if let (Some(newest_shadow), Ok(up)) = (
        shadows_by_letter
            .get(&selected_upper)
            .and_then(|v| v.first()),
        std::env::var("USERPROFILE"),
    ) {
        if up.to_ascii_lowercase().starts_with(&selected_prefix) {
            let rel_up = up[3..].trim_start_matches('\\');
            for sub in ["Downloads", "Desktop", "Documents"] {
                let shadow_sub = PathBuf::from(format!("{newest_shadow}{rel_up}\\{sub}"));
                let Ok(entries) = std::fs::read_dir(&shadow_sub) else {
                    continue;
                };
                for entry in entries.flatten().take(200) {
                    let sp = entry.path();
                    if !sp.is_file() {
                        continue;
                    }
                    let Some(fname) = sp.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let live_p = PathBuf::from(format!("{up}\\{sub}\\{fname}"));
                    if !live_p.exists() {
                        let sz = std::fs::metadata(&sp).map(|m| m.len()).unwrap_or(0);
                        if sz > 0 {
                            sweep.vss_files.push(VssSnapshotFile {
                                original_path: live_p.to_string_lossy().into_owned(),
                                vss_path: sp.to_string_lossy().into_owned(),
                                size_bytes: sz,
                                modified_at: None,
                                drive_letter: selected_upper.clone(),
                            });
                            if sweep.vss_files.len() >= 100 {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut traces: Vec<ForensicAppTrace> = map.into_values().collect();
    traces.sort_by(|a, b| {
        let a_sel = a.drive_letter.eq_ignore_ascii_case(&selected_upper);
        let b_sel = b.drive_letter.eq_ignore_ascii_case(&selected_upper);
        b.vss_path
            .is_some()
            .cmp(&a.vss_path.is_some())
            .then_with(|| b_sel.cmp(&a_sel))
            .then_with(|| b.sources.len().cmp(&a.sources.len()))
            .then_with(|| b.run_count.unwrap_or(0).cmp(&a.run_count.unwrap_or(0)))
            .then_with(|| b.last_run_at.cmp(&a.last_run_at))
    });
    traces.truncate(MAX_FORENSIC_APPS);
    sweep.traces = traces;
    sweep
}

fn scan_lnk_dir(
    dir: &Path,
    depth: usize,
    vol_map: &VolumeMap,
    selected_upper: &str,
    map: &mut HashMap<String, ForensicAppTrace>,
    counts: &mut HashMap<String, usize>,
) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(200) {
        let p = entry.path();
        if p.is_dir() {
            scan_lnk_dir(&p, depth + 1, vol_map, selected_upper, map, counts);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("lnk"))
            == Some(true)
        {
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            if let Some(raw_target) = parse_lnk_target_path(&bytes) {
                let Some(target) = normalize_windows_path(&raw_target, vol_map, None) else {
                    continue;
                };
                if target.to_ascii_lowercase().ends_with(".exe") && !Path::new(&target).exists() {
                    let friendly = p.file_stem().and_then(|s| s.to_str()).map(str::to_owned);
                    fuse_trace(
                        map,
                        counts,
                        "Kırık Kısayol (.lnk)",
                        target,
                        friendly,
                        None,
                        None,
                        None,
                        false,
                        selected_upper,
                    );
                }
            }
        }
    }
}

#[repr(C)]
struct ReadUsnJournalDataV0 {
    start_usn: i64,
    reason_mask: u32,
    return_only_on_close: u32,
    timeout: u64,
    bytes_to_wait_for: u64,
    usn_journal_id: u64,
}

pub fn read_usn_deleted_records(letter: &str, max_records: usize) -> Vec<UsnDeletedRecord> {
    let w = wide(&format!("\\\\.\\{letter}:"));
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let vh = WinHandle(h);
    let mut qbuf = [0u8; 64];
    let mut qret = 0u32;
    let qok = unsafe {
        DeviceIoControl(
            vh.0,
            FSCTL_QUERY_USN_JOURNAL,
            null(),
            0,
            qbuf.as_mut_ptr().cast(),
            qbuf.len() as u32,
            &mut qret,
            null_mut(),
        )
    };
    if qok == 0 || qret < 24 {
        return Vec::new();
    }
    let journal_id = u64::from_le_bytes(qbuf[0..8].try_into().unwrap_or([0; 8]));
    let first_usn = i64::from_le_bytes(qbuf[8..16].try_into().unwrap_or([0; 8]));
    let next_usn = i64::from_le_bytes(qbuf[16..24].try_into().unwrap_or([0; 8]));
    let mut cursor_usn = first_usn.max(next_usn.saturating_sub(64 * 1024 * 1024));

    let mut out_buf = vec![0u8; 256 * 1024];
    let mut results = Vec::new();
    for _ in 0..96 {
        if results.len() >= max_records || cursor_usn >= next_usn {
            break;
        }
        let req = ReadUsnJournalDataV0 {
            start_usn: cursor_usn,
            reason_mask: 0x0000_0200, // USN_REASON_FILE_DELETE
            return_only_on_close: 0,
            timeout: 0,
            bytes_to_wait_for: 0,
            usn_journal_id: journal_id,
        };
        let mut got = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                vh.0,
                FSCTL_READ_USN_JOURNAL,
                (&req as *const ReadUsnJournalDataV0).cast(),
                std::mem::size_of::<ReadUsnJournalDataV0>() as u32,
                out_buf.as_mut_ptr().cast(),
                out_buf.len() as u32,
                &mut got,
                null_mut(),
            )
        };
        if ok == 0 || got <= 8 {
            break;
        }
        let next_cursor = i64::from_le_bytes(out_buf[0..8].try_into().unwrap_or([0; 8]));
        results.extend(parse_usn_records_v2(&out_buf[8..got as usize]));
        if next_cursor <= cursor_usn {
            break;
        }
        cursor_usn = next_cursor;
    }
    results.reverse(); // Newest deletions first.
    results.truncate(max_records);
    results
}
