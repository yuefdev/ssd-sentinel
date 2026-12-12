use super::types::WslVhdxItem;
use super::{drive_letter, file_name_lower, meta_is_reparse, path_key, rfc3339, sha16};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

fn vhdx_drive_letter(path_str: &str) -> String {
    drive_letter(path_str).unwrap_or_default()
}

fn vhdx_item(path: &Path, kind: &str) -> Option<WslVhdxItem> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta_is_reparse(&meta) {
        return None;
    }
    let path_str = path.to_string_lossy().into_owned();
    let letter = vhdx_drive_letter(&path_str);
    Some(WslVhdxItem {
        id: format!("vhdx-{}", sha16(&path_key(&path_str))),
        name: path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        kind: kind.to_owned(),
        drive_letter: letter,
        size_bytes: meta.len(),
        modified_at: meta.modified().ok().map(rfc3339),
        path: path_str,
    })
}

fn local_app_data() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local").join("share"))
            })
    }
}

#[cfg(windows)]
fn lxss_base_paths() -> Vec<PathBuf> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        RRF_RT_REG_SZ,
    };

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Lxss");
    let mut root: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut root) } != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for index in 0..64u32 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                root,
                index,
                name.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        let mut buf = [0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        let value = wide("BasePath");
        let rc = unsafe {
            RegGetValueW(
                root,
                name.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if rc == 0 {
            let chars = (size as usize / 2).min(buf.len());
            let end = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
            let base = String::from_utf16_lossy(&buf[..end]);
            if !base.is_empty() {
                out.push(PathBuf::from(base.strip_prefix("\\\\?\\").unwrap_or(&base)));
            }
        }
    }
    unsafe {
        RegCloseKey(root);
    }
    out
}

#[cfg(not(windows))]
fn lxss_base_paths() -> Vec<PathBuf> {
    Vec::new()
}

/// Directories under which WSL / Docker Desktop VHDX (or Linux VM/container disk images) are recognized.
pub fn wsl_vhdx_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(base) = local_app_data() {
        roots.push(base.join("Docker").join("wsl"));
        roots.push(base.join("Packages"));
        roots.push(base.join("wsl"));
        #[cfg(target_os = "linux")]
        {
            roots.push(base.join("libvirt").join("images"));
            roots.push(base.join("gnome-boxes").join("images"));
            roots.push(base.join("containers").join("storage"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        roots.push(PathBuf::from("/var/lib/libvirt/images"));
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            roots.push(PathBuf::from(home).join("VirtualBox VMs"));
        }
    }
    roots.extend(lxss_base_paths());
    roots
}

pub(super) fn vhdx_candidates() -> Vec<(PathBuf, &'static str)> {
    let mut out: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(base) = local_app_data() {
        out.push((
            base.join("Docker")
                .join("wsl")
                .join("disk")
                .join("docker_data.vhdx"),
            "docker_vhdx",
        ));
        out.push((
            base.join("Docker")
                .join("wsl")
                .join("data")
                .join("ext4.vhdx"),
            "docker_vhdx",
        ));
        for (parent, tail) in [
            (base.join("Packages"), Some("LocalState")),
            (base.join("wsl"), None),
        ] {
            let Ok(read) = std::fs::read_dir(parent) else {
                continue;
            };
            for entry in read.flatten().take(500) {
                let mut candidate = entry.path();
                if let Some(tail) = tail {
                    candidate.push(tail);
                }
                candidate.push("ext4.vhdx");
                out.push((candidate, "wsl_vhdx"));
            }
        }
        #[cfg(target_os = "linux")]
        for vm_dir in [
            base.join("libvirt").join("images"),
            base.join("gnome-boxes").join("images"),
        ] {
            if let Ok(read) = std::fs::read_dir(vm_dir) {
                for entry in read.flatten().take(200) {
                    let p = entry.path();
                    if p.extension().is_some_and(|e| {
                        matches!(
                            e.to_string_lossy().to_ascii_lowercase().as_str(),
                            "qcow2" | "img" | "vdi" | "vhdx"
                        )
                    }) {
                        out.push((p, "vm_disk"));
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(read) = std::fs::read_dir("/var/lib/libvirt/images") {
            for entry in read.flatten().take(200) {
                let p = entry.path();
                if p.extension().is_some_and(|e| {
                    matches!(
                        e.to_string_lossy().to_ascii_lowercase().as_str(),
                        "qcow2" | "img" | "vdi" | "vhdx"
                    )
                }) {
                    out.push((p, "vm_disk"));
                }
            }
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let vbox = PathBuf::from(home).join("VirtualBox VMs");
            if let Ok(read) = std::fs::read_dir(vbox) {
                for vm in read.flatten().take(100) {
                    if let Ok(files) = std::fs::read_dir(vm.path()) {
                        for f in files.flatten().take(50) {
                            let p = f.path();
                            if p.extension().is_some_and(|e| {
                                e.eq_ignore_ascii_case("vdi") || e.eq_ignore_ascii_case("vmdk")
                            }) {
                                out.push((p, "vm_disk"));
                            }
                        }
                    }
                }
            }
        }
    }
    for base in lxss_base_paths() {
        out.push((base.join("ext4.vhdx"), "wsl_vhdx"));
    }
    out
}

pub(super) fn scan_wsl_vhdx_files(
    candidates: &[(PathBuf, &'static str)],
    letter: &str,
) -> Vec<WslVhdxItem> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (path, kind) in candidates {
        if let Some(item) = vhdx_item(path, kind) {
            let matches_vol = if letter.is_empty() {
                true
            } else if letter.starts_with('/') {
                letter == "/"
                    || item.path == letter
                    || item
                        .path
                        .starts_with(&format!("{}/", letter.trim_end_matches('/')))
            } else {
                item.drive_letter.eq_ignore_ascii_case(letter)
            };
            if matches_vol && seen.insert(path_key(&item.path)) {
                out.push(item);
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    out
}

/// Validates a `.vhdx` (or Linux `.qcow2`/`.img`/`.vdi`) path destined for compaction.
pub fn validate_wsl_vhdx_path_with_roots(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let text = raw.trim();
    if text.is_empty() || text.len() > 520 {
        return Err("VHDX yolu geçersiz.".into());
    }
    if text.contains("..")
        || text.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\r' | '\n'
                )
        })
    {
        return Err("VHDX yolu yasaklı karakter veya üst dizin içeriyor.".into());
    }
    let path = PathBuf::from(text);
    let name = file_name_lower(&path);
    let valid_linux_img = cfg!(target_os = "linux")
        && (name.ends_with(".qcow2")
            || name.ends_with(".img")
            || name.ends_with(".vdi")
            || matches!(name.as_str(), "ext4.vhdx" | "docker_data.vhdx"));
    if !matches!(name.as_str(), "ext4.vhdx" | "docker_data.vhdx") && !valid_linux_img {
        return Err("Yalnız WSL / Docker ext4.vhdx ve docker_data.vhdx sıkıştırılabilir.".into());
    }
    let meta = std::fs::symlink_metadata(&path).map_err(|_| "VHDX dosyası bulunamadı.")?;
    if meta_is_reparse(&meta) || !meta.is_file() {
        return Err("VHDX yolu normal bir dosya olmalıdır (reparse point reddedildi).".into());
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| "VHDX yolu çözümlenemedi.".to_owned())?;
    let canon_key = path_key(&canonical.to_string_lossy());
    let allowed = roots.iter().any(|root| {
        let base = root
            .canonicalize()
            .map(|c| path_key(&c.to_string_lossy()))
            .unwrap_or_else(|_| path_key(&root.to_string_lossy()));
        !base.is_empty() && canon_key.starts_with(&format!("{base}\\"))
    });
    if !allowed {
        return Err("VHDX dosyası tanınan WSL / Docker konumlarının dışında.".into());
    }
    let clean = canonical.to_string_lossy().into_owned();
    Ok(PathBuf::from(
        clean.strip_prefix("\\\\?\\").unwrap_or(&clean).to_owned(),
    ))
}

pub fn validate_wsl_vhdx_path(raw: &str) -> Result<PathBuf, String> {
    validate_wsl_vhdx_path_with_roots(raw, &wsl_vhdx_roots())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vhdx_drive_letter_drops_relative_paths() {
        assert_eq!(vhdx_drive_letter("relative/ext4.vhdx"), "");
        assert_eq!(vhdx_drive_letter("d:\\wsl\\ext4.vhdx"), "D");
        assert_eq!(vhdx_drive_letter("\\\\?\\E:\\docker\\data.vhdx"), "E");
    }
}
