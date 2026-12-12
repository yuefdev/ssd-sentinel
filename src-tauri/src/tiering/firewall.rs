use std::path::{Component, Path, PathBuf};

const FORBIDDEN_COMPONENTS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "appdata",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "perflogs",
    "msocache",
    "config.msi",
    "ssd-sentinel-arsiv",
    ".ssd-sentinel-quarantine",
    "$windows.~bt",
    "$windows.~ws",
    "$sysreset",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log",
    "dumpstack.log.tmp",
    "bootmgr",
    "bootnxt",
    "ntuser.dat",
    "usrclass.dat",
];

/// Returns `true` only when `path` exists on disk and is a reparse point / symlink.
/// Unlike `platform::reparse`, nonexistent synthetic paths return `false` so pure
/// scoring functions can evaluate paths without requiring them on disk.
pub(super) fn is_existing_reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(super) fn has_forbidden_components(path: &Path, is_dir_hint: Option<bool>) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let no_verbatim = trimmed.strip_prefix("\\\\?\\").unwrap_or(trimmed);
    if trimmed.starts_with("//")
        || no_verbatim.starts_with("\\\\")
        || no_verbatim
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"unc\\") || p.eq_ignore_ascii_case(b"unc/"))
    {
        return true;
    }
    let body = if no_verbatim.len() >= 2
        && no_verbatim.as_bytes()[0].is_ascii_alphabetic()
        && no_verbatim.as_bytes()[1] == b':'
    {
        &no_verbatim[2..]
    } else {
        no_verbatim
    };
    let mut normals: Vec<String> = Vec::new();
    for seg in body.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let lower = seg.to_ascii_lowercase();
        if lower == ".."
            || FORBIDDEN_COMPONENTS.contains(&lower.as_str())
            || lower.starts_with("ssd-sentinel-")
            || lower.ends_with(".sentinel-moving")
        {
            return true;
        }
        normals.push(lower);
    }
    if normals.is_empty() {
        return true;
    }
    if matches!(normals[0].as_str(), "boot" | "efi" | "drivers") {
        return true;
    }
    if normals.len() == 1 && normals[0] == "users" {
        return true;
    }
    if is_dir_hint == Some(true) && normals.len() == 2 && normals[0] == "users" {
        return true;
    }
    if trimmed.starts_with('/') {
        let root_top = normals[0].as_str();
        if matches!(
            root_top,
            "bin"
                | "sbin"
                | "usr"
                | "lib"
                | "lib64"
                | "lib32"
                | "libx32"
                | "etc"
                | "boot"
                | "dev"
                | "proc"
                | "sys"
                | "run"
                | "root"
                | "snap"
                | "nix"
                | "ostree"
                | "srv"
                | "lost+found"
        ) {
            return true;
        }
        if root_top == "var"
            && (normals.len() == 1
                || (normals.len() >= 2 && matches!(normals[1].as_str(), "run" | "lock"))
                || (normals.len() >= 3
                    && normals[1] == "lib"
                    && matches!(normals[2].as_str(), "dpkg" | "pacman" | "rpm" | "systemd")))
        {
            return true;
        }
        if normals.len() == 1 && matches!(root_top, "home" | "mnt" | "media" | "tmp" | "opt") {
            return true;
        }
        if is_dir_hint == Some(true) && normals.len() == 2 && root_top == "home" {
            return true;
        }
    }
    false
}

/// Returns `true` if `path` or any existing ancestor directory (excluding volume roots)
/// is a symlink or NTFS reparse point / junction.
pub fn has_reparse_ancestor(path: &Path) -> bool {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            break;
        }
        if is_existing_reparse(anc) {
            return true;
        }
    }
    false
}

/// Returns `true` for top-level user-container directories (`C:\Users`, `C:\Users\<name>`,
/// `/home`, `/home/<name>`) that must never be moved or deleted themselves, but may be
/// traversed to inspect user files inside them.
pub(super) fn is_traversal_only_container(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let no_verbatim = trimmed.strip_prefix("\\\\?\\").unwrap_or(trimmed);
    let body = if no_verbatim.len() >= 2
        && no_verbatim.as_bytes()[0].is_ascii_alphabetic()
        && no_verbatim.as_bytes()[1] == b':'
    {
        &no_verbatim[2..]
    } else {
        no_verbatim
    };
    let normals: Vec<String> = body
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(|seg| seg.to_ascii_lowercase())
        .collect();
    if normals.is_empty() || normals.len() > 2 {
        return false;
    }
    matches!(normals[0].as_str(), "users" | "home")
}

/// Strictly rejects forbidden Windows system/OS/dangerous paths, traversal (`..`),
/// bare drive roots, and existing reparse points / symlinks.
pub fn is_forbidden_path(path: &Path) -> bool {
    has_forbidden_components(path, None) || is_existing_reparse(path)
}

pub(super) fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

pub(crate) fn is_forbidden_in_test_sandbox(path: &Path, is_dir_hint: Option<bool>) -> bool {
    if path.components().any(|c| matches!(c, Component::ParentDir)) || is_existing_reparse(path) {
        return true;
    }
    let temp_raw = strip_verbatim(&std::env::temp_dir());
    let temp_canon = std::env::temp_dir()
        .canonicalize()
        .map(|p| strip_verbatim(&p))
        .unwrap_or_else(|_| temp_raw.clone());
    let norm = strip_verbatim(path);
    let canon = path
        .canonicalize()
        .map(|p| strip_verbatim(&p))
        .unwrap_or_else(|_| norm.clone());

    for candidate_temp in [&temp_canon, &temp_raw] {
        for candidate_path in [&canon, &norm] {
            if let Ok(rel) = candidate_path.strip_prefix(candidate_temp) {
                // Skip the single random `.tmpXXXX` directory created by `tempfile::tempdir()`
                // if present, and strictly validate all components beneath it.
                let mut comps = rel.components();
                if let Some(first) = comps.next() {
                    let first_str = first.as_os_str().to_string_lossy().to_ascii_lowercase();
                    if first_str.starts_with(".tmp") || first_str.starts_with("tmp") {
                        let sub: PathBuf = comps.collect();
                        if !sub.as_os_str().is_empty() {
                            return has_forbidden_components(&sub, is_dir_hint);
                        }
                    }
                }
                return has_forbidden_components(rel, is_dir_hint);
            }
        }
    }
    has_forbidden_components(path, is_dir_hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_blocks_unc_traversal_linux_sys_and_internal_staging() {
        assert!(is_forbidden_path(Path::new("")));
        assert!(is_forbidden_path(Path::new("\\\\server\\share\\file.bin")));
        assert!(is_forbidden_path(Path::new(
            "\\\\?\\UNC\\server\\share\\file.bin"
        )));
        assert!(is_forbidden_path(Path::new(
            "\\\\?\\unc\\server\\share\\file.bin"
        )));
        assert!(is_forbidden_path(Path::new("//server/share/file.bin")));
        assert!(is_forbidden_path(Path::new(
            "C:\\Games\\..\\Windows\\a.dll"
        )));
        assert!(is_forbidden_path(Path::new(
            "D:\\foo.sentinel-moving\\x.mp4"
        )));
        assert!(is_forbidden_path(Path::new("/etc/passwd")));
        assert!(is_forbidden_path(Path::new(" /etc/passwd")));
        assert!(is_forbidden_path(Path::new("\t/var/lib/pacman/local")));
        assert!(is_forbidden_path(Path::new("/var/lib/pacman/local")));
        assert!(is_forbidden_path(Path::new("/home")));
        assert!(has_forbidden_components(
            Path::new("/home/alice"),
            Some(true)
        ));
        assert!(!is_forbidden_path(Path::new("/home/alice/Videos/clip.mkv")));
        assert!(!has_forbidden_components(
            Path::new("\\\\?\\D:\\Media\\movie.mkv"),
            Some(false)
        ));
    }

    #[test]
    fn strip_verbatim_strips_windows_extended_prefix() {
        assert_eq!(
            strip_verbatim(Path::new("\\\\?\\C:\\Data\\a.txt")),
            PathBuf::from("C:\\Data\\a.txt")
        );
        assert_eq!(
            strip_verbatim(Path::new("/tmp/test.bin")),
            PathBuf::from("/tmp/test.bin")
        );
    }

    #[test]
    fn traversal_only_container_allows_user_roots_but_blocks_system() {
        assert!(is_traversal_only_container(Path::new("C:\\Users")));
        assert!(is_traversal_only_container(Path::new("C:\\Users\\alice")));
        assert!(is_traversal_only_container(Path::new("/home")));
        assert!(is_traversal_only_container(Path::new("/home/alice")));
        assert!(!is_traversal_only_container(Path::new("C:\\Windows")));
        assert!(!is_traversal_only_container(Path::new("/etc")));
        assert!(!is_traversal_only_container(Path::new(
            "/home/alice/Videos"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn has_reparse_ancestor_detects_symlink_parent() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(has_reparse_ancestor(&link.join("child.bin")));
        assert!(!has_reparse_ancestor(&real.join("child.bin")));
    }
}
