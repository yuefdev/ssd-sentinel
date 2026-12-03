use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT,
};

const LIMIT: u64 = 16 * 1024 * 1024;
extern "C" {
    fn sentinel_folder(path: *const u16) -> i32;
    fn sentinel_volume_ready(letter: u8) -> i32;
}

// Reject device namespaces, network drives, mounted folders, junctions and cloud placeholders.
pub(super) fn local_letter(path: &Path) -> Option<u8> {
    let mut parts = path.components();
    let Component::Prefix(prefix) = parts.next()? else {
        return None;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return None;
    };
    if parts.next() != Some(Component::RootDir) {
        return None;
    }
    let root = [letter as u16, 58, 92, 0];
    // SAFETY: root is a terminated absolute drive root.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return None;
    }
    let mut current = PathBuf::from(format!("{}:\\", char::from(letter)));
    for part in parts {
        let Component::Normal(name) = part else {
            return None;
        };
        if name.encode_wide().any(|c| c == 58) {
            return None;
        }
        current.push(name);
        let attr = fs::symlink_metadata(&current).ok()?.file_attributes();
        if attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0 {
            return None;
        }
    }
    Some(letter.to_ascii_uppercase())
}

pub(super) fn local_folder(path: &Path) -> bool {
    local_letter(path).is_some() && path.is_dir()
}

pub fn show_folder(path: &Path) -> i32 {
    if crate::platform::is_admin() || !local_folder(path) {
        return 1;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: wide lives through the modal Shell window's message loop.
    unsafe { sentinel_folder(wide.as_ptr()) }
}

#[derive(Default, Serialize)]
pub(super) struct Prepared {
    bytes: u64,
    files: usize,
    skipped: usize,
    unavailable: usize,
}

pub(super) fn prepare(paths: Vec<PathBuf>) -> Prepared {
    // SAFETY: only a checked local drive letter is passed. Probe fails closed.
    prepare_with(paths, |letter| unsafe {
        sentinel_volume_ready(letter) == 1
    })
}

fn prepare_with(paths: Vec<PathBuf>, idle: impl Fn(u8) -> bool) -> Prepared {
    let mut result = Prepared {
        skipped: paths.len(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let mut volume = HashMap::new();
    let mut buf = vec![0; 256 * 1024];
    for p in paths {
        if result.bytes >= LIMIT {
            break;
        }
        if !seen.insert(p.clone()) {
            continue;
        }
        let Some(letter) = local_letter(&p) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&p) else { continue };
        if !meta.is_file() || meta.len() == 0 || meta.len() > LIMIT - result.bytes {
            continue;
        }
        if !*volume.entry(letter).or_insert_with(|| idle(letter)) {
            result.unavailable += 1;
            continue;
        }
        let Ok(f) = File::open(&p) else { continue };
        let Ok(meta) = f.metadata() else { continue };
        if !meta.is_file() || meta.len() == 0 || meta.len() > LIMIT - result.bytes {
            continue;
        }
        let mut stream = f.take(meta.len());
        while stream.limit() > 0 {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => result.bytes += n as u64,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if stream.limit() == 0 {
            result.files += 1;
            result.skipped -= 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_only_whole_selected_files_and_skips_busy_volume() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        File::create(&a).unwrap().set_len(LIMIT - 1).unwrap();
        fs::write(&b, b"ab").unwrap();
        let p = prepare_with(vec![a.clone(), a, b.clone()], |_| true);
        assert_eq!((p.bytes, p.files, p.skipped), (LIMIT - 1, 1, 2));
        let p = prepare_with(vec![b], |_| false);
        assert_eq!((p.bytes, p.unavailable), (0, 1));
        assert!(local_letter(Path::new(r"\\host\share\sample")).is_none());
        assert!(local_letter(Path::new(r"\\.\PhysicalDrive0")).is_none());
    }
}
