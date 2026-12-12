#[cfg(windows)]
use super::win;
use crate::platform;
use std::path::{Path, PathBuf};

const QUARANTINE_DIR_NAME: &str = ".ssd-sentinel-quarantine";

pub fn quarantine_dir(root: &Path) -> PathBuf {
    root.join(QUARANTINE_DIR_NAME)
}

pub fn release_quarantine_vault(root: &Path) -> Result<u64, String> {
    let dir = quarantine_dir(root);
    if !dir.exists() {
        return Ok(0);
    }
    if platform::reparse(&dir) {
        return Err("Karantina klasörü reparse point olduğundan işlem reddedildi.".into());
    }
    let mut removed = 0u64;
    #[cfg(windows)]
    win::clear_readonly_and_attributes(&dir);
    for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || platform::reparse(&p) {
            return Err(
                "Quarantine entry is a symlink or reparse point; operation aborted.".into(),
            );
        }
        if meta.file_type().is_file() {
            #[cfg(windows)]
            win::clear_readonly_and_attributes(&p);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644));
            }
            std::fs::remove_file(&p).map_err(|e| e.to_string())?;
            removed += 1;
        }
    }
    std::fs::remove_dir(&dir).map_err(|e| e.to_string())?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn release_quarantine_vault_handles_missing_and_readonly_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            quarantine_dir(dir.path()),
            dir.path().join(".ssd-sentinel-quarantine")
        );
        assert_eq!(release_quarantine_vault(dir.path()).unwrap(), 0);

        let q = quarantine_dir(dir.path());
        fs::create_dir_all(&q).unwrap();
        let locked = q.join("bad_cluster.bin");
        fs::write(&locked, b"bad").unwrap();
        let mut perms = fs::metadata(&locked).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&locked, perms).unwrap();

        assert_eq!(release_quarantine_vault(dir.path()).unwrap(), 1);
        assert!(!q.exists());
    }

    #[cfg(unix)]
    #[test]
    fn release_quarantine_vault_refuses_symlinks_without_modifying_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = dir.path().join("secret.key");
        fs::write(&secret, b"private").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();

        let q = quarantine_dir(dir.path());
        fs::create_dir_all(&q).unwrap();
        symlink(&secret, q.join("link.qbin")).unwrap();

        assert!(release_quarantine_vault(dir.path()).is_err());
        let mode = fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
