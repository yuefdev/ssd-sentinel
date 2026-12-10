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
        if p.is_file() {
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
