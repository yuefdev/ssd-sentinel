#[cfg(windows)]
use super::types::validate_letter;
#[cfg(windows)]
use crate::{core::Core, platform, process};
#[cfg(windows)]
use serde_json::Value;
#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
pub(super) fn set_write_cache_ioctl(
    disk_number: u64,
    enable: bool,
    en: bool,
) -> Result<bool, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        DISK_CACHE_INFORMATION, IOCTL_DISK_GET_CACHE_INFORMATION, IOCTL_DISK_SET_CACHE_INFORMATION,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let path_w: Vec<u16> = format!("\\\\.\\PhysicalDrive{disk_number}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let h = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(if en {
            format!(
                "Could not open the physical drive: {}",
                std::io::Error::last_os_error()
            )
        } else {
            format!(
                "Fiziksel sürücü açılamadı: {}",
                std::io::Error::last_os_error()
            )
        });
    }
    let mut info = DISK_CACHE_INFORMATION::default();
    let mut ret = 0u32;
    let get_ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_GET_CACHE_INFORMATION,
            null(),
            0,
            (&mut info as *mut DISK_CACHE_INFORMATION).cast(),
            std::mem::size_of::<DISK_CACHE_INFORMATION>() as u32,
            &mut ret,
            null_mut(),
        )
    };
    if get_ok == 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            CloseHandle(h);
        }
        return Err(if en {
            format!("Could not read write cache information: {err}")
        } else {
            format!("Yazma önbelleği bilgisi okunamadı: {err}")
        });
    }
    let previous = info.WriteCacheEnabled;
    info.WriteCacheEnabled = enable;
    let set_ok = unsafe {
        DeviceIoControl(
            h,
            IOCTL_DISK_SET_CACHE_INFORMATION,
            (&info as *const DISK_CACHE_INFORMATION).cast(),
            std::mem::size_of::<DISK_CACHE_INFORMATION>() as u32,
            null_mut(),
            0,
            &mut ret,
            null_mut(),
        )
    };
    let err = std::io::Error::last_os_error();
    unsafe {
        CloseHandle(h);
    }
    if set_ok == 0 {
        return Err(if en {
            format!("The device rejected the write cache change: {err}")
        } else {
            format!("Aygıt yazma önbelleği değişimini reddetti: {err}")
        });
    }
    Ok(previous)
}

#[cfg(windows)]
pub(super) fn set_autostart_registry(enable: bool, en: bool) -> Result<(), String> {
    user_start_entry(enable, en, "SSDSentinel", "--minimized")
}

#[cfg(windows)]
pub(crate) fn user_start_entry(
    enable: bool,
    en: bool,
    name: &str,
    argument: &str,
) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ,
    };

    let sub_w: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let name_w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let val = format!("\"{}\" {}", exe.display(), argument);
        let val_w: Vec<u16> = val.encode_utf16().chain(Some(0)).collect();
        let rc = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                name_w.as_ptr(),
                REG_SZ,
                val_w.as_ptr().cast(),
                (val_w.len() * 2) as u32,
            )
        };
        if rc != 0 {
            return Err(if en {
                format!("Could not write the startup entry (error code {rc}).")
            } else {
                format!("Başlangıç kaydı yazılamadı (hata kodu {rc}).")
            });
        }
    } else {
        let rc = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, sub_w.as_ptr(), name_w.as_ptr()) };
        if rc != 0 && rc != 2 {
            return Err(if en {
                format!("Could not remove the startup entry (error code {rc}).")
            } else {
                format!("Başlangıç kaydı silinemedi (hata kodu {rc}).")
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn set_long_paths_registry(enable: bool, en: bool) -> Result<bool, String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD,
    };

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
    let sub_w = wide("SYSTEM\\CurrentControlSet\\Control\\FileSystem");
    let name_w = wide("LongPathsEnabled");
    let mut prev_raw: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let prev_rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut prev_raw as *mut u32).cast(),
            &mut size,
        )
    };
    let prev_enabled = prev_rc == 0 && prev_raw != 0;
    let new_val: u32 = u32::from(enable);
    let rc = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            name_w.as_ptr(),
            REG_DWORD,
            (&new_val as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc != 0 {
        return Err(if en {
            format!("Could not write the LongPathsEnabled registry value (error code {rc}).")
        } else {
            format!("LongPathsEnabled kayıt defteri yazılamadı (hata kodu {rc}).")
        });
    }
    Ok(prev_enabled)
}

#[cfg(windows)]
pub(super) fn run_ps(core: &Core, script: &str, timeout_secs: u64) -> Result<String, String> {
    let args = vec![
        "-NoLogo".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-ExecutionPolicy".into(),
        "Bypass".into(),
        "-Command".into(),
        script.into(),
    ];
    let out = process::run(
        &platform::system_executable("WindowsPowerShell/v1.0/powershell.exe"),
        &args,
        Duration::from_secs(timeout_secs),
        &core.stop,
    )?;
    if out.code != 0 {
        return Err(out.stderr.chars().take(1200).collect());
    }
    Ok(out.stdout)
}

#[cfg(windows)]
pub(super) fn query_partition_bounds(core: &Core, letter: &str) -> Result<(u64, u64, u64), String> {
    let en = core.is_en();
    validate_letter(letter, en)?;
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         $s = Get-PartitionSupportedSize -DriveLetter '{letter}'; \
         $p = Get-Partition -DriveLetter '{letter}'; \
         @{{ size_min = [uint64]$s.SizeMin; size_max = [uint64]$s.SizeMax; size = [uint64]$p.Size }} | ConvertTo-Json -Compress"
    );
    let stdout = run_ps(core, &script, 30)?;
    let v: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        if en {
            format!("Could not read partition bounds: {e}")
        } else {
            format!("Bölüm sınırları okunamadı: {e}")
        }
    })?;
    let size_min = v["size_min"]
        .as_u64()
        .ok_or(core.t("SizeMin okunamadı.", "Could not read SizeMin."))?;
    let size_max = v["size_max"]
        .as_u64()
        .ok_or(core.t("SizeMax okunamadı.", "Could not read SizeMax."))?;
    let size = v["size"].as_u64().ok_or(core.t(
        "Bölüm boyutu okunamadı.",
        "Could not read the partition size.",
    ))?;
    Ok((size_min, size_max, size))
}

#[cfg(target_os = "linux")]
pub(super) fn set_autostart_xdg(enable: bool, en: bool) -> Result<(), String> {
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".config"))
        })
        .ok_or_else(|| {
            crate::i18n::pick(
                en,
                "XDG_CONFIG_HOME veya HOME belirlenemedi.",
                "Could not locate XDG_CONFIG_HOME or HOME.",
            )
            .to_owned()
        })?;
    let dir = config_home.join("autostart");
    let file = dir.join("ssd-sentinel.desktop");
    if enable {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let desktop = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=SSD Sentinel\n\
             Comment=SSD & HDD Health Diagnostics\n\
             Exec=\"{}\" --minimized\n\
             Icon=com.ssdsentinel.desktop\n\
             Terminal=false\n\
             Categories=System;Utility;\n\
             X-GNOME-Autostart-enabled=true\n",
            exe.display()
        );
        std::fs::write(&file, desktop).map_err(|e| e.to_string())?;
    } else if file.exists() {
        std::fs::remove_file(&file).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn linux_block_name(device_path: &str) -> Result<String, String> {
    let name = std::path::Path::new(device_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("Geçersiz Linux blok aygıtı adı.".into());
    }
    Ok(name)
}

#[cfg(target_os = "linux")]
pub(super) fn query_linux_bounds(mount_point: &str) -> Result<(u64, u64, u64), String> {
    let (total, free) = crate::platform_linux::statvfs_bytes(std::path::Path::new(mount_point))
        .ok_or("Linux bölüm kapasitesi okunamadı.")?;
    let reserve_floor = 10 * 1024 * 1024 * 1024u64;
    let used = total.saturating_sub(free);
    let min_size = used.saturating_add(reserve_floor).min(total);
    Ok((min_size, total, total))
}
