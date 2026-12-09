/// Ruthlessly filters Windows OS/system executables, updaters, uninstallers, temp stubs,
/// and short/hash-only garbage names while preserving real user apps & games.
pub fn is_noise_app_exe(exe_path: &str, friendly_name: Option<&str>) -> bool {
    let lower = exe_path.replace('/', "\\").to_ascii_lowercase();
    const NOISE_DIRS: &[&str] = &[
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\windows\\winsxs\\",
        "\\windows\\servicing\\",
        "\\windows\\temp\\",
        "\\windows\\softwaredistribution\\",
        "\\windows\\systemapps\\",
        "\\windows\\immersivecontrolpanel\\",
        "\\windows\\diagnostics\\",
        "\\windows\\panther\\",
        "\\windows\\microsoft.net\\",
        "\\windows\\shellcomponents\\",
        "\\windows\\systemresources\\",
        "\\windows\\installer\\",
        "\\appdata\\local\\temp\\",
        "\\windowsapps\\microsoft.",
        "\\windowsapps\\microsoftwindows.",
        "\\program files\\windows defender",
        "\\program files\\windows security",
        "\\program files\\common files\\microsoft shared\\",
        "\\program files (x86)\\common files\\microsoft shared\\",
        "\\programdata\\microsoft\\windows defender\\",
        "\\programdata\\package cache\\",
        "\\$windows.~bt\\",
        "\\$windows.~ws\\",
        "\\microsoft\\edgewebview\\",
        "\\microsoft\\edgeupdate\\",
        "\\google\\update\\",
    ];
    if NOISE_DIRS.iter().any(|d| lower.contains(d)) {
        return true;
    }

    let file_name = lower.rsplit('\\').next().unwrap_or(&lower);
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".msi"))
        .or_else(|| file_name.strip_suffix(".msix"))
        .or_else(|| file_name.strip_suffix(".appimage"))
        .or_else(|| file_name.strip_suffix(".deb"))
        .or_else(|| file_name.strip_suffix(".rpm"))
        .or_else(|| file_name.strip_suffix(".flatpakref"))
        .unwrap_or(file_name)
        .trim();

    if stem.is_empty() {
        return true;
    }

    // Explicit allowlist for short well-known real apps (e.g. 7z, 7zFM, vlc, obs, git, mpv, cs2)
    const SHORT_ALLOW: &[&str] = &[
        "7z", "7zfm", "7zg", "vlc", "obs", "mpv", "git", "cs2", "arc",
    ];
    if SHORT_ALLOW.contains(&stem) {
        return false;
    }

    // Short garbage names (< 3 chars)
    if stem.len() < 3 {
        return true;
    }

    // Exact Windows OS / system / helper / uninstaller / Sentinel-self blocklist
    const NOISE_STEMS: &[&str] = &[
        "svchost",
        "conhost",
        "cmd",
        "powershell",
        "pwsh",
        "rundll32",
        "msiexec",
        "dllhost",
        "backgroundtaskhost",
        "searchhost",
        "searchapp",
        "searchindexer",
        "searchprotocolhost",
        "searchfilterhost",
        "runtimebroker",
        "smartscreen",
        "msedgewebview2",
        "webview2",
        "consent",
        "taskhostw",
        "taskhost",
        "sihost",
        "ctfmon",
        "explorer",
        "notepad",
        "calc",
        "calculator",
        "calculatorapp",
        "tiworker",
        "trustedinstaller",
        "wermgr",
        "werfault",
        "werfaultsecure",
        "compattelrunner",
        "smartctl",
        "ssd-sentinel",
        "ssdsentinel",
        "diskspd",
        "fio",
        "setup_temp",
        "unins000",
        "unins001",
        "unins002",
        "uninstall",
        "uninst",
        "uninstaller",
        "au_",
        "setup",
        "install",
        "installer",
        "update",
        "updater",
        "helper",
        "crashhandler",
        "crashreporter",
        "crashpad_handler",
        "bugsplat",
        "elevation_service",
        "regsvr32",
        "regedit",
        "reg",
        "netsh",
        "ping",
        "ipconfig",
        "taskkill",
        "tasklist",
        "schtasks",
        "wmic",
        "wscript",
        "cscript",
        "mshta",
        "certutil",
        "bitsadmin",
        "attrib",
        "xcopy",
        "robocopy",
        "icacls",
        "takeown",
        "chkdsk",
        "defrag",
        "diskpart",
        "dism",
        "sfc",
        "bcdedit",
        "vssadmin",
        "wevtutil",
        "spoolsv",
        "lsass",
        "csrss",
        "smss",
        "wininit",
        "winlogon",
        "services",
        "dwm",
        "fontdrvhost",
        "audiodg",
        "dashost",
        "shellexperiencehost",
        "startmenuexperiencehost",
        "lockapp",
        "textinputhost",
        "applicationframehost",
        "systemsettings",
        "systemsettingsbroker",
        "widgetservice",
        "widgets",
        "phoneexperiencehost",
        "yourphone",
        "gamebar",
        "gamebarpresencewriter",
        "gamingservices",
        "gamingservicesnet",
        "securityhealthsystray",
        "securityhealthservice",
        "msmpeng",
        "mpcmdrun",
        "nisrv",
        "mousocoreworker",
        "usoclient",
        "wuauclt",
        "waasmedicagent",
        "sedlauncher",
        "musnotification",
        "musnotifyicon",
        "pickerhost",
        "openwith",
        "prevhost",
        "printdialog",
        "splwow64",
        "mmc",
        "perfmon",
        "resmon",
        "taskmgr",
        "dxdiag",
        "msinfo32",
        "cleanmgr",
        "mstsc",
        "snippingtool",
        "screenclippinghost",
        "filecoauth",
        "onedrivesetup",
        "microsoftedgeupdate",
        "googleupdate",
        "googlecrashhandler",
        "googlecrashhandler64",
        "software_reporter_tool",
        "chrome_proxy",
        "notification_helper",
        "vcredist",
        "vc_redist",
        "dxsetup",
        "directxsetup",
        "webview2setup",
        "microsoftedgewebview2setup",
        "dotnetfx",
        "windowsupdatebox",
        "wusa",
        "wuapihost",
        "mobiledataservice",
        "sdiagnhost",
        "sppsvc",
        "slui",
        "tzsync",
        "upfc",
        "uhssvc",
        "provtool",
        "mdmagent",
        "omadmclient",
        "devicecensus",
        "clipup",
        "cloudexperiencehostbroker",
        "accountsbroker",
        "tokenbroker",
        "useroobebroker",
        "wwahost",
        "winrtutil",
        "appxdeploymentclient",
        "appinstaller",
    ];
    if NOISE_STEMS.contains(&stem) {
        return true;
    }

    const NOISE_PREFIXES: &[&str] = &[
        "unins0",
        "uninst",
        "uninstall",
        "setup_temp",
        "is-",
        "~nsu",
        "nsd",
        "7zs",
        "vc_redist",
        "vcredist",
        "windows10.0-kb",
        "windows11.0-kb",
        "crashpad",
        "crashreport",
        "crashhandler",
        "bugreport",
        "microsoftedgeupdate",
        "googleupdate",
        "googlecrashhandler",
        "adobeupdate",
        "waasmedic",
        "ssd-sentinel",
    ];
    if NOISE_PREFIXES.iter().any(|p| stem.starts_with(p)) {
        return true;
    }

    // Windows KB update packages (`kb5034441`)
    if stem.starts_with("kb") && stem.len() >= 7 && stem[2..].chars().all(|c| c.is_ascii_digit()) {
        return true;
    }

    // GUID / hex-hash / pure-digit garbage names (`{a1b2...}`, `4f8a9c12`, `12345678`)
    let stripped_punct: String = stem.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if stripped_punct.len() < 3 {
        return true;
    }
    let alpha_count = stripped_punct
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .count();
    let digit_count = stripped_punct
        .chars()
        .filter(|c| c.is_ascii_digit())
        .count();
    if alpha_count < 2 {
        return true;
    }
    let is_all_hex = stripped_punct.chars().all(|c| c.is_ascii_hexdigit());
    if is_all_hex && stripped_punct.len() >= 8 && digit_count >= 2 {
        return true;
    }
    if stem.starts_with('{') && stem.ends_with('}') {
        return true;
    }
    if stem.matches('-').count() >= 4 && is_all_hex {
        return true;
    }

    if let Some(name) = friendly_name {
        let nl = name.trim().to_ascii_lowercase();
        if nl.contains("windows shell experience")
            || nl.contains("microsoft edge webview2")
            || nl.contains("ssd sentinel")
            || nl.starts_with("microsoft visual c++")
            || nl.starts_with("update for microsoft windows")
            || nl.starts_with("security update for microsoft")
        {
            return true;
        }
    }

    false
}
