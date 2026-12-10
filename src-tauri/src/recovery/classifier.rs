use super::pe_intel::{analyze_pe_binary, pe_subtype_label};
use super::priority;
use super::types::PeIntelligence;

pub fn is_junk_noise_path(path_or_name: &str, ext: &str) -> bool {
    let ext_lower = ext.trim_start_matches('.').to_ascii_lowercase();
    if matches!(
        ext_lower.as_str(),
        "tmp" | "etl" | "pf" | "lock" | "dmp" | "cache" | "chk" | "mui" | "evtx" | "dat"
    ) && !(ext_lower == "lock" && priority::is_project_lockfile(&file_name_lower(path_or_name)))
    {
        return true;
    }
    let lower = path_or_name.to_ascii_lowercase();
    if lower.contains("$recycle.bin") {
        return false;
    }
    const JUNK_DIRS: &[&str] = &[
        "\\windows\\temp\\",
        "\\windows\\prefetch\\",
        "\\windows\\servicing\\",
        "\\windows\\winsxs\\",
        "\\windows\\softwaredistribution\\",
        "\\cache\\cache_data\\",
        "\\code cache\\",
        "\\gpucache\\",
        "\\shadercache\\",
        "\\dawncache\\",
        "\\appdata\\local\\temp\\",
        "\\appdata\\local\\google\\chrome\\user data\\",
        "\\appdata\\local\\microsoft\\edge\\user data\\",
        "\\appdata\\local\\mozilla\\firefox\\profiles\\",
        "\\programdata\\microsoft\\windows defender\\",
        "\\$extend\\",
    ];
    JUNK_DIRS.iter().any(|needle| lower.contains(needle))
}

pub(super) fn is_game_path(path_lower: &str) -> bool {
    const GAME_MARKERS: &[&str] = &[
        "\\steamapps\\",
        "\\steamlibrary\\",
        "\\epic games\\",
        "\\riot games\\",
        "\\xboxgames\\",
        "\\games\\",
        "\\oyun",
        "\\ubisoft",
        "\\ea games\\",
        "\\gog games\\",
        "unityplayer",
        "unrealengine",
    ];
    GAME_MARKERS.iter().any(|m| path_lower.contains(m))
}

pub(super) fn file_name_lower(path_or_name: &str) -> String {
    path_or_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub fn is_env_filename(path_or_name: &str) -> bool {
    let name = file_name_lower(path_or_name);
    name == ".env" || name.starts_with(".env.")
}

pub fn is_sensitive_dev_file(name_or_path: &str) -> bool {
    let name = file_name_lower(name_or_path);
    is_env_filename(&name)
        || matches!(
            name.as_str(),
            ".npmrc" | "secrets.json" | "secrets.yaml" | "secrets.yml" | "credentials.json"
        )
        || name.ends_with(".pem")
        || name.ends_with(".key")
}

pub fn is_dev_project_file(full_path: &str, ext: &str) -> bool {
    let name = file_name_lower(full_path);
    if is_env_filename(&name)
        || matches!(
            name.as_str(),
            ".gitignore"
                | ".dockerignore"
                | ".npmrc"
                | "dockerfile"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "makefile"
                | "cargo.toml"
                | "package.json"
                | "tsconfig.json"
                | "pyproject.toml"
        )
    {
        return true;
    }
    let lower_ext = ext.trim_start_matches('.').to_ascii_lowercase();
    priority::is_source_extension(&lower_ext)
        || priority::is_editable_project_extension(&lower_ext)
        || priority::is_project_lockfile(&name)
        || matches!(
            lower_ext.as_str(),
            "sqlite"
                | "sqlite3"
                | "db"
                | "duckdb"
                | "json"
                | "toml"
                | "yaml"
                | "yml"
                | "md"
                | "xml"
                | "ini"
                | "cfg"
        )
}

pub fn category_for_file(
    ext: &str,
    full_path: &str,
    bytes: &[u8],
    pe: Option<&PeIntelligence>,
) -> (&'static str, String) {
    let lower_ext = ext.trim_start_matches('.').to_ascii_lowercase();
    let lower_path = full_path.to_ascii_lowercase();
    let fname = file_name_lower(full_path);

    if is_env_filename(&fname) {
        return ("database_code", "Ortam Değişkenleri (.env)".into());
    }
    if matches!(
        fname.as_str(),
        ".gitignore"
            | ".dockerignore"
            | ".npmrc"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "makefile"
    ) {
        return ("database_code", format!("Proje Yapılandırması ({fname})"));
    }

    if let Some(p) = pe {
        let sub = pe_subtype_label(p);
        if p.is_dll
            || p.subsystem == 1
            || matches!(lower_ext.as_str(), "dll" | "sys" | "ocx" | "drv")
        {
            return ("system_lib", sub);
        }
        if is_game_path(&lower_path)
            || p.installer_kind
                .as_deref()
                .is_some_and(|k| k.contains("Oyun"))
        {
            return ("game_portable", sub);
        }
        return ("exe_setup", sub);
    }

    match lower_ext.as_str() {
        "exe" if is_game_path(&lower_path) => ("game_portable", "Oyun Çalıştırıcısı (.exe)".into()),
        "exe" => ("exe_setup", "Windows Uygulaması (.exe)".into()),
        "msi" | "msix" | "appx" | "apk" | "appimage" | "deb" | "rpm" | "flatpakref" => {
            ("exe_setup", format!("Kurulum Paketi (.{lower_ext})"))
        }
        "pak" if is_game_path(&lower_path) => ("game_portable", "Oyun Veri Paketi (.pak)".into()),
        "pdf" => ("document", "PDF Belgesi".into()),
        "docx" | "doc" | "odt" | "rtf" => ("document", format!("Metin Belgesi (.{lower_ext})")),
        "xlsx" | "xls" | "ods" | "csv" => ("document", format!("Tablo Belgesi (.{lower_ext})")),
        "pptx" | "ppt" => ("document", format!("Sunum Belgesi (.{lower_ext})")),
        "txt" | "md" => ("document", format!("Metin Dosyası (.{lower_ext})")),
        "jpg" | "jpeg" | "png" | "webp" | "heic" | "heif" | "avif" | "bmp" | "gif" | "tif"
        | "tiff" | "psd" | "svg" | "ico" | "raw" | "cr2" | "nef" => {
            ("photo", format!("Görsel / Fotoğraf (.{lower_ext})"))
        }
        "mp4" | "mkv" | "mov" | "m4v" | "avi" | "webm" | "wmv" | "flv" => {
            ("video_audio", format!("Video Dosyası (.{lower_ext})"))
        }
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" => {
            ("video_audio", format!("Ses Dosyası (.{lower_ext})"))
        }
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "cab" | "iso" => {
            ("archive", format!("Sıkıştırılmış Arşiv (.{lower_ext})"))
        }
        "sqlite" | "sqlite3" | "db" | "mdb" | "sql" | "bak" | "duckdb" => {
            ("database_code", format!("Veritabanı (.{lower_ext})"))
        }
        ext if priority::is_editable_project_extension(ext) => {
            ("database_code", format!("Proje Dosyası (.{lower_ext})"))
        }
        ext if priority::is_source_extension(ext)
            || priority::is_project_lockfile(&fname)
            || matches!(
                ext,
                "json" | "xml" | "yaml" | "yml" | "toml" | "ini" | "cfg"
            ) =>
        {
            (
                "database_code",
                format!("Kod / Yapılandırma (.{lower_ext})"),
            )
        }
        "dll" | "sys" | "ocx" | "drv" | "lnk" | "bat" | "cmd" | "ps1" => {
            ("system_lib", format!("Sistem / Kısayol (.{lower_ext})"))
        }
        _ if bytes.starts_with(b"%PDF-") => ("document", "PDF Belgesi".into()),
        _ if bytes.starts_with(b"SQLite format 3\0") => {
            ("database_code", "SQLite 3 Veritabanı".into())
        }
        _ if bytes.len() >= 20
            && bytes.starts_with(b"\x7FELF")
            && u16::from_le_bytes([bytes[16], bytes[17]]) == 2 =>
        {
            ("exe_setup", "Linux ELF Çalıştırıcı".into())
        }
        _ => ("other", "Diğer Kullanıcı Dosyası".into()),
    }
}

pub fn category_for_extension(ext: &str, bytes: &[u8]) -> &'static str {
    let pe = analyze_pe_binary(bytes);
    category_for_file(ext, "", bytes, pe.as_ref()).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_filter_distinguishes_temp_cache_from_project_lockfiles_and_recycle_bin() {
        assert!(is_junk_noise_path("C:\\Temp\\scratch.tmp", "tmp"));
        assert!(is_junk_noise_path("C:\\Users\\a\\Code Cache\\x.bin", "bin"));
        assert!(!is_junk_noise_path("C:\\Repo\\Cargo.lock", "lock"));
        assert!(!is_junk_noise_path(
            "D:\\$Recycle.Bin\\S-1-5-21\\Windows\\Temp\\file.exe",
            "exe"
        ));
    }

    #[test]
    fn detects_env_sensitive_and_dev_project_files() {
        assert!(is_env_filename(".env"));
        assert!(is_env_filename("/srv/app/.env.production"));
        assert!(!is_env_filename("env.txt"));

        assert!(is_sensitive_dev_file("secrets.yaml"));
        assert!(is_sensitive_dev_file("/home/user/keys/deploy.pem"));
        assert!(is_sensitive_dev_file("C:\\keys\\id.key"));
        assert!(!is_sensitive_dev_file("README.md"));

        assert!(is_dev_project_file("Dockerfile", ""));
        assert!(is_dev_project_file("/app/src/main.rs", "rs"));
        assert_eq!(
            category_for_file("", "/repo/.env.local", &[], None).0,
            "database_code"
        );
    }

    #[test]
    fn category_for_extension_falls_back_to_magic_headers() {
        assert_eq!(category_for_extension("bin", b"%PDF-1.7\n"), "document");
        assert_eq!(
            category_for_extension("", b"SQLite format 3\0extra"),
            "database_code"
        );
        let mut elf = vec![0u8; 24];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(category_for_extension("", &elf), "exe_setup");
    }
}
