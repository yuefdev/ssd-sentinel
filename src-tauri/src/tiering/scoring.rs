use super::firewall::{has_forbidden_components, is_existing_reparse};
use super::{GIB, MIB};
use crate::model::Disk;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierScore {
    pub cold_score: u32,
    pub hot_score: u32,
    pub category: String,
    pub reason_tr: String,
    pub recommended_direction: String,
}

pub fn is_ssd_disk(disk: &Disk) -> bool {
    disk.kind != "HDD" && disk.kind.to_ascii_uppercase().contains("SSD")
}

fn classify_category(path: &Path, is_dir: bool) -> &'static str {
    let full_lower = path.to_string_lossy().to_ascii_lowercase();
    let name_lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if is_dir {
        if [
            "games",
            "oyun",
            "steam",
            "epic games",
            "gog",
            "riot games",
            "ubisoft",
            "xboxgames",
            "battle.net",
            "blizzard",
        ]
        .iter()
        .any(|k| {
            name_lower.contains(k)
                || full_lower.contains(&format!("\\{k}\\"))
                || full_lower.contains(&format!("/{k}/"))
        }) {
            return "game";
        }
        if [
            "src",
            "repo",
            "repos",
            "project",
            "projects",
            "proje",
            "projeler",
            "code",
            "workspace",
            "node_modules",
            "target",
            ".git",
        ]
        .iter()
        .any(|k| name_lower == *k || name_lower.contains(k))
        {
            return "code";
        }
        if ["video", "film", "movie", "record", "kayit", "capture"]
            .iter()
            .any(|k| name_lower.contains(k))
        {
            return "video";
        }
        if ["arsiv", "archive", "backup", "yedek"]
            .iter()
            .any(|k| name_lower.contains(k))
        {
            return "archive";
        }
        if ["photo", "picture", "foto", "resim"]
            .iter()
            .any(|k| name_lower.contains(k))
        {
            return "photo";
        }
        if ["music", "muzik", "audio", "ses"]
            .iter()
            .any(|k| name_lower.contains(k))
        {
            return "audio";
        }
        return "folder";
    }

    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "mp4" | "mkv" | "mov" | "avi" | "wmv" | "flv" | "webm" | "m4v" | "mts" | "m2ts" => "video",
        "iso" | "img" | "vhd" | "vhdx" | "vmdk" | "vdi" | "wim" | "esd" => "iso",
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "cab" | "bak" => "archive",
        "exe" | "msi" | "msix" | "appx" | "dmg" | "pkg" => "installer",
        "jpg" | "jpeg" | "png" | "raw" | "cr2" | "nef" | "arw" | "dng" | "psd" | "tif" | "tiff"
        | "bmp" | "webp" | "heic" => "photo",
        "flac" | "wav" | "mp3" | "aac" | "ogg" | "m4a" | "aiff" => "audio",
        "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "cpp" | "cc" | "c" | "h" | "hpp"
        | "cs" | "java" | "kt" | "swift" | "json" | "toml" | "yaml" | "yml" | "lock" | "sln"
        | "csproj" => "code",
        "db" | "sqlite" | "sqlite3" | "mdf" | "ldf" | "ndf" | "ibd" | "ini" | "cfg" | "conf"
        | "reg" | "sys" | "dll" => "database",
        _ => "other",
    }
}

fn category_label_tr(category: &str) -> &'static str {
    match category {
        "video" => "video dosyası",
        "iso" => "disk imajı (ISO/VHD)",
        "archive" => "arşiv dosyası",
        "installer" => "kurulum paketi",
        "photo" => "fotoğraf arşivi",
        "audio" => "ses / müzik arşivi",
        "game" => "oyun / uygulama klasörü",
        "code" => "kod / proje verisi",
        "database" => "veritabanı / yapılandırma",
        "folder" => "kullanıcı klasörü",
        _ => "dosya",
    }
}

/// Cold/Hot heuristic scoring for SSD→HDD offloading (`cold_score`) and HDD→SSD promotion (`hot_score`).
/// Returns `None` if `path` is forbidden/system/reparse or zero-sized.
pub fn score_tier_candidate(
    path: &Path,
    is_dir: bool,
    size_bytes: u64,
    days_untouched: u64,
    source_is_ssd: bool,
) -> Option<TierScore> {
    if size_bytes == 0 || has_forbidden_components(path, Some(is_dir)) || is_existing_reparse(path)
    {
        return None;
    }
    score_unchecked(path, is_dir, size_bytes, days_untouched, source_is_ssd)
}

pub(super) fn score_unchecked(
    path: &Path,
    is_dir: bool,
    size_bytes: u64,
    days_untouched: u64,
    source_is_ssd: bool,
) -> Option<TierScore> {
    if size_bytes == 0 {
        return None;
    }
    let category = classify_category(path, is_dir);
    let full_lower = path.to_string_lossy().to_ascii_lowercase();
    let in_downloads = full_lower.contains("downloads") || full_lower.contains("indirilenler");

    // --- Cold Score (0..=100) for SSD -> HDD offloading ---
    let age_cold: i32 = if days_untouched >= 180 {
        45
    } else if days_untouched >= 90 {
        40
    } else if days_untouched >= 60 {
        34
    } else if days_untouched >= 30 {
        26
    } else if days_untouched >= 14 {
        16
    } else if days_untouched >= 7 {
        8
    } else {
        0
    };

    let profile_cold: i32 = match category {
        "video" | "iso" => 35,
        "archive" => 32,
        "installer" => {
            if in_downloads {
                30
            } else {
                22
            }
        }
        "audio" | "photo" => 22,
        "folder" => 18,
        "game" => {
            if days_untouched >= 30 {
                16
            } else {
                0
            }
        }
        "other" => 12,
        "code" | "database" => -35,
        _ => 10,
    };

    let size_cold: i32 = if is_dir {
        if size_bytes >= 10 * GIB {
            20
        } else if size_bytes >= 2 * GIB {
            16
        } else if size_bytes >= 500 * MIB {
            12
        } else if size_bytes >= 100 * MIB {
            8
        } else {
            0
        }
    } else if size_bytes >= 2 * GIB {
        20
    } else if size_bytes >= 500 * MIB {
        16
    } else if size_bytes >= 100 * MIB {
        12
    } else if size_bytes >= 50 * MIB {
        8
    } else {
        0
    };

    let cold_score = (age_cold + profile_cold + size_cold).clamp(0, 100) as u32;

    // --- Hot Score (0..=100) for HDD -> SSD promotion ---
    let recency_hot: i32 = if days_untouched <= 1 {
        50
    } else if days_untouched <= 3 {
        44
    } else if days_untouched <= 7 {
        36
    } else if days_untouched <= 14 {
        26
    } else if days_untouched <= 30 {
        10
    } else {
        0
    };

    let profile_hot: i32 = match category {
        "game" => 30,
        "code" | "database" => 28,
        "folder" => 20,
        "photo" | "audio" | "other" => 10,
        "video" | "iso" | "archive" | "installer" => -15,
        _ => 5,
    };

    let min_hot = 50 * MIB;
    let max_hot = 40 * GIB;
    let size_hot: i32 = if (min_hot..=max_hot).contains(&size_bytes) {
        if is_dir {
            20
        } else {
            12
        }
    } else if size_bytes > max_hot {
        -40
    } else if size_bytes < 10 * MIB {
        -10
    } else {
        0
    };

    let mut hot_raw = (recency_hot + profile_hot + size_hot).clamp(0, 100);
    if days_untouched > 14 {
        hot_raw = hot_raw.min(35);
    }
    let hot_score = hot_raw as u32;

    let label = category_label_tr(category);
    let (recommended_direction, reason_tr) = if source_is_ssd {
        let reason = if is_dir {
            format!(
                "{days_untouched} gündür dokunulmayan {label}; NTFS Junction ile kısayollar bozulmadan HDD'ye aktarılabilir."
            )
        } else {
            format!(
                "{days_untouched} gündür kullanılmayan {label}; HDD'ye taşınarak SSD SLC önbelleği rahatlatılabilir."
            )
        };
        ("to_hdd".to_owned(), reason)
    } else {
        let when = if days_untouched == 0 {
            "Bugün aktif kullanılan".to_owned()
        } else {
            format!("Son {days_untouched} gün içinde kullanılan")
        };
        let reason = if is_dir {
            format!(
                "{when} {label}; SSD'ye terfi ettirilerek yükleme ve rastgele erişim hızlandırılabilir."
            )
        } else {
            format!("{when} {label}; hızlı erişim için SSD'ye veya dış izlere alınabilir.")
        };
        ("to_ssd".to_owned(), reason)
    };

    Some(TierScore {
        cold_score,
        hot_score,
        category: category.to_owned(),
        reason_tr,
        recommended_direction,
    })
}

pub(super) fn compute_slc_health(is_ssd: bool, fill_percent: f64) -> (&'static str, String) {
    if is_ssd {
        if fill_percent > 75.0 {
            (
                "high",
                format!(
                    "SSD doluluğu %75'in üzerinde (%{fill_percent:.1}); dinamik SLC yazma önbelleği daralıyor ve yazma hızı düşebilir. Soğuk verileri HDD'ye aktarmanız önerilir."
                ),
            )
        } else if fill_percent >= 55.0 {
            (
                "moderate",
                format!(
                    "SSD doluluğu orta düzeyde (%{fill_percent:.1}); SLC önbelleği sağlıklı ancak büyük soğuk arşivleri taşımak dayanımı korur."
                ),
            )
        } else {
            (
                "low",
                format!(
                    "SSD doluluğu düşük (%{fill_percent:.1}); dinamik SLC yazma önbelleği tam kapasiteyle çalışıyor."
                ),
            )
        }
    } else if fill_percent > 85.0 {
        (
            "high",
            format!(
                "HDD doluluğu %{fill_percent:.1}; veriler yavaş iç izlere taşmış olabilir. HDD Dış-İz Hızlı Yerleşim önerilir."
            ),
        )
    } else if fill_percent >= 65.0 {
        (
            "moderate",
            format!(
                "HDD doluluğu %{fill_percent:.1}; sıcak klasörleri dış izlere toplamak veya SSD'ye terfi ettirmek erişimi hızlandırır."
            ),
        )
    } else {
        (
            "low",
            format!(
                "HDD doluluğu %{fill_percent:.1}; dış izlerde hızlı yerleşim için geniş boş alan mevcut."
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_rejects_zero_byte_and_ranks_cold_video_vs_hot_game() {
        assert!(
            score_tier_candidate(Path::new("D:\\Movies\\empty.mkv"), false, 0, 200, true).is_none()
        );

        let cold_iso =
            score_tier_candidate(Path::new("D:\\ISOs\\linux.iso"), false, 4 * GIB, 180, true)
                .expect("cold iso should score");
        assert!(cold_iso.cold_score >= 90);
        assert_eq!(cold_iso.recommended_direction, "to_hdd");
        assert_eq!(cold_iso.category, "iso");

        let hot_game =
            score_tier_candidate(Path::new("E:\\Games\\CyberGame"), true, 15 * GIB, 0, false)
                .expect("hot game should score");
        assert!(hot_game.hot_score >= 90);
        assert_eq!(hot_game.recommended_direction, "to_ssd");
        assert_eq!(hot_game.category, "game");

        let linux_game = score_tier_candidate(
            Path::new("/home/alice/Games/Cyberpunk2077"),
            true,
            20 * GIB,
            2,
            false,
        )
        .expect("linux game subdir should score");
        assert_eq!(linux_game.category, "game");
    }

    #[test]
    fn compute_slc_health_thresholds_match_ssd_and_hdd_limits() {
        assert_eq!(compute_slc_health(true, 80.0).0, "high");
        assert_eq!(compute_slc_health(true, 60.0).0, "moderate");
        assert_eq!(compute_slc_health(true, 30.0).0, "low");

        assert_eq!(compute_slc_health(false, 90.0).0, "high");
        assert_eq!(compute_slc_health(false, 70.0).0, "moderate");
        assert_eq!(compute_slc_health(false, 40.0).0, "low");
    }
}
