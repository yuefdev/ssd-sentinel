use crate::cli::parse_byte_size;
use crate::i18n::pick;
use crate::native_gui::{
    theme::{self, Palette},
    views::{small_kv, UiAppState, UiCommand},
};
use crate::space_map::{
    format_human_bytes, normalize_category_filter, SpaceScanOptions, VALID_CATEGORIES,
};
use egui::RichText;
use serde_json::Value;

pub(crate) fn category_label(cat: &str, en: bool) -> &'static str {
    match cat {
        "" => pick(en, "Tüm kategoriler", "All categories"),
        "source_code" => pick(en, "Kaynak Kod", "Source Code"),
        "archives_images" => pick(en, "Arşiv ve İmajlar", "Archives & Images"),
        "media" => pick(en, "Medya", "Media"),
        "documents" => pick(en, "Belgeler", "Documents"),
        "databases_models" => pick(en, "Veritabanı ve Modeller", "Databases & Models"),
        "binaries_packages" => pick(en, "Derlenmiş / Paketler", "Binaries & Packages"),
        "other" => pick(en, "Diğer", "Other"),
        _ => pick(en, "Bilinmiyor", "Unknown"),
    }
}

pub(crate) fn parse_optional_min_size(raw: &str) -> Result<Option<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    parse_byte_size(trimmed).map(Some)
}

pub(crate) fn build_scan_options(
    depth: usize,
    top: usize,
    same_filesystem: bool,
    min_size_raw: &str,
    category_raw: &str,
) -> Result<SpaceScanOptions, String> {
    let min_file_bytes = parse_optional_min_size(min_size_raw)?;
    let cat_trimmed = category_raw.trim();
    let category_filter = if cat_trimmed.is_empty() {
        None
    } else {
        Some(normalize_category_filter(cat_trimmed)?)
    };
    Ok(SpaceScanOptions {
        max_depth: depth.clamp(1, 16),
        top_limit: top.clamp(1, 200),
        same_filesystem,
        min_file_bytes,
        category_filter,
        ..Default::default()
    })
}

pub(crate) fn default_space_path(disk: Option<&Value>) -> String {
    if let Some(d) = disk {
        if let Some(vols) = d["volumes"].as_array() {
            for v in vols {
                if let Some(letter) = v["letter"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if letter.starts_with('/') {
                        return letter.to_owned();
                    }
                    if letter.len() == 1 && letter.chars().all(|c| c.is_ascii_alphabetic()) {
                        return format!("{letter}:\\");
                    }
                    return letter.to_owned();
                }
            }
        }
    }
    if cfg!(windows) {
        "C:\\".into()
    } else {
        "/".into()
    }
}

pub fn show(
    ui: &mut egui::Ui,
    _state: &Value,
    disk: Option<&Value>,
    ui_state: &mut UiAppState,
    p: &Palette,
    en: bool,
    tx: &mut Vec<UiCommand>,
) {
    if ui_state.space_path.is_empty() {
        ui_state.space_path = default_space_path(disk);
    }

    let parsed_opts = build_scan_options(
        ui_state.space_depth,
        ui_state.space_top,
        ui_state.space_same_fs,
        &ui_state.space_min_size,
        &ui_state.space_category,
    );

    theme::card_frame(p).show(ui, |ui| {
        ui.heading(
            RichText::new(pick(
                en,
                "Salt-Okunur Alan Haritası ve Büyük Dosya Analizi",
                "Read-Only Space Map & Storage Breakdown",
            ))
            .strong(),
        );
        ui.label(
            RichText::new(pick(
                en,
                "Hardlink tekilleştirme ve kategori/boyut filtresiyle klasörleri inceler; diske hiçbir yazma yapmaz.",
                "Analyzes folders with inode hardlink deduplication and category/size filters without touching files.",
            ))
            .size(12.0)
            .color(p.muted),
        );
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label(pick(en, "Klasör:", "Folder:"));
            ui.add_sized(
                [360.0, 24.0],
                egui::TextEdit::singleline(&mut ui_state.space_path),
            );
            if let Ok(ref opts) = parsed_opts {
                if ui
                    .add_enabled(
                        !ui_state.space_scanning,
                        egui::Button::new(pick(en, "Klasör Seç...", "Browse...")),
                    )
                    .clicked()
                {
                    tx.push(UiCommand::PickSpaceFolder {
                        options: opts.clone(),
                    });
                }
            }
            let can_scan =
                !ui_state.space_scanning && !ui_state.space_path.trim().is_empty() && parsed_opts.is_ok();
            let scan_label = if ui_state.space_scanning {
                pick(en, "Taranıyor...", "Scanning...")
            } else {
                pick(en, "Alanı Tara", "Analyze Space")
            };
            if ui
                .add_enabled(can_scan, egui::Button::new(scan_label))
                .clicked()
            {
                if let Ok(ref opts) = parsed_opts {
                    ui_state.space_scanning = true;
                    tx.push(UiCommand::AnalyzeSpace {
                        path: ui_state.space_path.trim().to_owned(),
                        options: opts.clone(),
                    });
                }
            }
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(pick(en, "Derinlik:", "Depth:"));
            ui.add(egui::DragValue::new(&mut ui_state.space_depth).range(1..=16));
            ui.add_space(8.0);
            ui.label(pick(en, "İlk:", "Top:"));
            ui.add(egui::DragValue::new(&mut ui_state.space_top).range(1..=100));
            ui.add_space(8.0);
            ui.label(pick(en, "En az boyut:", "Min size:"));
            ui.add_sized(
                [90.0, 22.0],
                egui::TextEdit::singleline(&mut ui_state.space_min_size)
                    .hint_text("1MiB"),
            );
            ui.add_space(8.0);
            ui.label(pick(en, "Kategori:", "Category:"));
            egui::ComboBox::from_id_salt("space_category_combo")
                .selected_text(category_label(&ui_state.space_category, en))
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut ui_state.space_category,
                        String::new(),
                        category_label("", en),
                    );
                    for &cat in VALID_CATEGORIES {
                        ui.selectable_value(
                            &mut ui_state.space_category,
                            cat.to_owned(),
                            category_label(cat, en),
                        );
                    }
                });
            ui.add_space(8.0);
            ui.checkbox(
                &mut ui_state.space_same_fs,
                pick(en, "Aynı dosya sistemi (--same-fs)", "Same filesystem (--same-fs)"),
            );
        });

        if let Err(ref err_msg) = parsed_opts {
            ui.add_space(4.0);
            ui.colored_label(p.crit, err_msg);
        }
    });

    ui.add_space(10.0);

    let report = &ui_state.space_report;
    if !report.is_object() {
        theme::card_frame(p).show(ui, |ui| {
            ui.label(
                RichText::new(pick(
                    en,
                    "Henüz alan taraması yapılmadı. Bir klasör seçip Alanı Tara düğmesine basın.",
                    "No space breakdown yet. Choose a folder and click Analyze Space.",
                ))
                .color(p.muted),
            );
        });
        return;
    }

    let dedup = report["deduplicated_bytes"].as_u64().unwrap_or(0);
    let apparent = report["apparent_bytes"].as_u64().unwrap_or(0);
    let saved = report["hardlink_dedup_bytes"].as_u64().unwrap_or(0);
    let files = report["file_count"].as_u64().unwrap_or(0);
    let dirs = report["dir_count"].as_u64().unwrap_or(0);
    let ms = report["duration_ms"].as_u64().unwrap_or(0);

    theme::card_frame(p).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(pick(en, "Özet", "Summary")).strong());
            ui.label(
                RichText::new(report["root"].as_str().unwrap_or(""))
                    .monospace()
                    .color(p.muted),
            );
        });
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            small_kv(
                &mut cols[0],
                pick(en, "Tekilleştirilmiş Boyut", "Deduplicated Size"),
                &format_human_bytes(dedup),
                p.muted,
            );
            small_kv(
                &mut cols[0],
                pick(en, "Görünür Boyut", "Apparent Size"),
                &format_human_bytes(apparent),
                p.muted,
            );
            small_kv(
                &mut cols[0],
                pick(en, "Hardlink Tasarrufu", "Hardlink Savings"),
                &format_human_bytes(saved),
                p.muted,
            );
            small_kv(
                &mut cols[1],
                pick(en, "Dosya Sayısı", "Unique Files"),
                &files.to_string(),
                p.muted,
            );
            small_kv(
                &mut cols[1],
                pick(en, "Klasör Sayısı", "Directories"),
                &dirs.to_string(),
                p.muted,
            );
            small_kv(
                &mut cols[1],
                pick(en, "Süre", "Duration"),
                &format!("{ms} ms"),
                p.muted,
            );
        });
        if let Some(warns) = report["warnings"].as_array().filter(|w| !w.is_empty()) {
            ui.add_space(6.0);
            for w in warns {
                if let Some(txt) = w.as_str() {
                    ui.colored_label(p.warn, txt);
                }
            }
        }
    });

    ui.add_space(10.0);

    if let Some(cats) = report["categories"].as_array().filter(|c| !c.is_empty()) {
        theme::card_frame(p).show(ui, |ui| {
            ui.label(RichText::new(pick(en, "Kategori Dağılımı", "Category Breakdown")).strong());
            ui.add_space(6.0);
            let denom = dedup.max(1) as f32;
            for c in cats {
                let key = c["category"].as_str().unwrap_or("other");
                let bytes = c["bytes"].as_u64().unwrap_or(0);
                let fcount = c["file_count"].as_u64().unwrap_or(0);
                let frac = (bytes as f32 / denom).clamp(0.0, 1.0);
                let label = format!(
                    "{} · {} ({fcount})",
                    category_label(key, en),
                    format_human_bytes(bytes)
                );
                ui.add(egui::ProgressBar::new(frac).text(label));
                ui.add_space(3.0);
            }
        });
        ui.add_space(10.0);
    }

    ui.columns(2, |cols| {
        theme::card_frame(p).show(&mut cols[0], |ui| {
            ui.label(RichText::new(pick(en, "En Büyük Klasörler", "Top Directories")).strong());
            ui.add_space(6.0);
            let top_dirs = report["top_dirs"].as_array().cloned().unwrap_or_default();
            if top_dirs.is_empty() {
                ui.label(
                    RichText::new(pick(en, "Eşleşen klasör yok.", "No matching directories."))
                        .color(p.muted),
                );
            } else {
                for d in top_dirs {
                    let bytes = d["bytes"].as_u64().unwrap_or(0);
                    let path = d["path"].as_str().unwrap_or("");
                    small_kv(ui, path, &format_human_bytes(bytes), p.muted);
                }
            }
        });

        theme::card_frame(p).show(&mut cols[1], |ui| {
            ui.label(RichText::new(pick(en, "En Büyük Dosyalar", "Top Files")).strong());
            ui.add_space(6.0);
            let top_files = report["top_files"].as_array().cloned().unwrap_or_default();
            if top_files.is_empty() {
                ui.label(
                    RichText::new(pick(en, "Eşleşen dosya yok.", "No matching files."))
                        .color(p.muted),
                );
            } else {
                for f in top_files {
                    let bytes = f["bytes"].as_u64().unwrap_or(0);
                    let path = f["path"].as_str().unwrap_or("");
                    small_kv(ui, path, &format_human_bytes(bytes), p.muted);
                }
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn build_scan_options_clamps_bounds_and_validates_filters() {
        let opts = build_scan_options(0, 500, true, "  2MiB ", "MEDIA").unwrap();
        assert_eq!(opts.max_depth, 1);
        assert_eq!(opts.top_limit, 200);
        assert!(opts.same_filesystem);
        assert_eq!(opts.min_file_bytes, Some(2 * 1024 * 1024));
        assert_eq!(opts.category_filter.as_deref(), Some("media"));

        let clear = build_scan_options(4, 15, false, "   ", "").unwrap();
        assert_eq!(clear.max_depth, 4);
        assert_eq!(clear.top_limit, 15);
        assert_eq!(clear.min_file_bytes, None);
        assert_eq!(clear.category_filter, None);

        assert!(build_scan_options(3, 15, false, "not-a-size", "").is_err());
        assert!(build_scan_options(3, 15, false, "", "bogus").is_err());
    }

    #[test]
    fn default_space_path_and_category_labels_resolve_cleanly() {
        let linux_disk = json!({ "volumes": [{ "letter": "/mnt/nvme" }] });
        assert_eq!(default_space_path(Some(&linux_disk)), "/mnt/nvme");

        let win_disk = json!({ "volumes": [{ "letter": "D" }] });
        assert_eq!(default_space_path(Some(&win_disk)), "D:\\");

        let empty_disk = json!({ "volumes": [] });
        assert!(!default_space_path(Some(&empty_disk)).is_empty());

        for &cat in VALID_CATEGORIES {
            assert_ne!(category_label(cat, true), category_label("__bad__", true));
            assert!(!category_label(cat, false).is_empty());
        }
    }
}
