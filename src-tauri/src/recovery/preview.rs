use super::carving::inspect_media_bytes;
use super::classifier::{file_name_lower, is_env_filename};
use super::codecs::encode_base64;
use super::names_vol::{extension_of, read_item_bytes_readonly};
use super::pe_intel::{analyze_pe_binary, pe_subtype_label};
use super::types::{MAX_PREVIEW_IMAGE_BYTES, MAX_PREVIEW_TEXT_BYTES};
use crate::media_repair;
use serde_json::{json, Value};

fn sniff_image_mime(bytes: &[u8], ext: &str) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1A\n") {
        "image/png"
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        "image/jpeg"
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "image/gif"
    } else if bytes.starts_with(b"BM") {
        "image/bmp"
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        match ext {
            "png" => "image/png",
            "gif" => "image/gif",
            "bmp" => "image/bmp",
            "webp" => "image/webp",
            _ => "image/jpeg",
        }
    }
}

fn is_previewable_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "md"
            | "log"
            | "json"
            | "xml"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "cfg"
            | "conf"
            | "csv"
            | "tsv"
            | "sql"
            | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "vue"
            | "svelte"
            | "astro"
            | "py"
            | "cs"
            | "cpp"
            | "c"
            | "h"
            | "hpp"
            | "java"
            | "kt"
            | "kts"
            | "go"
            | "rb"
            | "php"
            | "swift"
            | "prisma"
            | "graphql"
            | "gql"
            | "proto"
            | "tf"
            | "hcl"
            | "html"
            | "htm"
            | "css"
            | "scss"
            | "sass"
            | "less"
            | "bat"
            | "cmd"
            | "ps1"
            | "sh"
            | "env"
            | "svg"
            | "rtf"
    )
}

fn is_previewable_dev_name(path_or_name: &str) -> bool {
    let fname = file_name_lower(path_or_name);
    is_env_filename(&fname)
        || matches!(
            fname.as_str(),
            ".gitignore"
                | ".dockerignore"
                | ".npmrc"
                | "dockerfile"
                | "docker-compose.yml"
                | "docker-compose.yaml"
                | "makefile"
        )
}

fn is_benign_env_key(key: &str) -> bool {
    matches!(
        key,
        "NODE_ENV"
            | "PORT"
            | "HOST"
            | "DEBUG"
            | "TZ"
            | "LANG"
            | "LOG_LEVEL"
            | "ENVIRONMENT"
            | "APP_ENV"
    )
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "api_key",
        "apikey",
        "secret",
        "token",
        "password",
        "passwd",
        "private_key",
        "database_url",
        "connection_string",
        "client_secret",
        "access_key",
        "auth_token",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Masks secret values inside read-only text previews without altering restored file bytes.
pub fn mask_sensitive_lines(text: &str, is_env_file: bool) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut masked = 0usize;
    let mut in_pem = false;

    for chunk in text.split_inclusive('\n') {
        let (line, nl) = if let Some(stripped) = chunk.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = chunk.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (chunk, "")
        };
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();

        if upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----") {
            in_pem = true;
            out.push_str(line);
            out.push_str(nl);
            continue;
        }
        if in_pem {
            if upper.contains("-----END") && upper.contains("PRIVATE KEY-----") {
                in_pem = false;
                out.push_str(line);
            } else {
                masked += 1;
                out.push_str("••••••••");
            }
            out.push_str(nl);
            continue;
        }

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            out.push_str(line);
            out.push_str(nl);
            continue;
        }

        let sep_idx = if is_env_file {
            line.find('=')
        } else {
            line.find(['=', ':'])
        };

        let mut replaced = false;
        if let Some(idx) = sep_idx {
            let (lhs, rhs_with_sep) = line.split_at(idx);
            let sep = &rhs_with_sep[..1];
            let rhs = &rhs_with_sep[1..];
            let key_raw = lhs.trim();
            let key_clean = key_raw
                .strip_prefix("export ")
                .unwrap_or(key_raw)
                .trim()
                .trim_matches(['"', '\''])
                .trim();
            let val_trim = rhs.trim();
            let has_non_empty_val = !val_trim.is_empty()
                && !matches!(val_trim, "{" | "[" | "null" | "\"\"" | "''" | "|");
            let should_mask = if !key_clean.is_empty() && has_non_empty_val {
                if is_env_file {
                    !is_benign_env_key(&key_clean.to_ascii_uppercase())
                } else {
                    is_sensitive_key_name(key_clean)
                }
            } else {
                false
            };
            if should_mask {
                let trailing_comma = if rhs.trim_end().ends_with(',') {
                    ","
                } else {
                    ""
                };
                let space_after = if sep == ":" && rhs.starts_with(' ') {
                    " "
                } else {
                    ""
                };
                out.push_str(lhs);
                out.push_str(sep);
                out.push_str(space_after);
                out.push_str("••••••••");
                out.push_str(trailing_comma);
                masked += 1;
                replaced = true;
            }
        }
        if !replaced {
            out.push_str(line);
        }
        out.push_str(nl);
    }

    (out, masked)
}

fn decode_utf8_preview(bytes: &[u8], max_bytes: usize) -> Option<String> {
    let slice = if bytes.len() > max_bytes {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    if slice.contains(&0) {
        return None;
    }
    let text = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(e) => {
            let valid_up_to = e.valid_up_to();
            if valid_up_to == 0 || (e.error_len().is_some() && valid_up_to + 4 < slice.len()) {
                return None;
            }
            std::str::from_utf8(&slice[..valid_up_to]).ok()?
        }
    };
    let bad_ctrl = text
        .chars()
        .filter(|&c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    if !text.is_empty() && bad_ctrl * 20 > text.chars().count().max(1) {
        return None;
    }
    Some(text.strip_prefix('\u{FEFF}').unwrap_or(text).to_owned())
}

/// Read-only item preview (zero disk writes).
/// Supports images (<= 4 MiB, with automatic `media_repair::repair_media`!), UTF-8 text (<= 16 KiB),
/// PE/EXE/MSI binary metadata, and graceful `unavailable` responses.
pub fn preview_item(job: &Value, item_id: &str) -> Result<Value, String> {
    let item = job["recovery_items"]
        .as_array()
        .and_then(|arr| arr.iter().find(|i| i["id"].as_str() == Some(item_id)))
        .ok_or_else(|| "Önizlenecek kurtarma kaydı bulunamadı.".to_owned())?;

    let source_letter = item["source_letter"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| job["letter"].as_str())
        .unwrap_or("");
    let source = item["source"].as_str().unwrap_or("");
    let ext = item["extension"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .unwrap_or_else(|| extension_of(item["name"].as_str().unwrap_or("")));
    let reported_size = item["size_bytes"].as_u64().unwrap_or(0);

    if item["trim_zeroed"] == true {
        return Ok(json!({
            "kind": "unavailable",
            "reason": "Bu dosyanın sektörleri SSD TRIM tarafından sıfırlandığı için önizleme yapılamaz.",
            "repaired": false,
            "repair_note": null,
            "media_status": "unrecoverable"
        }));
    }
    if matches!(source, "usn_journal" | "indx_slack") || item["locator"]["metadata_only"] == true {
        return Ok(json!({
            "kind": "unavailable",
            "reason": "Bu kayıt yalnızca NTFS işlem/dizin günlüğü izidir; içerik önizlemesi için ham veri mevcut değil."
        }));
    }

    // 1. PE / EXE / MSI / DLL binary metadata preview
    if matches!(
        ext.as_str(),
        "exe" | "msi" | "msix" | "dll" | "sys" | "ocx" | "drv"
    ) || matches!(
        item["category"].as_str(),
        Some("exe_setup" | "game_portable" | "system_lib")
    ) {
        let mut product_name = item["product_name"].as_str().map(str::to_owned);
        let mut publisher = item["publisher"].as_str().map(str::to_owned);
        let mut sub_type = item["sub_type"].as_str().unwrap_or("").to_owned();
        if (product_name.is_none() || publisher.is_none()) && ext == "exe" {
            if let Ok((hdr, _)) = read_item_bytes_readonly(source_letter, item, 64 * 1024) {
                if let Some(pe) = analyze_pe_binary(&hdr) {
                    if product_name.is_none() {
                        product_name = pe.product_name.clone();
                    }
                    if publisher.is_none() {
                        publisher = pe.company_name.clone();
                    }
                    if sub_type.is_empty() {
                        sub_type = pe_subtype_label(&pe);
                    }
                }
            }
        }
        return Ok(json!({
            "kind": "binary",
            "metadata": {
                "product_name": product_name,
                "publisher": publisher,
                "sub_type": sub_type,
                "size_bytes": reported_size,
                "source": source,
                "status_label": item["status_label"].as_str().unwrap_or(""),
            }
        }));
    }

    // 2. Image preview (PNG / JPG / GIF / BMP / WEBP <= 4 MiB) with automatic media repair!
    if matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp"
    ) {
        if reported_size > MAX_PREVIEW_IMAGE_BYTES as u64 {
            return Ok(json!({
                "kind": "unavailable",
                "reason": "Görsel boyutu 4 MiB önizleme sınırını aşıyor; kurtararak görüntüleyebilirsiniz."
            }));
        }
        let (raw, actual_size) =
            match read_item_bytes_readonly(source_letter, item, MAX_PREVIEW_IMAGE_BYTES + 1) {
                Ok(pair) => pair,
                Err(reason) => {
                    return Ok(json!({
                        "kind": "unavailable",
                        "reason": reason
                    }));
                }
            };
        if raw.len() > MAX_PREVIEW_IMAGE_BYTES {
            return Ok(json!({
                "kind": "unavailable",
                "reason": "Görsel boyutu 4 MiB önizleme sınırını aşıyor; kurtararak görüntüleyebilirsiniz."
            }));
        }
        if raw.is_empty() || raw.iter().all(|&b| b == 0) || raw.iter().all(|&b| b == 0xFF) {
            return Ok(json!({
                "kind": "unavailable",
                "reason": "Görsel sektörü boş veya TRIM ile sıfırlanmış.",
                "repaired": false,
                "repair_note": "Görsel verisi kurtarılamayacak derecede boş.",
                "media_status": "unrecoverable"
            }));
        }
        let (repaired_bytes, report) = media_repair::repair_media(&ext, &raw);
        if !report.openable || repaired_bytes.is_empty() {
            return Ok(json!({
                "kind": "unavailable",
                "reason": if report.note_tr.is_empty() {
                    "Görsel başlığı veya veri akışı onarılamayacak kadar bozuk.".to_owned()
                } else {
                    report.note_tr.clone()
                },
                "repaired": false,
                "repair_note": (!report.note_tr.is_empty()).then_some(report.note_tr),
                "media_status": report.status
            }));
        }
        let mime = sniff_image_mime(&repaired_bytes, &ext);
        let data_url = format!("data:{mime};base64,{}", encode_base64(&repaired_bytes));
        let out_size = if report.repaired {
            repaired_bytes.len() as u64
        } else {
            actual_size.max(repaired_bytes.len() as u64)
        };
        return Ok(json!({
            "kind": "image",
            "mime": mime,
            "data_url": data_url,
            "size_bytes": out_size,
            "repaired": report.repaired,
            "repair_note": (!report.note_tr.is_empty()).then_some(report.note_tr),
            "media_status": report.status,
            "width": report.width,
            "height": report.height
        }));
    }

    // 3. Video status preview (diagnose playability & auto-repair capability read-only)
    if matches!(ext.as_str(), "mp4" | "mov" | "m4v" | "avi" | "mkv" | "webm") {
        let mut reason = item["repair_note"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut media_status = item["media_status"].as_str().map(str::to_owned);
        let mut repaired = media_status.as_deref() == Some("repaired");
        if reason.is_none() {
            if let Ok((raw, total)) =
                read_item_bytes_readonly(source_letter, item, MAX_PREVIEW_IMAGE_BYTES)
            {
                let trusted = matches!(source, "recycle_bin" | "vss_shadow");
                let (st, openable, note, _) = inspect_media_bytes(&ext, &raw, total, trusted);
                repaired = st.as_deref() == Some("repaired");
                media_status = st;
                reason = note.or_else(|| {
                    Some(if openable {
                        "Video kurtarıldığında otomatik onarım kontrolünden geçirilerek kaydedilecek."
                            .into()
                    } else {
                        "Video akışı açılamayacak derecede hasarlı görünüyor.".into()
                    })
                });
            }
        }
        return Ok(json!({
            "kind": "unavailable",
            "reason": reason.unwrap_or_else(|| "Video dosyaları satır içi oynatılmaz; kurtardığınızda otomatik onarım uygulanır.".into()),
            "repaired": repaired,
            "repair_note": item["repair_note"],
            "media_status": media_status
        }));
    }

    // 4. UTF-8 Text / Code / Config preview (<= 16 KiB)
    let is_known_binary = matches!(
        ext.as_str(),
        "pdf"
            | "zip"
            | "rar"
            | "7z"
            | "tar"
            | "gz"
            | "iso"
            | "docx"
            | "xlsx"
            | "pptx"
            | "doc"
            | "xls"
            | "ppt"
            | "sqlite"
            | "sqlite3"
            | "db"
            | "mdb"
            | "mp3"
            | "wav"
            | "flac"
            | "ogg"
            | "psd"
            | "ico"
            | "pak"
    );
    let item_name = item["name"].as_str().unwrap_or("");
    let orig_path = item["original_path"].as_str().unwrap_or("");
    let dev_text_name = is_previewable_dev_name(item_name) || is_previewable_dev_name(orig_path);
    if is_previewable_text_ext(&ext) || dev_text_name || !is_known_binary {
        match read_item_bytes_readonly(source_letter, item, MAX_PREVIEW_TEXT_BYTES + 1) {
            Ok((raw, actual_size)) => {
                if !raw.is_empty()
                    && !(raw.iter().all(|&b| b == 0) || raw.iter().all(|&b| b == 0xFF))
                {
                    if let Some(text) = decode_utf8_preview(&raw, MAX_PREVIEW_TEXT_BYTES) {
                        let truncated = actual_size > MAX_PREVIEW_TEXT_BYTES as u64
                            || raw.len() > MAX_PREVIEW_TEXT_BYTES;
                        let is_env = is_env_filename(item_name) || is_env_filename(orig_path);
                        let (masked_text, masked_count) = mask_sensitive_lines(&text, is_env);
                        if masked_count > 0 {
                            return Ok(json!({
                                "kind": "text",
                                "text": masked_text,
                                "raw_text": text,
                                "secrets_masked": masked_count,
                                "truncated": truncated,
                                "size_bytes": actual_size.max(raw.len() as u64)
                            }));
                        }
                        return Ok(json!({
                            "kind": "text",
                            "text": text,
                            "truncated": truncated,
                            "size_bytes": actual_size.max(raw.len() as u64)
                        }));
                    }
                }
            }
            Err(reason) => {
                if is_previewable_text_ext(&ext) || dev_text_name {
                    return Ok(json!({
                        "kind": "unavailable",
                        "reason": reason
                    }));
                }
            }
        }
    }

    Ok(json!({
        "kind": "unavailable",
        "reason": if ext.is_empty() {
            "Bu dosya türü için satır içi önizleme desteklenmiyor; güvenli şekilde kurtarıp açabilirsiniz.".to_owned()
        } else {
            format!("Bu dosya türü (.{ext}) için satır içi önizleme desteklenmiyor; güvenli şekilde kurtarıp açabilirsiniz.")
        }
    }))
}
