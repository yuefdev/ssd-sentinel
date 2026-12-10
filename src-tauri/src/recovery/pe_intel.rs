use super::codecs::decode_utf16le;
use super::types::{PeIntelligence, MAX_RESTORE_BYTES};

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub(super) fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes a UTF-16LE `VS_VERSION_INFO` string entry (`ProductName`, `OriginalFilename`, etc.).
pub fn extract_utf16_version_field(bytes: &[u8], key: &str) -> Option<String> {
    let mut pat = Vec::with_capacity((key.len() + 1) * 2);
    for u in key.encode_utf16() {
        pat.extend_from_slice(&u.to_le_bytes());
    }
    pat.extend_from_slice(&[0, 0]);

    let mut search_from = 0usize;
    while search_from + pat.len() + 4 <= bytes.len() {
        let rel = find_bytes(&bytes[search_from..], &pat)?;
        let pos = search_from + rel;
        search_from = pos + 2;

        // `String` header before szKey is wLength(2) + wValueLength(2) + wType(2).
        if pos >= 6 {
            let w_val_len = u16::from_le_bytes([bytes[pos - 4], bytes[pos - 3]]);
            let w_type = u16::from_le_bytes([bytes[pos - 2], bytes[pos - 1]]);
            if w_type != 1 || !(2..=128).contains(&w_val_len) {
                continue;
            }
        }
        let mut val_off = pos + pat.len();
        let mut skipped = 0usize;
        while skipped < 4 && val_off + 2 <= bytes.len() && bytes[val_off..val_off + 2] == [0, 0] {
            val_off += 2;
            skipped += 2;
        }
        let end = (val_off + 180).min(bytes.len());
        let decoded = decode_utf16le(&bytes[val_off..end]);
        let clean = decoded.trim();
        let valid_chars = clean
            .chars()
            .all(|c| !c.is_control() && (c.is_ascii_graphic() || c == ' ' || c.is_alphanumeric()));
        if valid_chars && clean.len() >= 2 && clean.len() <= 96 {
            return Some(clean.to_owned());
        }
    }
    None
}

pub fn extract_pe_metadata(meta_bytes: &[u8], info: &mut PeIntelligence) {
    if info.original_filename.is_none() {
        info.original_filename = extract_utf16_version_field(meta_bytes, "OriginalFilename");
    }
    if info.product_name.is_none() {
        info.product_name = extract_utf16_version_field(meta_bytes, "ProductName");
    }
    if info.file_description.is_none() {
        info.file_description = extract_utf16_version_field(meta_bytes, "FileDescription");
    }
    if info.company_name.is_none() {
        info.company_name = extract_utf16_version_field(meta_bytes, "CompanyName");
    }
    if info.installer_kind.is_none() {
        if find_bytes(meta_bytes, b"NullsoftInst").is_some()
            || find_bytes(meta_bytes, b"Nullsoft Install System").is_some()
        {
            info.installer_kind = Some("NSIS Kurulum Paketi".into());
        } else if find_bytes(meta_bytes, b"Inno Setup").is_some()
            || find_bytes(meta_bytes, b"JR.Inno.Setup").is_some()
        {
            info.installer_kind = Some("Inno Setup Kurulumu".into());
        } else if find_bytes(meta_bytes, b"7z\xBC\xAF\x27\x1C").is_some() {
            info.installer_kind = Some("7-Zip SFX Kurulumu".into());
        } else if find_bytes(meta_bytes, b"WixBundle").is_some()
            || find_bytes(meta_bytes, b"Windows Installer").is_some()
        {
            info.installer_kind = Some("WiX / MSI Paketi".into());
        } else if find_bytes(meta_bytes, b"UnityPlayer").is_some()
            || find_bytes(meta_bytes, b"UnrealEngine").is_some()
        {
            info.installer_kind = Some("Oyun Motoru İkilisi".into());
        }
    }
}

/// Structurally parses DOS/PE/COFF headers, sections, digital signatures, overlays, and UTF-16LE resources.
pub fn analyze_pe_binary(bytes: &[u8]) -> Option<PeIntelligence> {
    if bytes.len() < 256 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(bytes[0x3C..0x40].try_into().ok()?) as usize;
    if !(64..=2048).contains(&e_lfanew) || e_lfanew + 24 > bytes.len() {
        return None;
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes([bytes[coff], bytes[coff + 1]]);
    if !matches!(machine, 0x8664 | 0x014C | 0xAA64) {
        return None;
    }
    let num_sections = u16::from_le_bytes([bytes[coff + 2], bytes[coff + 3]]) as usize;
    if num_sections == 0 || num_sections > 64 {
        return None;
    }
    let opt_size = u16::from_le_bytes([bytes[coff + 16], bytes[coff + 17]]) as usize;
    let characteristics = u16::from_le_bytes([bytes[coff + 18], bytes[coff + 19]]);
    if (characteristics & 0x0002) == 0 {
        return None;
    }
    let is_dll = (characteristics & 0x2000) != 0;

    let opt = coff + 20;
    if opt + 72 > bytes.len() || opt_size < 96 {
        return None;
    }
    let magic = u16::from_le_bytes([bytes[opt], bytes[opt + 1]]);
    let is_64bit = match magic {
        0x020B => true,
        0x010B => false,
        _ => return None,
    };
    let subsystem = u16::from_le_bytes([bytes[opt + 68], bytes[opt + 69]]);
    let file_align = u32::from_le_bytes(bytes[opt + 36..opt + 40].try_into().ok()?);
    if !(512..=65536).contains(&file_align) || !file_align.is_power_of_two() {
        return None;
    }
    let sec_dir_off = if is_64bit { opt + 144 } else { opt + 128 };
    let mut cert_end = 0u64;
    if sec_dir_off + 8 <= opt + opt_size && sec_dir_off + 8 <= bytes.len() {
        let cert_off = u64::from(u32::from_le_bytes(
            bytes[sec_dir_off..sec_dir_off + 4].try_into().ok()?,
        ));
        let cert_sz = u64::from(u32::from_le_bytes(
            bytes[sec_dir_off + 4..sec_dir_off + 8].try_into().ok()?,
        ));
        if cert_off > 0 && cert_sz > 0 && cert_off < MAX_RESTORE_BYTES {
            cert_end = cert_off.saturating_add(cert_sz);
        }
    }

    let sec_table = opt + opt_size;
    let mut max_sec_end = 0u64;
    let mut rsrc_offset = None;
    for s in 0..num_sections {
        let row = sec_table + s * 40;
        if row + 40 > bytes.len() {
            break;
        }
        let size_raw = u64::from(u32::from_le_bytes(
            bytes[row + 16..row + 20].try_into().ok()?,
        ));
        let ptr_raw = u64::from(u32::from_le_bytes(
            bytes[row + 20..row + 24].try_into().ok()?,
        ));
        if ptr_raw < MAX_RESTORE_BYTES && size_raw < MAX_RESTORE_BYTES {
            max_sec_end = max_sec_end.max(ptr_raw.saturating_add(size_raw));
            if &bytes[row..row + 5] == b".rsrc" && ptr_raw > 0 && size_raw >= 64 {
                rsrc_offset = Some((ptr_raw, size_raw));
            }
        }
    }

    // NSIS overlay exact archive stream sizing when unsigned (`\xEF\xBE\xAD\xDENullsoftInst`).
    let mut nsis_end = 0u64;
    if let Some(magic_pos) = find_bytes(bytes, b"\xEF\xBE\xAD\xDENullsoftInst") {
        if magic_pos >= 4 && magic_pos + 24 <= bytes.len() {
            let stream_sz = u64::from(u32::from_le_bytes(
                bytes[magic_pos + 20..magic_pos + 24].try_into().ok()?,
            ));
            if (512..MAX_RESTORE_BYTES).contains(&stream_sz) {
                nsis_end = (magic_pos as u64 - 4).saturating_add(stream_sz);
            }
        }
    }

    let estimated_size = max_sec_end
        .max(cert_end)
        .max(nsis_end)
        .clamp(4096, MAX_RESTORE_BYTES);

    let mut info = PeIntelligence {
        is_64bit,
        is_dll,
        subsystem,
        estimated_size,
        rsrc_offset,
        installer_kind: None,
        product_name: None,
        original_filename: None,
        file_description: None,
        company_name: None,
    };
    let meta_slice = match rsrc_offset {
        Some((ptr_raw, size_raw)) if (ptr_raw as usize) < bytes.len() => {
            let start = ptr_raw as usize;
            let end = start
                .saturating_add((size_raw as usize).min(512 * 1024))
                .min(bytes.len());
            &bytes[start..end]
        }
        _ => &bytes[..bytes.len().min(256 * 1024)],
    };
    extract_pe_metadata(meta_slice, &mut info);
    if info.installer_kind.is_none() {
        let ov_slice = &bytes[..bytes.len().min(512 * 1024)];
        extract_pe_metadata(ov_slice, &mut info);
    }
    Some(info)
}

pub(super) fn pe_subtype_label(pe: &PeIntelligence) -> String {
    let arch = if pe.is_64bit { "64-bit" } else { "32-bit" };
    if pe.is_dll {
        return format!("{arch} DLL Kütüphanesi");
    }
    if let Some(ref inst) = pe.installer_kind {
        return format!("{arch} {inst}");
    }
    match pe.subsystem {
        1 => format!("{arch} Çekirdek Sürücüsü (.sys)"),
        3 => format!("{arch} Konsol Uygulaması"),
        _ => format!("{arch} Masaüstü Uygulaması"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shannon_entropy_handles_empty_uniform_and_full_distribution() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0xAA; 256]), 0.0);
        let full: Vec<u8> = (0u8..=255).collect();
        let ent = shannon_entropy(&full);
        assert!((ent - 8.0).abs() < 1e-9);
    }

    #[test]
    fn analyze_pe_binary_rejects_short_or_corrupt_headers() {
        assert!(analyze_pe_binary(&[]).is_none());
        assert!(analyze_pe_binary(b"MZ_short").is_none());
        let mut bad_lfanew = vec![0u8; 128];
        bad_lfanew[0..2].copy_from_slice(b"MZ");
        bad_lfanew[0x3C..0x40].copy_from_slice(&0xFFFFu32.to_le_bytes());
        assert!(analyze_pe_binary(&bad_lfanew).is_none());
    }

    #[test]
    fn extract_pe_metadata_detects_installer_signatures_and_subtypes() {
        let mut info = PeIntelligence {
            is_64bit: true,
            is_dll: false,
            subsystem: 2,
            estimated_size: 4096,
            rsrc_offset: None,
            installer_kind: None,
            product_name: None,
            original_filename: None,
            file_description: None,
            company_name: None,
        };
        extract_pe_metadata(b"...Nullsoft Install System...", &mut info);
        assert_eq!(info.installer_kind.as_deref(), Some("NSIS Kurulum Paketi"));
        assert_eq!(pe_subtype_label(&info), "64-bit NSIS Kurulum Paketi");
    }
}
