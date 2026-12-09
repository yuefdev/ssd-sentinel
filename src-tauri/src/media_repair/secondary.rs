use super::bytes::{has_nontrivial_bytes, read_u16_be, read_u16_le, read_u32_be, read_u32_le};
use super::mp4::walk_mp4_top_boxes;
use super::types::MediaRepairReport;

// ============================================================================
// 10. Lightweight Structural Checks for Secondary Photo/Audio/Video Formats
// ============================================================================

pub(super) fn inspect_isobmff_generic(ext: &str, data: &[u8]) -> MediaRepairReport {
    let boxes = walk_mp4_top_boxes(data);
    let has_ftyp = boxes.iter().any(|b| &b.fourcc == b"ftyp" && !b.truncated);
    let has_body = boxes
        .iter()
        .any(|b| matches!(&b.fourcc, b"meta" | b"mdat" | b"moov"));
    if has_ftyp && has_body {
        MediaRepairReport::intact(
            None,
            None,
            format!(
                "{} ISO-BMFF başlığı doğrulandı; açılabilir.",
                ext.to_ascii_uppercase()
            ),
        )
    } else {
        MediaRepairReport::unrecoverable(
            None,
            None,
            format!(
                "{} başlığı eksik veya bozuk; açılamaz.",
                ext.to_ascii_uppercase()
            ),
        )
    }
}

pub(super) fn inspect_tiff_like(data: &[u8]) -> MediaRepairReport {
    if data.len() < 16 {
        return MediaRepairReport::unrecoverable(None, None, "TIFF/RAW başlığı eksik; açılamaz.");
    }
    let ifd_off = if data.starts_with(b"II\x2A\x00") {
        read_u32_le(data, 4).unwrap_or(0) as usize
    } else if data.starts_with(b"MM\x00\x2A") {
        read_u32_be(data, 4).unwrap_or(0) as usize
    } else {
        return MediaRepairReport::unrecoverable(
            None,
            None,
            "TIFF/RAW başlığı geçersiz; açılamaz.",
        );
    };
    if ifd_off >= 8 && ifd_off < data.len() {
        MediaRepairReport::intact(None, None, "TIFF/RAW başlığı sağlam; açılabilir.")
    } else {
        MediaRepairReport::unrecoverable(None, None, "TIFF/RAW IFD dizini erişilemez; açılamaz.")
    }
}

pub(super) fn inspect_ico(data: &[u8]) -> MediaRepairReport {
    if data.len() >= 22 && data[0..4] == [0x00, 0x00, 0x01, 0x00] {
        let count = read_u16_le(data, 4).unwrap_or(0) as usize;
        if count >= 1 && 6 + count * 16 <= data.len() {
            let w = if data[6] == 0 {
                256
            } else {
                u32::from(data[6])
            };
            let h = if data[7] == 0 {
                256
            } else {
                u32::from(data[7])
            };
            return MediaRepairReport::intact(
                Some(w),
                Some(h),
                "ICO simge başlığı sağlam; açılabilir.",
            );
        }
    }
    MediaRepairReport::unrecoverable(None, None, "ICO başlığı geçersiz; açılamaz.")
}

pub(super) fn inspect_svg(data: &[u8]) -> MediaRepairReport {
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(8192)]) {
        if text.to_ascii_lowercase().contains("<svg") {
            return MediaRepairReport::intact(None, None, "SVG vektör yapısı geçerli; açılabilir.");
        }
    }
    MediaRepairReport::unrecoverable(None, None, "Geçerli SVG içeriği bulunamadı; açılamaz.")
}

pub(super) fn inspect_psd(data: &[u8]) -> MediaRepairReport {
    if data.len() >= 26 && &data[0..4] == b"8BPS" {
        let ver = read_u16_be(data, 4).unwrap_or(0);
        let h = read_u32_be(data, 14).unwrap_or(0);
        let w = read_u32_be(data, 18).unwrap_or(0);
        if matches!(ver, 1 | 2) && w > 0 && h > 0 && w <= 300_000 && h <= 300_000 {
            return MediaRepairReport::intact(Some(w), Some(h), "PSD başlığı sağlam; açılabilir.");
        }
    }
    MediaRepairReport::unrecoverable(None, None, "PSD başlığı bozuk; açılamaz.")
}

pub(super) fn inspect_mp3(data: &[u8]) -> MediaRepairReport {
    let has_id3 = data.starts_with(b"ID3") && data.len() >= 10;
    let has_sync = data
        .windows(2)
        .take(4096)
        .any(|w| w[0] == 0xFF && (w[1] & 0xE0) == 0xE0 && (w[1] & 0x06) != 0);
    if (has_id3 || has_sync) && has_nontrivial_bytes(data, 8) {
        MediaRepairReport::intact(None, None, "MP3 ses akışı sağlam; oynatılabilir.")
    } else {
        MediaRepairReport::unrecoverable(None, None, "MP3 ses karesi bulunamadı; oynatılamaz.")
    }
}

pub(super) fn inspect_aac(data: &[u8]) -> MediaRepairReport {
    let has_adts = data.len() >= 7 && data[0] == 0xFF && (data[1] & 0xF0) == 0xF0;
    let has_ftyp = data.len() >= 16 && &data[4..8] == b"ftyp";
    if (has_adts || has_ftyp) && has_nontrivial_bytes(data, 8) {
        MediaRepairReport::intact(None, None, "AAC ses akışı sağlam; oynatılabilir.")
    } else {
        MediaRepairReport::unrecoverable(None, None, "AAC ses başlığı bulunamadı; oynatılamaz.")
    }
}

pub(super) fn inspect_magic_simple(data: &[u8], magic: &[u8], label: &str) -> MediaRepairReport {
    if data.starts_with(magic) && data.len() > magic.len() + 8 && has_nontrivial_bytes(data, 8) {
        MediaRepairReport::intact(None, None, format!("{label} yapısı sağlam; oynatılabilir."))
    } else {
        MediaRepairReport::unrecoverable(
            None,
            None,
            format!("{label} başlığı eksik veya bozuk; oynatılamaz."),
        )
    }
}
