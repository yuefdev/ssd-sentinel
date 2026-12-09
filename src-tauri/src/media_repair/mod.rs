//! Pure-Rust binary media boundary detection, structural inspection, and active repair
//! for recovered photos and videos (JPEG, PNG, GIF, BMP, WEBP, MP4/MOV/M4V, AVI, MKV/WEBM, WAV).

mod bmp;
mod bytes;
mod gif;
mod h264;
mod jpeg;
mod mp4;
mod png;
mod riff;
mod types;

use bmp::process_bmp;
use bytes::*;
use gif::process_gif;
#[cfg(test)]
use h264::{parse_h264_sps, VideoSample};
pub use jpeg::find_jpeg_end;
use jpeg::process_jpeg;
pub use mp4::find_mp4_size;
#[cfg(test)]
use mp4::{mp4_box, synthesize_moov};
use mp4::{process_mp4, walk_mp4_top_boxes};
pub use png::find_png_end;
use png::process_png;
#[cfg(test)]
use png::push_png_chunk;
pub use riff::find_riff_size;
use riff::{process_avi, process_wav, process_webp};
use types::normalize_ext;
pub use types::{is_supported_media_ext, MediaRepairReport};

// ============================================================================
// 1. Accurate Carving Boundary Helpers
// ============================================================================

// ============================================================================
// 2. Public Media Inspection & Active Repair Entrypoints
// ============================================================================

/// Inspects a recovered media buffer without allocating repaired output copies and reports
/// whether it is intact, actively repairable, EXIF-thumbnail-rescuable, or truly unrecoverable.
pub fn inspect_media(ext: &str, data: &[u8]) -> MediaRepairReport {
    dispatch_media(ext, data, false).1
}

/// Inspects and actively repairs a recovered photo or video buffer into an openable/playable
/// byte vector whenever structurally possible.
pub fn repair_media(ext: &str, data: &[u8]) -> (Vec<u8>, MediaRepairReport) {
    let (repaired_opt, report) = dispatch_media(ext, data, true);
    match repaired_opt {
        Some(bytes) => (bytes, report),
        None => (data.to_vec(), report),
    }
}

fn dispatch_media(
    ext: &str,
    data: &[u8],
    build_output: bool,
) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 12 || is_uniform_or_empty(data) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Medya içeriği boş veya tamamen sıfırlanmış (TRIM/boş sektör); açılamaz.",
            ),
        );
    }

    let norm = normalize_ext(ext);
    let effective = if norm.is_empty() {
        detect_ext_by_magic(data).unwrap_or("")
    } else {
        norm.as_str()
    };

    match effective {
        "jpg" | "jpeg" => process_jpeg(data, build_output),
        "png" => process_png(data, build_output),
        "gif" => process_gif(data, build_output),
        "bmp" => process_bmp(data, build_output),
        "webp" => process_webp(data, build_output),
        "mp4" | "mov" | "m4v" => process_mp4(data, build_output),
        "avi" => process_avi(data, build_output),
        "mkv" | "webm" => process_mkv(data, build_output),
        "wav" => process_wav(data, build_output),
        "heic" | "heif" | "m4a" => (None, inspect_isobmff_generic(effective, data)),
        "tif" | "tiff" | "cr2" | "nef" => (None, inspect_tiff_like(data)),
        "ico" => (None, inspect_ico(data)),
        "svg" => (None, inspect_svg(data)),
        "psd" => (None, inspect_psd(data)),
        "mp3" => (None, inspect_mp3(data)),
        "flac" => (None, inspect_magic_simple(data, b"fLaC", "FLAC ses")),
        "ogg" => (None, inspect_magic_simple(data, b"OggS", "OGG ses")),
        "aac" => (None, inspect_aac(data)),
        "flv" => (None, inspect_magic_simple(data, b"FLV\x01", "FLV video")),
        "wmv" => (
            None,
            inspect_magic_simple(
                data,
                b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
                "WMV/ASF video",
            ),
        ),
        _ => {
            if let Some(magic_ext) = detect_ext_by_magic(data) {
                dispatch_media(magic_ext, data, build_output)
            } else {
                (
                    None,
                    MediaRepairReport::unrecoverable(
                        None,
                        None,
                        "Tanınabilir medya başlığı bulunamadı; açılamaz.",
                    ),
                )
            }
        }
    }
}

fn detect_ext_by_magic(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("jpg");
    }
    if data.starts_with(&PNG_SIGNATURE) {
        return Some("png");
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some("gif");
    }
    if data.starts_with(b"BM") && data.len() >= 54 {
        return Some("bmp");
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" {
        return match &data[8..12] {
            b"WEBP" => Some("webp"),
            b"AVI " => Some("avi"),
            b"WAVE" => Some("wav"),
            _ => None,
        };
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some("mkv");
    }
    None
}

// ============================================================================
// 9. MKV / WEBM (EBML) Inspection & Active Truncation Repair
// ============================================================================

fn read_ebml_id(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let first = *data.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 4 || pos + width > data.len() {
        return None;
    }
    let mut id = 0u32;
    for i in 0..width {
        id = (id << 8) | u32::from(data[pos + i]);
    }
    Some((id, width))
}

/// Returns `(Option<size>, vint_width)` where `None` means EBML "unknown size" (all 1-bits).
fn read_ebml_size(data: &[u8], pos: usize) -> Option<(Option<u64>, usize)> {
    let first = *data.get(pos)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 8 || pos + width > data.len() {
        return None;
    }
    let mask = if width == 8 {
        0u8
    } else {
        (1u8 << (8 - width)) - 1
    };
    let mut val = u64::from(first & mask);
    let mut all_ones = (first & mask) == mask;
    for i in 1..width {
        let b = data[pos + i];
        if b != 0xFF {
            all_ones = false;
        }
        val = (val << 8) | u64::from(b);
    }
    if all_ones {
        Some((None, width))
    } else {
        Some((Some(val), width))
    }
}

fn write_ebml_unknown_vint(buf: &mut [u8], pos: usize, width: usize) {
    if width == 0 || width > 8 || pos + width > buf.len() {
        return;
    }
    let lead = if width == 8 {
        0x01u8
    } else {
        (1u8 << (8 - width)) | ((1u8 << (8 - width)) - 1)
    };
    buf[pos] = lead;
    for b in &mut buf[pos + 1..pos + width] {
        *b = 0xFF;
    }
}

fn parse_mkv_video_dims(tracks_payload: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut w = None;
    let mut h = None;
    // Scan inside Tracks for Video (0xE0) -> PixelWidth (0xB0) & PixelHeight (0xBA)
    let mut pos = 0usize;
    while pos + 2 < tracks_payload.len() {
        if let Some((id, id_len)) = read_ebml_id(tracks_payload, pos) {
            if let Some((Some(sz), sz_len)) = read_ebml_size(tracks_payload, pos + id_len) {
                let body_start = pos + id_len + sz_len;
                let body_end = body_start.saturating_add(sz as usize);
                if body_end <= tracks_payload.len() {
                    if id == 0xAE || id == 0xE0 {
                        let (sw, sh) = parse_mkv_video_dims(&tracks_payload[body_start..body_end]);
                        if w.is_none() {
                            w = sw;
                        }
                        if h.is_none() {
                            h = sh;
                        }
                    } else if (id == 0xB0 || id == 0xBA) && (1..=4).contains(&sz) {
                        let mut v = 0u32;
                        for &b in &tracks_payload[body_start..body_end] {
                            v = (v << 8) | u32::from(b);
                        }
                        if (1..=16_384).contains(&v) {
                            if id == 0xB0 {
                                w = Some(v);
                            } else {
                                h = Some(v);
                            }
                        }
                    }
                    pos = body_end;
                    continue;
                }
            }
        }
        pos += 1;
    }
    (w, h)
}

fn process_mkv(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    if data.len() < 24 || !data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli MKV/WebM EBML başlığı bulunamadı; oynatılamaz.",
            ),
        );
    }

    let Some((Some(ebml_sz), ebml_vint_w)) = read_ebml_size(data, 4) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM EBML boyutu geçersiz; oynatılamaz.",
            ),
        );
    };
    let seg_search_start = 4 + ebml_vint_w + ebml_sz as usize;
    if seg_search_start + 8 > data.len() {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment başlığı eksik; oynatılamaz.",
            ),
        );
    }

    // Locate Segment (18 53 80 67)
    let seg_pos = if data[seg_search_start..].starts_with(&[0x18, 0x53, 0x80, 0x67]) {
        seg_search_start
    } else if let Some(rel) = data[seg_search_start..data.len().min(seg_search_start + 64)]
        .windows(4)
        .position(|w| w == [0x18, 0x53, 0x80, 0x67])
    {
        seg_search_start + rel
    } else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment (18 53 80 67) bulunamadı; oynatılamaz.",
            ),
        );
    };

    let Some((seg_sz_opt, seg_vint_w)) = read_ebml_size(data, seg_pos + 4) else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MKV/WebM Segment boyutu geçersiz; oynatılamaz.",
            ),
        );
    };

    let seg_body_start = seg_pos + 4 + seg_vint_w;
    let seg_truncated =
        seg_sz_opt.is_some_and(|sz| (seg_body_start as u64).saturating_add(sz) > data.len() as u64);

    // Walk Level-1 elements inside Segment for Tracks (16 54 AE 6B) and Cluster (1F 43 B6 75).
    let mut pos = seg_body_start;
    let mut has_tracks = false;
    let mut has_cluster = false;
    let mut width = None;
    let mut height = None;
    let mut truncated_cluster_vint: Option<(usize, usize)> = None;

    while pos + 4 <= data.len() {
        let Some((id, id_len)) = read_ebml_id(data, pos) else {
            break;
        };
        let Some((sz_opt, sz_w)) = read_ebml_size(data, pos + id_len) else {
            break;
        };
        let body_start = pos + id_len + sz_w;
        if body_start > data.len() {
            break;
        }

        match id {
            0x1654_AE6B => {
                // Tracks
                let body_end = sz_opt
                    .map(|s| (body_start as u64).saturating_add(s).min(data.len() as u64) as usize)
                    .unwrap_or(data.len());
                if body_end > body_start + 4 {
                    has_tracks = true;
                    let (w, h) = parse_mkv_video_dims(&data[body_start..body_end]);
                    if width.is_none() {
                        width = w;
                        height = h;
                    }
                }
            }
            0x1F43_B675 => {
                // Cluster
                let avail = data.len() - body_start;
                if avail >= 4 && has_nontrivial_bytes(&data[body_start..], 2) {
                    has_cluster = true;
                    if sz_opt
                        .is_some_and(|s| (body_start as u64).saturating_add(s) > data.len() as u64)
                    {
                        truncated_cluster_vint = Some((pos + id_len, sz_w));
                    }
                }
            }
            _ => {}
        }

        match sz_opt {
            Some(sz) => {
                let next = (body_start as u64).saturating_add(sz);
                if next > data.len() as u64 {
                    break;
                }
                pos = next as usize;
            }
            None => {
                // Unknown-sized element: scan forward for Tracks/Cluster signatures if still missing.
                if !has_tracks {
                    if let Some(rel) = data[body_start..]
                        .windows(4)
                        .position(|w| w == [0x16, 0x54, 0xAE, 0x6B])
                    {
                        pos = body_start + rel;
                        continue;
                    }
                }
                if !has_cluster {
                    if let Some(rel) = data[body_start..]
                        .windows(4)
                        .position(|w| w == [0x1F, 0x43, 0xB6, 0x75])
                    {
                        pos = body_start + rel;
                        continue;
                    }
                }
                break;
            }
        }
    }

    if !has_tracks || !has_cluster {
        return (
            None,
            MediaRepairReport::unrecoverable(
                width,
                height,
                "MKV/WebM iz bilgisi (Tracks) veya medya kümesi (Cluster) eksik; oynatılamaz.",
            ),
        );
    }

    if seg_truncated || truncated_cluster_vint.is_some() {
        let out = if build_output {
            let mut repaired = data.to_vec();
            if seg_truncated {
                write_ebml_unknown_vint(&mut repaired, seg_pos + 4, seg_vint_w);
            }
            if let Some((vpos, vw)) = truncated_cluster_vint {
                write_ebml_unknown_vint(&mut repaired, vpos, vw);
            }
            Some(repaired)
        } else {
            None
        };
        return (
            out,
            MediaRepairReport::repaired(
                width,
                height,
                "Kesilmiş MKV/WebM segment/küme boyutu onarıldı; kurtarılan bölüm oynatılabilir.",
            ),
        );
    }

    (
        if build_output {
            Some(data.to_vec())
        } else {
            None
        },
        MediaRepairReport::intact(
            width,
            height,
            "MKV/WebM yapısı (EBML + Tracks + Cluster) sağlam; doğrudan oynatılabilir.",
        ),
    )
}

// ============================================================================
// 10. Lightweight Structural Checks for Secondary Photo/Audio/Video Formats
// ============================================================================

fn inspect_isobmff_generic(ext: &str, data: &[u8]) -> MediaRepairReport {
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

fn inspect_tiff_like(data: &[u8]) -> MediaRepairReport {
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

fn inspect_ico(data: &[u8]) -> MediaRepairReport {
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

fn inspect_svg(data: &[u8]) -> MediaRepairReport {
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(8192)]) {
        if text.to_ascii_lowercase().contains("<svg") {
            return MediaRepairReport::intact(None, None, "SVG vektör yapısı geçerli; açılabilir.");
        }
    }
    MediaRepairReport::unrecoverable(None, None, "Geçerli SVG içeriği bulunamadı; açılamaz.")
}

fn inspect_psd(data: &[u8]) -> MediaRepairReport {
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

fn inspect_mp3(data: &[u8]) -> MediaRepairReport {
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

fn inspect_aac(data: &[u8]) -> MediaRepairReport {
    let has_adts = data.len() >= 7 && data[0] == 0xFF && (data[1] & 0xF0) == 0xF0;
    let has_ftyp = data.len() >= 16 && &data[4..8] == b"ftyp";
    if (has_adts || has_ftyp) && has_nontrivial_bytes(data, 8) {
        MediaRepairReport::intact(None, None, "AAC ses akışı sağlam; oynatılabilir.")
    } else {
        MediaRepairReport::unrecoverable(None, None, "AAC ses başlığı bulunamadı; oynatılamaz.")
    }
}

fn inspect_magic_simple(data: &[u8], magic: &[u8], label: &str) -> MediaRepairReport {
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

// ============================================================================
// 11. Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_jpeg(
        width: u16,
        height: u16,
        app1_payload: Option<&[u8]>,
        scan: &[u8],
        with_eoi: bool,
    ) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        if let Some(app1) = app1_payload {
            out.extend_from_slice(&[0xFF, 0xE1]);
            let len = (app1.len() + 2) as u16;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(app1);
        }
        // DQT (minimal valid 65-byte quantization table)
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        out.extend_from_slice(&[16u8; 64]);
        // SOF0 (8-bit, 1 component)
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        // DHT (minimal valid Huffman table)
        out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00]);
        let mut counts = [0u8; 16];
        counts[0] = 1;
        out.extend_from_slice(&counts);
        out.push(0x00);
        // SOS (1 component)
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        out.extend_from_slice(scan);
        if with_eoi {
            out.extend_from_slice(&[0xFF, 0xD9]);
        }
        out
    }

    fn build_valid_png(width: u32, height: u32, idat_payload: &[u8], with_iend: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
        push_png_chunk(&mut out, b"IHDR", &ihdr);
        push_png_chunk(&mut out, b"IDAT", idat_payload);
        if with_iend {
            out.extend_from_slice(&PNG_IEND_CHUNK);
        }
        out
    }

    fn build_ftyp_box() -> Vec<u8> {
        let mut pay = Vec::new();
        pay.extend_from_slice(b"isom");
        pay.extend_from_slice(&0x0000_0200u32.to_be_bytes());
        pay.extend_from_slice(b"isomiso2avc1mp41");
        mp4_box(b"ftyp", &pay)
    }

    // Genuine 1280x720 H.264 Baseline Level 3.1 SPS NAL unit (Exp-Golomb verified).
    fn sample_h264_sps_1280x720() -> Vec<u8> {
        vec![0x67, 0x42, 0xC0, 0x1F, 0xF4, 0x02, 0x80, 0x2D, 0xC8]
    }

    fn sample_h264_pps() -> Vec<u8> {
        vec![0x68, 0xCE, 0x38, 0x80]
    }

    #[test]
    fn jpeg_find_end_ignores_embedded_exif_thumbnail_eoi() {
        let thumb = build_minimal_jpeg(160, 120, None, &[0x12, 0x34, 0x56, 0x78], true);
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0".to_vec();
        exif.extend_from_slice(&thumb);
        let main_scan = &[
            0xAA, 0xFF, 0x00, 0xBB, 0xFF, 0xD0, 0xCC, 0xDD, 0xFF, 0x00, 0xEE, 0x11,
        ];
        let mut full = build_minimal_jpeg(4000, 3000, Some(&exif), main_scan, true);
        let real_len = full.len();
        full.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0xD9]); // trailing disk garbage

        assert_eq!(find_jpeg_end(&full), Some(real_len));
        let report = inspect_media("jpg", &full);
        assert_eq!(report.status, "intact");
        assert!(report.openable);
        assert!(!report.repaired);
        assert_eq!(report.width, Some(4000));
        assert_eq!(report.height, Some(3000));
    }

    #[test]
    fn jpeg_truncated_repair_trims_zeros_and_appends_eoi() {
        let mut broken = build_minimal_jpeg(
            1920,
            1080,
            None,
            &[0x45, 0x67, 0x89, 0xAB, 0xCD, 0xFF, 0x00, 0x00, 0x00, 0x00],
            false,
        );
        // Add a dangling 0xFF at EOF too.
        broken.push(0xFF);

        let inspected = inspect_media("jpeg", &broken);
        assert_eq!(inspected.status, "repaired");
        assert!(inspected.openable);
        assert!(inspected.repaired);

        let (fixed, report) = repair_media("jpeg", &broken);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert!(report.repaired);
        assert!(fixed.ends_with(&[0xFF, 0xD9]));
        assert_eq!(fixed[fixed.len() - 3], 0xCD);

        // Round-trip: repaired output MUST inspect as completely intact!
        let recheck = inspect_media("jpg", &fixed);
        assert_eq!(recheck.status, "intact");
        assert!(recheck.openable);
        assert!(!recheck.repaired);
        assert_eq!(recheck.width, Some(1920));
        assert_eq!(recheck.height, Some(1080));
    }

    #[test]
    fn jpeg_damaged_tail_marker_repairs_cleanly() {
        // Scan data followed by an overwritten sector containing invalid unstuffed marker FF 42.
        let damaged = build_minimal_jpeg(
            800,
            600,
            None,
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0xFF, 0x42, 0x99, 0x88, 0x77],
            false,
        );
        let (fixed, report) = repair_media("jpg", &damaged);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert!(fixed.ends_with(&[0x55, 0xFF, 0xD9]));
        assert_eq!(inspect_media("jpg", &fixed).status, "intact");
    }

    #[test]
    fn jpeg_exif_thumbnail_rescued_when_main_scan_corrupted() {
        let thumb = build_minimal_jpeg(320, 240, None, &[0x2A, 0x3B, 0x4C, 0x5D, 0x6E], true);
        let mut exif = b"Exif\0\0MM\0*\0\0\0\x08".to_vec();
        exif.extend_from_slice(&thumb);

        // Main photo has APP1 with intact EXIF thumbnail, then zeroed/corrupted main body (no SOS).
        let mut corrupt_main = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let app1_len = (exif.len() + 2) as u16;
        corrupt_main.extend_from_slice(&app1_len.to_be_bytes());
        corrupt_main.extend_from_slice(&exif);
        corrupt_main.extend_from_slice(&[0x00; 256]);

        let (rescued, report) = repair_media("jpg", &corrupt_main);
        assert_eq!(report.status, "thumbnail_rescued");
        assert!(report.openable);
        assert!(report.repaired);
        assert_eq!(report.width, Some(320));
        assert_eq!(report.height, Some(240));
        assert_eq!(rescued, thumb);
        assert_eq!(inspect_media("jpg", &rescued).status, "intact");
    }

    #[test]
    fn jpeg_zeros_and_garbage_are_unrecoverable() {
        let zeros = vec![0u8; 4096];
        let r0 = inspect_media("jpg", &zeros);
        assert_eq!(r0.status, "unrecoverable");
        assert!(!r0.openable);

        let mut fake = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        fake.extend_from_slice(&[0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01]);
        fake.extend_from_slice(&[0x55; 256]); // random junk, no SOF/DQT/DHT/SOS
        let r1 = inspect_media("jpg", &fake);
        assert_eq!(r1.status, "unrecoverable");
        assert!(!r1.openable);
    }

    #[test]
    fn png_find_end_walks_chunks_and_repairs_truncated_idat_and_iend() {
        // Real RFC 1950 zlib header (0x78 0x9C) + payload that even contains literal "IEND\xAE\x42\x60\x82"!
        let mut idat_data = vec![0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0x00];
        idat_data.extend_from_slice(b"IEND\xAE\x42\x60\x82");
        idat_data.extend_from_slice(&[0x05, 0xFE, 0x02, 0xFE]);

        let intact = build_valid_png(64, 48, &idat_data, true);
        let mut with_junk = intact.clone();
        with_junk.extend_from_slice(&[0xAA; 64]);
        assert_eq!(find_png_end(&with_junk), Some(intact.len()));
        assert_eq!(inspect_media("png", &with_junk).status, "intact");

        // Truncate mid-IDAT (drop last 18 bytes covering tail of IDAT + CRC + entire IEND)
        let truncated = &intact[..intact.len() - 18];
        let (repaired, report) = repair_media("png", truncated);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert!(report.repaired);
        assert_eq!(report.width, Some(64));
        assert_eq!(report.height, Some(48));
        assert!(repaired.ends_with(&PNG_IEND_CHUNK));

        // Verify round-trip CRC & chunk structure is 100% intact!
        let recheck = inspect_media("png", &repaired);
        assert_eq!(recheck.status, "intact");
        assert!(recheck.openable);
        assert!(!recheck.repaired);
    }

    #[test]
    fn png_zeroed_idat_is_unrecoverable() {
        let bad = build_valid_png(100, 100, &[0x00; 32], true);
        let report = inspect_media("png", &bad);
        assert_eq!(report.status, "unrecoverable");
        assert!(!report.openable);
    }

    #[test]
    fn mp4_find_size_supports_32bit_and_64bit_largesize_boxes() {
        let ftyp = build_ftyp_box();
        let free_box = mp4_box(b"free", &[0u8; 16]);
        // Build 64-bit largesize mdat (`size32 == 1`)
        let payload = vec![0xABu8; 64];
        let mut mdat64 = Vec::new();
        mdat64.extend_from_slice(&1u32.to_be_bytes());
        mdat64.extend_from_slice(b"mdat");
        mdat64.extend_from_slice(&((16 + payload.len()) as u64).to_be_bytes());
        mdat64.extend_from_slice(&payload);

        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&free_box);
        mp4.extend_from_slice(&mdat64);
        let exact_end = mp4.len();
        mp4.extend_from_slice(b"GARBAGE_TRAILING_SECTOR_DATA_123456");

        assert_eq!(find_mp4_size(&mp4), Some(exact_end));
    }

    #[test]
    fn mp4_missing_moov_synthesizes_valid_moov_from_avcc_h264_frames() {
        let ftyp = build_ftyp_box();
        let sps = sample_h264_sps_1280x720();
        let pps = sample_h264_pps();
        let idr1 = vec![0x65, 0x88, 0x84, 0x21, 0xA0, 0x33, 0x44, 0x55, 0x66, 0x77];
        let pframe = vec![0x41, 0x9A, 0x24, 0x6C, 0x88, 0x99, 0xAA, 0xBB];
        let idr2 = vec![0x65, 0x88, 0x84, 0x01, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];

        let mut mdat_body = Vec::new();
        for nal in [&sps, &pps, &idr1, &pframe, &idr2] {
            mdat_body.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            mdat_body.extend_from_slice(nal);
        }
        // Simulate truncated mdat: declared size is 500 KiB larger than actual bytes, NO moov!
        let mut broken_mp4 = Vec::new();
        broken_mp4.extend_from_slice(&ftyp);
        let fake_mdat_len = (8 + mdat_body.len() + 500_000) as u32;
        broken_mp4.extend_from_slice(&fake_mdat_len.to_be_bytes());
        broken_mp4.extend_from_slice(b"mdat");
        broken_mp4.extend_from_slice(&mdat_body);

        let inspected = inspect_media("mp4", &broken_mp4);
        assert_eq!(inspected.status, "repaired");
        assert!(inspected.openable);
        assert!(inspected.repaired);
        assert_eq!(inspected.width, Some(1280));
        assert_eq!(inspected.height, Some(720));

        let (repaired, report) = repair_media("mp4", &broken_mp4);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert!(report.note_tr.contains("3 kare"));

        // Verify synthesized boxes (`moov`, `avcC`, `stsz`, `stco`, `stss`) are genuinely present!
        assert!(repaired.windows(4).any(|w| w == b"moov"));
        assert!(repaired.windows(4).any(|w| w == b"avcC"));
        assert!(repaired.windows(4).any(|w| w == b"stsz"));
        assert!(repaired.windows(4).any(|w| w == b"stco"));
        assert!(repaired.windows(4).any(|w| w == b"stss"));

        // Verify round-trip inspection passes as 100% intact with exact dimensions!
        let recheck = inspect_media("mp4", &repaired);
        assert_eq!(recheck.status, "intact");
        assert!(recheck.openable);
        assert!(!recheck.repaired);
        assert_eq!(recheck.width, Some(1280));
        assert_eq!(recheck.height, Some(720));
        assert_eq!(find_mp4_size(&repaired), Some(repaired.len()));
    }

    #[test]
    fn mp4_missing_moov_annex_b_fallback_converts_and_synthesizes_moov() {
        let ftyp = build_ftyp_box();
        let sps = sample_h264_sps_1280x720();
        let pps = sample_h264_pps();
        let idr = vec![0x65, 0x88, 0x84, 0x10, 0x20, 0x30, 0x40, 0x50];

        let mut mdat_body = Vec::new();
        for nal in [&sps, &pps, &idr] {
            mdat_body.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            mdat_body.extend_from_slice(nal);
        }
        let mut broken = Vec::new();
        broken.extend_from_slice(&ftyp);
        broken.extend_from_slice(&mp4_box(b"mdat", &mdat_body));

        let (repaired, report) = repair_media("mov", &broken);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert_eq!(report.width, Some(1280));
        assert_eq!(report.height, Some(720));
        assert_eq!(inspect_media("mov", &repaired).status, "intact");
    }

    #[test]
    fn mp4_faststart_truncated_mdat_patches_mdat_size() {
        let ftyp = build_ftyp_box();
        let sps = sample_h264_sps_1280x720();
        let pps = sample_h264_pps();
        let sps_info = parse_h264_sps(&sps);
        let moov = synthesize_moov(
            &sps_info,
            &sps,
            &pps,
            &[VideoSample {
                offset: 512,
                size: 16,
                is_sync: true,
            }],
        );
        let mut faststart = Vec::new();
        faststart.extend_from_slice(&ftyp);
        faststart.extend_from_slice(&moov);
        // Truncated mdat claiming 100 KiB when only 64 bytes exist.
        faststart.extend_from_slice(&100_000u32.to_be_bytes());
        faststart.extend_from_slice(b"mdat");
        faststart.extend_from_slice(&[0x5A; 64]);

        let (repaired, report) = repair_media("mp4", &faststart);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert_eq!(inspect_media("mp4", &repaired).status, "intact");
    }

    #[test]
    fn mp4_garbage_or_empty_mdat_without_moov_is_unrecoverable() {
        let ftyp = build_ftyp_box();
        let mut garbage_mp4 = ftyp.clone();
        garbage_mp4.extend_from_slice(&mp4_box(
            b"mdat",
            &[
                0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xAA,
            ],
        ));
        let r1 = inspect_media("mp4", &garbage_mp4);
        assert_eq!(r1.status, "unrecoverable");
        assert!(!r1.openable);

        let mut zero_mp4 = ftyp;
        zero_mp4.extend_from_slice(&mp4_box(b"mdat", &[0u8; 256]));
        let r2 = inspect_media("mp4", &zero_mp4);
        assert_eq!(r2.status, "unrecoverable");
        assert!(!r2.openable);
    }

    #[test]
    fn gif_truncated_subblock_repairs_length_and_appends_trailer() {
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&16u16.to_le_bytes()); // width
        gif.extend_from_slice(&16u16.to_le_bytes()); // height
        gif.extend_from_slice(&[0x00, 0x00, 0x00]); // no GCT
                                                    // Image descriptor
        gif.push(0x2C);
        gif.extend_from_slice(&[0, 0, 0, 0]); // left, top
        gif.extend_from_slice(&16u16.to_le_bytes());
        gif.extend_from_slice(&16u16.to_le_bytes());
        gif.push(0x00); // packed
        gif.push(0x02); // LZW min code size
        gif.push(0x20); // sub-block declares 32 bytes, but only 5 survive!
        gif.extend_from_slice(&[0x4C, 0x01, 0x02, 0x03, 0x04]);

        let (repaired, report) = repair_media("gif", &gif);
        assert_eq!(report.status, "repaired");
        assert!(report.openable);
        assert!(repaired.ends_with(&[0x00, 0x3B]));
        assert_eq!(inspect_media("gif", &repaired).status, "intact");
    }

    #[test]
    fn bmp_truncated_clamps_height_preserving_sign() {
        for height_i32 in [10i32, -10i32] {
            let width = 4u32; // 4 * 3 = 12 bytes per row (already 4-byte aligned)
            let row_stride = 12usize;
            let full_img_sz = row_stride * 10;
            let total_sz = 54 + full_img_sz;

            let mut bmp = Vec::with_capacity(54 + row_stride * 4 + 5);
            bmp.extend_from_slice(b"BM");
            bmp.extend_from_slice(&(total_sz as u32).to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&54u32.to_le_bytes()); // bfOffBits
            bmp.extend_from_slice(&40u32.to_le_bytes()); // biSize
            bmp.extend_from_slice(&(width as i32).to_le_bytes());
            bmp.extend_from_slice(&height_i32.to_le_bytes());
            bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
            bmp.extend_from_slice(&24u16.to_le_bytes()); // 24bpp
            bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
            bmp.extend_from_slice(&(full_img_sz as u32).to_le_bytes());
            bmp.extend_from_slice(&[0u8; 16]); // pels/colors
                                               // Only 4 complete scanlines + 5 partial bytes survived!
            bmp.extend_from_slice(&vec![0x7F; row_stride * 4 + 5]);

            let (repaired, report) = repair_media("bmp", &bmp);
            assert_eq!(report.status, "repaired");
            assert!(report.openable);
            assert_eq!(report.width, Some(4));
            assert_eq!(report.height, Some(4));
            let patched_h = read_i32_le(&repaired, 22).unwrap();
            assert_eq!(patched_h, if height_i32 < 0 { -4 } else { 4 });
            assert_eq!(repaired.len(), 54 + row_stride * 4);
            assert_eq!(inspect_media("bmp", &repaired).status, "intact");
        }
    }

    #[test]
    fn webp_and_avi_truncated_headers_repair_cleanly() {
        // Truncated WebP VP8L (lossless 320x240)
        let bits: u32 = (320 - 1) | ((240 - 1) << 14);
        let mut vp8l = vec![0x2F];
        vp8l.extend_from_slice(&bits.to_le_bytes());
        vp8l.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&50_000u32.to_le_bytes()); // claims 50 KiB
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(b"VP8L");
        webp.extend_from_slice(&49_988u32.to_le_bytes());
        webp.extend_from_slice(&vp8l);

        assert_eq!(find_riff_size(&webp), Some(webp.len()));
        let (repaired_webp, webp_rep) = repair_media("webp", &webp);
        assert_eq!(webp_rep.status, "repaired");
        assert!(webp_rep.openable);
        assert_eq!(webp_rep.width, Some(320));
        assert_eq!(webp_rep.height, Some(240));
        assert_eq!(inspect_media("webp", &repaired_webp).status, "intact");

        // Truncated AVI (`RIFF....AVI ` + `LIST hdrl` + truncated `LIST movi`)
        let mut avih = vec![0u8; 56];
        avih[32..36].copy_from_slice(&640u32.to_le_bytes());
        avih[36..40].copy_from_slice(&360u32.to_le_bytes());
        let mut hdrl = b"hdrl".to_vec();
        hdrl.extend_from_slice(b"avih");
        hdrl.extend_from_slice(&(avih.len() as u32).to_le_bytes());
        hdrl.extend_from_slice(&avih);

        let mut avi = Vec::new();
        avi.extend_from_slice(b"RIFF");
        avi.extend_from_slice(&999_999u32.to_le_bytes());
        avi.extend_from_slice(b"AVI ");
        avi.extend_from_slice(b"LIST");
        avi.extend_from_slice(&(hdrl.len() as u32).to_le_bytes());
        avi.extend_from_slice(&hdrl);
        avi.extend_from_slice(b"LIST");
        avi.extend_from_slice(&500_000u32.to_le_bytes()); // truncated movi!
        avi.extend_from_slice(b"movi");
        // One complete frame + one partial frame
        avi.extend_from_slice(b"00dc");
        avi.extend_from_slice(&12u32.to_le_bytes());
        avi.extend_from_slice(&[0x33; 12]);
        avi.extend_from_slice(b"00dc");
        avi.extend_from_slice(&400u32.to_le_bytes());
        avi.extend_from_slice(&[0x44; 10]);

        let (repaired_avi, avi_rep) = repair_media("avi", &avi);
        assert_eq!(avi_rep.status, "repaired");
        assert!(avi_rep.openable);
        assert_eq!(avi_rep.width, Some(640));
        assert_eq!(avi_rep.height, Some(360));
        assert_eq!(inspect_media("avi", &repaired_avi).status, "intact");
    }

    #[test]
    fn mkv_intact_repaired_and_unrecoverable() {
        let mut mkv = vec![0x1A, 0x45, 0xDF, 0xA3, 0x84, 0x42, 0x86, 0x81, 0x01]; // EBML header (4 bytes body)
                                                                                  // Segment with 2-byte finite VINT declaring 2000 bytes (truncated!)
        mkv.extend_from_slice(&[0x18, 0x53, 0x80, 0x67, 0x47, 0xD0]);
        // Tracks (16 54 AE 6B) with 12-byte body containing TrackEntry -> Video -> 640x480
        let mut video = vec![0xB0, 0x82, 0x02, 0x80, 0xBA, 0x82, 0x01, 0xE0]; // 640 x 480
        let mut v_el = vec![0xE0, (0x80 | video.len() as u8)];
        v_el.append(&mut video);
        let mut te_el = vec![0xAE, (0x80 | v_el.len() as u8)];
        te_el.append(&mut v_el);
        mkv.extend_from_slice(&[0x16, 0x54, 0xAE, 0x6B, (0x80 | te_el.len() as u8)]);
        mkv.extend_from_slice(&te_el);
        // Cluster (1F 43 B6 75) declaring 500 bytes (truncated to 10 bytes!)
        mkv.extend_from_slice(&[0x1F, 0x43, 0xB6, 0x75, 0x41, 0xF4]);
        mkv.extend_from_slice(&[0xE7, 0x81, 0x00, 0xA3, 0x85, 0x81, 0x00, 0x00, 0x80, 0x55]);

        let (repaired, rep) = repair_media("mkv", &mkv);
        assert_eq!(rep.status, "repaired");
        assert!(rep.openable);
        assert_eq!(rep.width, Some(640));
        assert_eq!(rep.height, Some(480));
        assert_eq!(inspect_media("mkv", &repaired).status, "intact");

        // Missing Cluster -> unrecoverable
        let no_cluster = &mkv[..mkv.len() - 16];
        let bad = inspect_media("webm", no_cluster);
        assert_eq!(bad.status, "unrecoverable");
        assert!(!bad.openable);
    }

    #[test]
    fn mp4_interleaved_audio_packets_still_recover_h264_frames() {
        let ftyp = build_ftyp_box();
        let sps = sample_h264_sps_1280x720();
        let pps = sample_h264_pps();
        let idr = vec![0x65, 0x88, 0x84, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let p1 = vec![0x41, 0x9A, 0x11, 0x22, 0x33, 0x44, 0x55];
        let fake_aac = vec![
            0x21, 0x10, 0x05, 0x20, 0xA4, 0x1B, 0x99, 0x7E, 0x44, 0x33, 0x22,
        ];

        let mut mdat_body = Vec::new();
        mdat_body.extend_from_slice(&fake_aac); // leading AAC audio chunk
        for nal in [&sps, &pps, &idr] {
            mdat_body.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            mdat_body.extend_from_slice(nal);
        }
        mdat_body.extend_from_slice(&fake_aac); // interleaved AAC audio chunk
        mdat_body.extend_from_slice(&(p1.len() as u32).to_be_bytes());
        mdat_body.extend_from_slice(&p1);

        let mut broken = Vec::new();
        broken.extend_from_slice(&ftyp);
        broken.extend_from_slice(&mp4_box(b"mdat", &mdat_body));

        let (repaired, rep) = repair_media("mp4", &broken);
        assert_eq!(rep.status, "repaired");
        assert!(rep.openable);
        assert!(rep.note_tr.contains("2 kare"));
        assert_eq!(inspect_media("mp4", &repaired).status, "intact");
    }

    #[test]
    fn progressive_jpeg_and_wav_repair_work() {
        // Progressive JPEG (SOF2 + 2 SOS scans)
        let mut prog = vec![0xFF, 0xD8];
        prog.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        prog.extend_from_slice(&[16u8; 64]);
        prog.extend_from_slice(&[
            0xFF, 0xC2, 0x00, 0x0B, 0x08, 0x01, 0x00, 0x01, 0x40, 0x01, 0x01, 0x11, 0x00,
        ]);
        prog.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x14, 0x00]);
        let mut counts = [0u8; 16];
        counts[0] = 1;
        prog.extend_from_slice(&counts);
        prog.push(0x00);
        // Scan 1
        prog.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00]);
        prog.extend_from_slice(&[0x12, 0x34, 0x56]);
        // Scan 2
        prog.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x01, 0x3F, 0x00]);
        prog.extend_from_slice(&[0x78, 0x9A, 0xBC, 0xFF, 0xD9]);

        let p_rep = inspect_media("jpg", &prog);
        assert_eq!(p_rep.status, "intact");
        assert!(p_rep.openable);
        assert_eq!(p_rep.width, Some(320));
        assert_eq!(p_rep.height, Some(256));

        // Truncated WAV
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&50_000u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&[1, 0, 2, 0, 0x44, 0xAC, 0, 0, 0x10, 0xB1, 2, 0, 4, 0, 16, 0]);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&49_000u32.to_le_bytes());
        wav.extend_from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]);

        let (repaired_wav, w_rep) = repair_media("wav", &wav);
        assert_eq!(w_rep.status, "repaired");
        assert!(w_rep.openable);
        assert_eq!(inspect_media("wav", &repaired_wav).status, "intact");
    }

    #[test]
    fn png_multi_idat_truncated_in_second_chunk_repairs_cleanly() {
        let mut png = Vec::new();
        png.extend_from_slice(&PNG_SIGNATURE);
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&256u32.to_be_bytes());
        ihdr.extend_from_slice(&256u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        push_png_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9C, 0x62, 0x60, 0x01, 0x02, 0x03, 0x04],
        );
        // Second IDAT chunk truncated mid-stream (declares 100 bytes, only 10 survive, no IEND)
        png.extend_from_slice(&100u32.to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33, 0x44, 0x55]);

        let (repaired, rep) = repair_media("png", &png);
        assert_eq!(rep.status, "repaired");
        assert!(rep.openable);
        assert_eq!(rep.width, Some(256));
        assert_eq!(rep.height, Some(256));
        assert!(repaired.ends_with(&PNG_IEND_CHUNK));
        assert_eq!(inspect_media("png", &repaired).status, "intact");
    }

    #[test]
    fn mp4_high_profile_1080p_cropped_sps_and_midframe_truncation() {
        let ftyp = build_ftyp_box();
        // Genuine High Profile (100) Level 4.0 1920x1080 SPS (68*16=1088 minus crop_bottom=4*2 -> 1080)
        let sps_1080p = vec![
            0x67, 0x64, 0x00, 0x28, 0xAC, 0xEC, 0x07, 0x80, 0x22, 0x7E, 0x54,
        ];
        let pps = sample_h264_pps();
        let idr = vec![0x65, 0x88, 0x84, 0x21, 0xA0, 0x11, 0x22, 0x33, 0x44];
        let p1 = vec![0x41, 0x9A, 0x24, 0x6C, 0x55, 0x66, 0x77, 0x88];

        let mut mdat_body = Vec::new();
        for nal in [&sps_1080p, &pps, &idr, &p1] {
            mdat_body.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            mdat_body.extend_from_slice(nal);
        }
        // Append a mid-frame truncated P-slice claiming 8000 bytes when only 12 bytes survived
        mdat_body.extend_from_slice(&8000u32.to_be_bytes());
        mdat_body.extend_from_slice(&[
            0x41, 0x9A, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
        ]);

        let mut broken = Vec::new();
        broken.extend_from_slice(&ftyp);
        broken.extend_from_slice(&0u32.to_be_bytes()); // size == 0 ("extends to EOF")
        broken.extend_from_slice(b"mdat");
        broken.extend_from_slice(&mdat_body);

        let (repaired, rep) = repair_media("mp4", &broken);
        assert_eq!(rep.status, "repaired");
        assert!(rep.openable);
        assert_eq!(rep.width, Some(1920));
        assert_eq!(rep.height, Some(1080));
        assert!(rep.note_tr.contains("2 kare"));
        assert_eq!(inspect_media("mp4", &repaired).status, "intact");
    }
}
