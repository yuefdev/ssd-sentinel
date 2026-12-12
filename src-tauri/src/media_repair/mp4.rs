use super::bytes::{has_nontrivial_bytes, read_u16_be, read_u32_be, read_u64_be, MAX_MP4_BOX_CAP};
use super::h264::{
    parse_h264_sps, scan_mdat_h264_annex_b, scan_mdat_h264_avcc, SpsInfo, VideoSample,
};
use super::types::MediaRepairReport;

/// Walks top-level ISO-BMFF boxes (`ftyp`, `free`, `skip`, `wide`, `mdat`, `moov`, `meta`,
/// `uuid`, `pdin`, `styp`, `moof`, `mfra`, etc.) supporting both 32-bit size and 64-bit
/// `largesize` (`size == 1`), returning the true end of all contiguous valid boxes.
pub fn find_mp4_size(data: &[u8]) -> Option<usize> {
    if data.len() < 16 {
        return None;
    }

    let mut pos = 0usize;
    let mut seen_ftyp = false;
    let mut seen_second_box = false;
    let mut best_end = 0usize;

    while pos + 8 <= data.len() {
        let size32 = read_u32_be(data, pos)? as u64;
        let fourcc: [u8; 4] = data[pos + 4..pos + 8].try_into().ok()?;

        if pos == 0 {
            if &fourcc == b"ftyp" {
                if !(12..=512).contains(&size32) {
                    return None;
                }
                if !is_valid_ftyp_brand(data, pos + 8) {
                    return None;
                }
                seen_ftyp = true;
            } else if matches!(&fourcc, b"wide" | b"free" | b"skip") && (8..=64).contains(&size32) {
                // QuickTime MOV occasionally places a leading `wide`/`free` box before `ftyp`/`mdat`.
            } else {
                return None;
            }
        } else if !is_known_mp4_top_box(&fourcc) {
            break;
        } else if &fourcc == b"ftyp" {
            if !(12..=512).contains(&size32) || !is_valid_ftyp_brand(data, pos + 8) {
                break;
            }
            seen_ftyp = true;
        }

        let (box_size, hdr_len) = if size32 == 1 {
            if pos + 16 > data.len() {
                break;
            }
            let sz64 = read_u64_be(data, pos + 8)?;
            if sz64 < 16 {
                break;
            }
            (sz64, 16usize)
        } else if size32 == 0 {
            // Extends to end of file/slice.
            let rem = (data.len() - pos) as u64;
            if rem < 8 {
                break;
            }
            if pos > 0 {
                seen_second_box = true;
            }
            best_end = data.len();
            break;
        } else {
            if size32 < 8 {
                break;
            }
            (size32, 8usize)
        };

        let _ = hdr_len;
        let Some(next_u64) = (pos as u64).checked_add(box_size) else {
            break;
        };

        if pos > 0 {
            seen_second_box = true;
        }

        if next_u64 <= data.len() as u64 {
            pos = next_u64 as usize;
            best_end = pos;
        } else {
            // Box extends past current slice (e.g. a multi-MiB `mdat` inside a 2 MiB carving window).
            if next_u64 <= MAX_MP4_BOX_CAP {
                best_end = next_u64 as usize;
            } else if seen_second_box {
                best_end = data.len();
            }
            break;
        }
    }

    if seen_ftyp && seen_second_box && best_end >= 24 {
        Some(best_end)
    } else {
        None
    }
}

// ============================================================================
// 8. MP4 / MOV / M4V Box Parser, H.264 Scanner & Full `moov` Synthesizer
// ============================================================================

fn is_known_mp4_top_box(fourcc: &[u8; 4]) -> bool {
    matches!(
        fourcc,
        b"ftyp"
            | b"free"
            | b"skip"
            | b"wide"
            | b"mdat"
            | b"moov"
            | b"meta"
            | b"uuid"
            | b"pdin"
            | b"styp"
            | b"moof"
            | b"mfra"
            | b"sidx"
            | b"ssix"
            | b"prft"
            | b"emsg"
            | b"pnot"
            | b"pict"
            | b"junk"
    )
}

fn is_valid_ftyp_brand(data: &[u8], off: usize) -> bool {
    let Some(brand) = data.get(off..off + 4) else {
        return false;
    };
    brand
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_')
}

#[derive(Clone, Debug)]
pub(super) struct Mp4Box {
    pub(super) fourcc: [u8; 4],
    offset: usize,
    hdr_len: usize,
    declared_size: u64,
    size_was_zero: bool,
    avail_end: usize,
    pub(super) truncated: bool,
}

pub(super) fn walk_mp4_top_boxes(data: &[u8]) -> Vec<Mp4Box> {
    let mut boxes = Vec::new();
    let mut pos = 0usize;

    while pos + 8 <= data.len() {
        let Some(size32) = read_u32_be(data, pos).map(u64::from) else {
            break;
        };
        let fourcc: [u8; 4] = match data[pos + 4..pos + 8].try_into() {
            Ok(v) => v,
            Err(_) => break,
        };
        if !is_known_mp4_top_box(&fourcc) {
            break;
        }

        let (declared_size, hdr_len, size_was_zero) = if size32 == 1 {
            let Some(sz64) = read_u64_be(data, pos + 8) else {
                break;
            };
            if sz64 < 16 {
                break;
            }
            (sz64, 16usize, false)
        } else if size32 == 0 {
            let rem = (data.len() - pos) as u64;
            if rem < 8 {
                break;
            }
            (rem, 8usize, true)
        } else {
            if size32 < 8 {
                break;
            }
            (size32, 8usize, false)
        };

        let end_u64 = (pos as u64).saturating_add(declared_size);
        let truncated = end_u64 > data.len() as u64;
        let avail_end = end_u64.min(data.len() as u64) as usize;

        boxes.push(Mp4Box {
            fourcc,
            offset: pos,
            hdr_len,
            declared_size,
            size_was_zero,
            avail_end,
            truncated,
        });

        if truncated || size_was_zero {
            break;
        }
        pos = avail_end;
    }

    boxes
}

struct MoovInfo {
    valid: bool,
    width: Option<u32>,
    height: Option<u32>,
}

fn iter_child_boxes(slice: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= slice.len() {
        let Some(sz32) = read_u32_be(slice, pos).map(u64::from) else {
            break;
        };
        let fourcc: [u8; 4] = match slice[pos + 4..pos + 8].try_into() {
            Ok(v) => v,
            Err(_) => break,
        };
        let (sz, hdr) = if sz32 == 1 {
            let Some(s64) = read_u64_be(slice, pos + 8) else {
                break;
            };
            if s64 < 16 {
                break;
            }
            (s64 as usize, 16usize)
        } else if sz32 == 0 {
            (slice.len() - pos, 8usize)
        } else {
            if sz32 < 8 {
                break;
            }
            (sz32 as usize, 8usize)
        };
        if pos.checked_add(sz).is_none_or(|e| e > slice.len()) {
            break;
        }
        out.push((fourcc, &slice[pos + hdr..pos + sz]));
        pos += sz;
    }
    out
}

fn inspect_moov(moov_payload: &[u8]) -> MoovInfo {
    let mut has_valid_trak = false;
    let mut has_mvex = false;
    let mut width = None;
    let mut height = None;

    for (cc, payload) in iter_child_boxes(moov_payload) {
        if &cc == b"mvex" {
            has_mvex = true;
        } else if &cc == b"trak" {
            let mut has_stsd = false;
            let mut has_stsz = false;
            let mut has_stco = false;

            for (tcc, tpay) in iter_child_boxes(payload) {
                if &tcc == b"tkhd" && !tpay.is_empty() {
                    let ver = tpay[0];
                    let dim_off = if ver == 1 { 88 } else { 76 };
                    if dim_off + 8 <= tpay.len() {
                        let w = read_u32_be(tpay, dim_off).unwrap_or(0) >> 16;
                        let h = read_u32_be(tpay, dim_off + 4).unwrap_or(0) >> 16;
                        if (1..=16_384).contains(&w) && (1..=16_384).contains(&h) && width.is_none()
                        {
                            width = Some(w);
                            height = Some(h);
                        }
                    }
                } else if &tcc == b"mdia" {
                    for (mcc, mpay) in iter_child_boxes(tpay) {
                        if &mcc == b"minf" {
                            for (icc, ipay) in iter_child_boxes(mpay) {
                                if &icc == b"stbl" {
                                    for (scc, spay) in iter_child_boxes(ipay) {
                                        match &scc {
                                            b"stsd" if spay.len() >= 16 => {
                                                has_stsd = true;
                                                // Fallback VisualSampleEntry width/height
                                                if width.is_none() && spay.len() >= 8 + 36 {
                                                    let entry = &spay[8..];
                                                    if entry.len() >= 36
                                                        && matches!(
                                                            &entry[4..8],
                                                            b"avc1"
                                                                | b"avc3"
                                                                | b"hev1"
                                                                | b"hvc1"
                                                                | b"mp4v"
                                                        )
                                                    {
                                                        let w = read_u16_be(entry, 32).unwrap_or(0)
                                                            as u32;
                                                        let h = read_u16_be(entry, 34).unwrap_or(0)
                                                            as u32;
                                                        if (1..=16_384).contains(&w)
                                                            && (1..=16_384).contains(&h)
                                                        {
                                                            width = Some(w);
                                                            height = Some(h);
                                                        }
                                                    }
                                                }
                                            }
                                            b"stsz" | b"stz2" => has_stsz = true,
                                            b"stco" | b"co64" => has_stco = true,
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if has_stsd && ((has_stsz && has_stco) || has_mvex) {
                has_valid_trak = true;
            }
        }
    }

    MoovInfo {
        valid: has_valid_trak,
        width,
        height,
    }
}

// --- ISO-BMFF `moov` Box Synthesizer ---

pub(super) fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_full_box(fourcc: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut full = Vec::with_capacity(4 + payload.len());
    full.push(version);
    full.push(((flags >> 16) & 0xFF) as u8);
    full.push(((flags >> 8) & 0xFF) as u8);
    full.push((flags & 0xFF) as u8);
    full.extend_from_slice(payload);
    mp4_box(fourcc, &full)
}

fn identity_matrix_bytes() -> [u8; 36] {
    let vals: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];
    let mut out = [0u8; 36];
    for (i, v) in vals.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub(super) fn synthesize_moov(
    sps_info: &SpsInfo,
    sps: &[u8],
    pps: &[u8],
    samples: &[VideoSample],
) -> Vec<u8> {
    const TIMESCALE: u32 = 30_000;
    const SAMPLE_DELTA: u32 = 1_000; // 30 fps
    let sample_count = samples.len() as u32;
    let duration = sample_count.saturating_mul(SAMPLE_DELTA);
    let matrix = identity_matrix_bytes();

    // 1. mvhd
    let mut mvhd_pay = Vec::with_capacity(96);
    mvhd_pay.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    mvhd_pay.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    mvhd_pay.extend_from_slice(&TIMESCALE.to_be_bytes());
    mvhd_pay.extend_from_slice(&duration.to_be_bytes());
    mvhd_pay.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate 1.0
    mvhd_pay.extend_from_slice(&0x0100u16.to_be_bytes()); // volume 1.0
    mvhd_pay.extend_from_slice(&[0u8; 10]); // reserved
    mvhd_pay.extend_from_slice(&matrix);
    mvhd_pay.extend_from_slice(&[0u8; 24]); // pre_defined
    mvhd_pay.extend_from_slice(&2u32.to_be_bytes()); // next_track_id
    let mvhd = mp4_full_box(b"mvhd", 0, 0, &mvhd_pay);

    // 2. tkhd (flags = 0x03: track_enabled | track_in_movie)
    let mut tkhd_pay = Vec::with_capacity(80);
    tkhd_pay.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    tkhd_pay.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    tkhd_pay.extend_from_slice(&1u32.to_be_bytes()); // track_id
    tkhd_pay.extend_from_slice(&0u32.to_be_bytes()); // reserved
    tkhd_pay.extend_from_slice(&duration.to_be_bytes());
    tkhd_pay.extend_from_slice(&[0u8; 8]); // reserved
    tkhd_pay.extend_from_slice(&0u16.to_be_bytes()); // layer
    tkhd_pay.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
    tkhd_pay.extend_from_slice(&0u16.to_be_bytes()); // volume (0 for video)
    tkhd_pay.extend_from_slice(&0u16.to_be_bytes()); // reserved
    tkhd_pay.extend_from_slice(&matrix);
    tkhd_pay.extend_from_slice(&(sps_info.width << 16).to_be_bytes());
    tkhd_pay.extend_from_slice(&(sps_info.height << 16).to_be_bytes());
    let tkhd = mp4_full_box(b"tkhd", 0, 0x0000_0003, &tkhd_pay);

    // 3. mdhd
    let mut mdhd_pay = Vec::with_capacity(20);
    mdhd_pay.extend_from_slice(&0u32.to_be_bytes());
    mdhd_pay.extend_from_slice(&0u32.to_be_bytes());
    mdhd_pay.extend_from_slice(&TIMESCALE.to_be_bytes());
    mdhd_pay.extend_from_slice(&duration.to_be_bytes());
    mdhd_pay.extend_from_slice(&0x55C4u16.to_be_bytes()); // "und"
    mdhd_pay.extend_from_slice(&0u16.to_be_bytes());
    let mdhd = mp4_full_box(b"mdhd", 0, 0, &mdhd_pay);

    // 4. hdlr ("vide")
    let mut hdlr_pay = Vec::with_capacity(33);
    hdlr_pay.extend_from_slice(&0u32.to_be_bytes());
    hdlr_pay.extend_from_slice(b"vide");
    hdlr_pay.extend_from_slice(&[0u8; 12]);
    hdlr_pay.extend_from_slice(b"VideoHandler\0");
    let hdlr = mp4_full_box(b"hdlr", 0, 0, &hdlr_pay);

    // 5. vmhd (flags = 1 required by ISO 14496-12)
    let vmhd = mp4_full_box(b"vmhd", 0, 0x0000_0001, &[0u8; 8]);

    // 6. dinf -> dref -> url (self-contained flag = 1)
    let url_box = mp4_full_box(b"url ", 0, 0x0000_0001, &[]);
    let mut dref_pay = Vec::with_capacity(4 + url_box.len());
    dref_pay.extend_from_slice(&1u32.to_be_bytes());
    dref_pay.extend_from_slice(&url_box);
    let dref = mp4_full_box(b"dref", 0, 0, &dref_pay);
    let dinf = mp4_box(b"dinf", &dref);

    // 7. stsd -> avc1 -> avcC
    let mut avcc_pay = Vec::with_capacity(11 + sps.len() + pps.len());
    avcc_pay.push(1); // configurationVersion
    avcc_pay.push(sps_info.profile_idc);
    avcc_pay.push(sps_info.profile_compat);
    avcc_pay.push(sps_info.level_idc);
    avcc_pay.push(0xFF); // 4-byte NAL length prefix (lengthSizeMinusOne = 3)
    avcc_pay.push(0xE1); // 1 SPS
    avcc_pay.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    avcc_pay.extend_from_slice(sps);
    avcc_pay.push(1); // 1 PPS
    avcc_pay.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    avcc_pay.extend_from_slice(pps);
    let avcc = mp4_box(b"avcC", &avcc_pay);

    let mut avc1_pay = Vec::with_capacity(78 + avcc.len());
    avc1_pay.extend_from_slice(&[0u8; 6]); // reserved
    avc1_pay.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    avc1_pay.extend_from_slice(&[0u8; 16]); // pre_defined + reserved
    avc1_pay.extend_from_slice(&(sps_info.width as u16).to_be_bytes());
    avc1_pay.extend_from_slice(&(sps_info.height as u16).to_be_bytes());
    avc1_pay.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // 72 dpi horiz
    avc1_pay.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // 72 dpi vert
    avc1_pay.extend_from_slice(&0u32.to_be_bytes()); // reserved
    avc1_pay.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    avc1_pay.extend_from_slice(&[0u8; 32]); // compressorname
    avc1_pay.extend_from_slice(&0x0018u16.to_be_bytes()); // depth 24
    avc1_pay.extend_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1
    avc1_pay.extend_from_slice(&avcc);
    let avc1 = mp4_box(b"avc1", &avc1_pay);

    let mut stsd_pay = Vec::with_capacity(4 + avc1.len());
    stsd_pay.extend_from_slice(&1u32.to_be_bytes());
    stsd_pay.extend_from_slice(&avc1);
    let stsd = mp4_full_box(b"stsd", 0, 0, &stsd_pay);

    // 8. stts (30 fps uniform)
    let mut stts_pay = Vec::with_capacity(12);
    stts_pay.extend_from_slice(&1u32.to_be_bytes());
    stts_pay.extend_from_slice(&sample_count.to_be_bytes());
    stts_pay.extend_from_slice(&SAMPLE_DELTA.to_be_bytes());
    let stts = mp4_full_box(b"stts", 0, 0, &stts_pay);

    // 9. stss (sync/IDR keyframes, 1-based)
    let sync_indices: Vec<u32> = samples
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_sync.then_some((i + 1) as u32))
        .collect();
    let mut stss_pay = Vec::with_capacity(4 + sync_indices.len() * 4);
    stss_pay.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
    for idx in &sync_indices {
        stss_pay.extend_from_slice(&idx.to_be_bytes());
    }
    let stss = mp4_full_box(b"stss", 0, 0, &stss_pay);

    // 10. stsc (1 sample per chunk -> allows interleaved/non-contiguous frame offsets cleanly)
    let mut stsc_pay = Vec::with_capacity(16);
    stsc_pay.extend_from_slice(&1u32.to_be_bytes());
    stsc_pay.extend_from_slice(&1u32.to_be_bytes()); // first_chunk
    stsc_pay.extend_from_slice(&1u32.to_be_bytes()); // samples_per_chunk
    stsc_pay.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index
    let stsc = mp4_full_box(b"stsc", 0, 0, &stsc_pay);

    // 11. stsz
    let mut stsz_pay = Vec::with_capacity(8 + samples.len() * 4);
    stsz_pay.extend_from_slice(&0u32.to_be_bytes()); // variable sizes
    stsz_pay.extend_from_slice(&sample_count.to_be_bytes());
    for s in samples {
        stsz_pay.extend_from_slice(&s.size.to_be_bytes());
    }
    let stsz = mp4_full_box(b"stsz", 0, 0, &stsz_pay);

    // 12. stco / co64
    let needs_co64 = samples.iter().any(|s| s.offset > u64::from(u32::MAX));
    let chunk_offsets = if needs_co64 {
        let mut co64_pay = Vec::with_capacity(4 + samples.len() * 8);
        co64_pay.extend_from_slice(&sample_count.to_be_bytes());
        for s in samples {
            co64_pay.extend_from_slice(&s.offset.to_be_bytes());
        }
        mp4_full_box(b"co64", 0, 0, &co64_pay)
    } else {
        let mut stco_pay = Vec::with_capacity(4 + samples.len() * 4);
        stco_pay.extend_from_slice(&sample_count.to_be_bytes());
        for s in samples {
            stco_pay.extend_from_slice(&(s.offset as u32).to_be_bytes());
        }
        mp4_full_box(b"stco", 0, 0, &stco_pay)
    };

    // Assemble stbl -> minf -> mdia -> trak -> moov
    let mut stbl_pay = Vec::new();
    stbl_pay.extend_from_slice(&stsd);
    stbl_pay.extend_from_slice(&stts);
    stbl_pay.extend_from_slice(&stss);
    stbl_pay.extend_from_slice(&stsc);
    stbl_pay.extend_from_slice(&stsz);
    stbl_pay.extend_from_slice(&chunk_offsets);
    let stbl = mp4_box(b"stbl", &stbl_pay);

    let mut minf_pay = Vec::new();
    minf_pay.extend_from_slice(&vmhd);
    minf_pay.extend_from_slice(&dinf);
    minf_pay.extend_from_slice(&stbl);
    let minf = mp4_box(b"minf", &minf_pay);

    let mut mdia_pay = Vec::new();
    mdia_pay.extend_from_slice(&mdhd);
    mdia_pay.extend_from_slice(&hdlr);
    mdia_pay.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_pay);

    let mut trak_pay = Vec::new();
    trak_pay.extend_from_slice(&tkhd);
    trak_pay.extend_from_slice(&mdia);
    let trak = mp4_box(b"trak", &trak_pay);

    let mut moov_pay = Vec::new();
    moov_pay.extend_from_slice(&mvhd);
    moov_pay.extend_from_slice(&trak);
    mp4_box(b"moov", &moov_pay)
}

fn patch_mdat_size_header(buf: &mut [u8], mdat: &Mp4Box, new_box_len: u64) {
    if mdat.hdr_len == 16 && mdat.offset + 16 <= buf.len() {
        buf[mdat.offset..mdat.offset + 4].copy_from_slice(&1u32.to_be_bytes());
        buf[mdat.offset + 8..mdat.offset + 16].copy_from_slice(&new_box_len.to_be_bytes());
    } else if mdat.offset + 4 <= buf.len() {
        buf[mdat.offset..mdat.offset + 4].copy_from_slice(&(new_box_len as u32).to_be_bytes());
    }
}

pub(super) fn process_mp4(data: &[u8], build_output: bool) -> (Option<Vec<u8>>, MediaRepairReport) {
    let boxes = walk_mp4_top_boxes(data);
    let ftyp = boxes.iter().find(|b| &b.fourcc == b"ftyp" && !b.truncated);
    let Some(ftyp_box) = ftyp else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "Geçerli MP4/MOV ftyp başlığı bulunamadı; oynatılamaz.",
            ),
        );
    };
    if !is_valid_ftyp_brand(data, ftyp_box.offset + ftyp_box.hdr_len) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                None,
                None,
                "MP4/MOV ftyp marka kodu geçersiz; oynatılamaz.",
            ),
        );
    }

    let moov_box = boxes.iter().find(|b| &b.fourcc == b"moov" && !b.truncated);
    let moov_info = moov_box.map(|m| inspect_moov(&data[m.offset + m.hdr_len..m.avail_end]));

    // Pick the largest mdat box (with non-empty payload).
    let mdat_box = boxes
        .iter()
        .filter(|b| &b.fourcc == b"mdat" && b.avail_end > b.offset + b.hdr_len)
        .max_by_key(|b| b.avail_end - (b.offset + b.hdr_len));

    let Some(mdat) = mdat_box else {
        return (
            None,
            MediaRepairReport::unrecoverable(
                moov_info.as_ref().and_then(|m| m.width),
                moov_info.as_ref().and_then(|m| m.height),
                "MP4/MOV video verisi (mdat) bulunamadı; oynatılamaz.",
            ),
        );
    };

    let mdat_payload = &data[mdat.offset + mdat.hdr_len..mdat.avail_end];
    if mdat_payload.len() < 8 || !has_nontrivial_bytes(mdat_payload, 4) {
        return (
            None,
            MediaRepairReport::unrecoverable(
                moov_info.as_ref().and_then(|m| m.width),
                moov_info.as_ref().and_then(|m| m.height),
                "Video başlığı (moov) ve H.264 kare yapısı yok; oynatılamaz.",
            ),
        );
    }

    // Case 1 & 2: Valid intact `moov` exists!
    if let (Some(moov), Some(info)) = (moov_box, moov_info.as_ref().filter(|i| i.valid)) {
        if !mdat.truncated {
            let last_end = boxes.last().map(|b| b.avail_end).unwrap_or(data.len());
            let out = if build_output {
                Some(data[..last_end].to_vec())
            } else {
                None
            };
            return (
                out,
                MediaRepairReport::intact(
                    info.width,
                    info.height,
                    "MP4/MOV yapısı (ftyp + moov + mdat) sağlam; doğrudan oynatılabilir.",
                ),
            );
        }

        // Fast-start MP4 (`moov` before truncated `mdat`): patch `mdat` box length to exact EOF.
        if moov.offset < mdat.offset {
            let out = if build_output {
                let mut repaired = data[..mdat.avail_end].to_vec();
                let new_mdat_len = (repaired.len() - mdat.offset) as u64;
                patch_mdat_size_header(&mut repaired, mdat, new_mdat_len);
                Some(repaired)
            } else {
                None
            };
            return (
                out,
                MediaRepairReport::repaired(
                    info.width,
                    info.height,
                    "Kesilmiş MP4 mdat boyutu onarıldı; kurtarılan kısım oynatılabilir.",
                ),
            );
        }
    }

    // Case 3: `moov` is MISSING or broken -> scan `mdat` for H.264 SPS + PPS + IDR/slice frames
    // and synthesize a brand-new ISO-BMFF `moov` index!
    let mdat_payload_file_off = (mdat.offset + mdat.hdr_len) as u64;
    let recovered = scan_mdat_h264_avcc(mdat_payload, mdat_payload_file_off)
        .or_else(|| scan_mdat_h264_annex_b(mdat_payload));

    if let Some(stream) = recovered {
        let sps_info = parse_h264_sps(&stream.sps);
        let frame_count = if stream.is_annex_b {
            stream.annex_b_frames.len()
        } else {
            stream.samples.len()
        };

        let out = if build_output {
            if !stream.is_annex_b {
                // Keep everything up to `mdat.avail_end`, neutralize any broken leading `moov`,
                // patch `mdat` size, and append synthesized `moov`.
                let mut repaired = data[..mdat.avail_end].to_vec();
                for b in &boxes {
                    if &b.fourcc == b"moov" && b.offset + 8 <= repaired.len() {
                        repaired[b.offset + 4..b.offset + 8].copy_from_slice(b"free");
                    }
                }
                let new_mdat_len = (repaired.len() - mdat.offset) as u64;
                if mdat.truncated || mdat.size_was_zero || mdat.declared_size != new_mdat_len {
                    patch_mdat_size_header(&mut repaired, mdat, new_mdat_len);
                }
                let moov_bytes =
                    synthesize_moov(&sps_info, &stream.sps, &stream.pps, &stream.samples);
                repaired.extend_from_slice(&moov_bytes);
                Some(repaired)
            } else {
                // Rebuild `mdat` with AVCC 4-byte length-prefixed frames converted from Annex-B.
                let prefix_end = ftyp_box.avail_end;
                let mut mdat_body = Vec::new();
                let mut samples = Vec::with_capacity(stream.annex_b_frames.len());
                let new_mdat_payload_start = (prefix_end + 8) as u64;
                for (frame_bytes, is_sync) in &stream.annex_b_frames {
                    let off = new_mdat_payload_start + mdat_body.len() as u64;
                    mdat_body.extend_from_slice(frame_bytes);
                    samples.push(VideoSample {
                        offset: off,
                        size: frame_bytes.len() as u32,
                        is_sync: *is_sync,
                    });
                }
                let new_mdat = mp4_box(b"mdat", &mdat_body);
                let moov_bytes = synthesize_moov(&sps_info, &stream.sps, &stream.pps, &samples);
                let mut repaired =
                    Vec::with_capacity(prefix_end + new_mdat.len() + moov_bytes.len());
                repaired.extend_from_slice(&data[..prefix_end]);
                repaired.extend_from_slice(&new_mdat);
                repaired.extend_from_slice(&moov_bytes);
                Some(repaired)
            }
        } else {
            None
        };

        return (
            out,
            MediaRepairReport::repaired(
                Some(sps_info.width),
                Some(sps_info.height),
                format!(
                    "Eksik MP4 moov dizini H.264 karelerinden yeniden oluşturuldu ({frame_count} kare oynatılabilir)."
                ),
            ),
        );
    }

    (
        None,
        MediaRepairReport::unrecoverable(
            None,
            None,
            "Video başlığı (moov) ve H.264 kare yapısı yok; oynatılamaz.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_mp4_size_rejects_short_and_non_ftyp_buffers() {
        assert_eq!(find_mp4_size(&[]), None);
        assert_eq!(find_mp4_size(&[0u8; 12]), None);
        let mut fake = vec![0u8; 24];
        fake[4..8].copy_from_slice(b"mdat");
        assert_eq!(find_mp4_size(&fake), None);
    }

    #[test]
    fn find_mp4_size_clamps_valid_box_chain() {
        let mut ftyp = Vec::new();
        ftyp.extend_from_slice(&20u32.to_be_bytes());
        ftyp.extend_from_slice(b"ftypisom");
        ftyp.extend_from_slice(&0x200u32.to_be_bytes());
        ftyp.extend_from_slice(b"iso2");
        let mut free = Vec::new();
        free.extend_from_slice(&12u32.to_be_bytes());
        free.extend_from_slice(b"free");
        free.extend_from_slice(&[0u8; 4]);
        let mut buf = [ftyp, free].concat();
        let exact = buf.len();
        buf.extend_from_slice(&[0xAAu8; 16]);
        assert_eq!(find_mp4_size(&buf), Some(exact));
    }
}
