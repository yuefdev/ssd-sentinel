use super::bytes::read_u32_be;

// --- H.264 BitReader, Exp-Golomb SPS Parser, and NAL Scanner ---

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte_idx = self.bit_pos / 8;
        if byte_idx >= self.data.len() {
            return None;
        }
        let bit_idx = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Some(u32::from((self.data[byte_idx] >> bit_idx) & 1))
    }

    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n > 32 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut zeros = 0usize;
        while self.read_bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        if zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(zeros)?;
        ((1u32 << zeros) - 1).checked_add(suffix)
    }

    fn read_se(&mut self) -> Option<i32> {
        let u = self.read_ue()?;
        let mag = (u.div_ceil(2)) as i32;
        if (u & 1) == 1 {
            Some(mag)
        } else {
            Some(-mag)
        }
    }
}

fn rbsp_from_nal(nal_body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal_body.len());
    let mut zeros = 0usize;
    for &b in nal_body {
        if zeros >= 2 && b == 0x03 {
            zeros = 0;
            continue;
        }
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
        out.push(b);
    }
    out
}

pub(super) struct SpsInfo {
    pub(super) profile_idc: u8,
    pub(super) profile_compat: u8,
    pub(super) level_idc: u8,
    pub(super) width: u32,
    pub(super) height: u32,
}

fn is_valid_h264_profile(profile_idc: u8) -> bool {
    matches!(
        profile_idc,
        44 | 66 | 77 | 83 | 86 | 88 | 100 | 110 | 118 | 122 | 128 | 134 | 138 | 139 | 244
    )
}

fn is_valid_h264_level(level_idc: u8) -> bool {
    matches!(
        level_idc,
        9 | 10
            | 11
            | 12
            | 13
            | 20
            | 21
            | 22
            | 30
            | 31
            | 32
            | 40
            | 41
            | 42
            | 50
            | 51
            | 52
            | 60
            | 61
            | 62
    )
}

fn looks_like_h264_sps(nal: &[u8]) -> bool {
    if nal.len() < 4 || nal.len() > 512 {
        return false;
    }
    let b0 = nal[0];
    if (b0 & 0x80) != 0 || (b0 & 0x1F) != 7 || ((b0 >> 5) & 0x03) == 0 {
        return false;
    }
    is_valid_h264_profile(nal[1]) && (nal[2] & 0x03) == 0 && is_valid_h264_level(nal[3])
}

fn looks_like_h264_pps(nal: &[u8]) -> bool {
    if nal.len() < 2 || nal.len() > 256 {
        return false;
    }
    let b0 = nal[0];
    (b0 & 0x80) == 0 && (b0 & 0x1F) == 8 && ((b0 >> 5) & 0x03) != 0
}

pub(super) fn parse_h264_sps(nal: &[u8]) -> SpsInfo {
    let profile_idc = *nal.get(1).unwrap_or(&66);
    let profile_compat = *nal.get(2).unwrap_or(&0xC0);
    let level_idc = *nal.get(3).unwrap_or(&31);
    let fallback = SpsInfo {
        profile_idc,
        profile_compat,
        level_idc,
        width: 1280,
        height: 720,
    };

    if nal.len() < 5 {
        return fallback;
    }
    let rbsp = rbsp_from_nal(&nal[1..]);
    let mut br = BitReader::new(&rbsp);

    let mut parse_dims = || -> Option<(u32, u32)> {
        let p_idc = br.read_bits(8)? as u8;
        let _compat = br.read_bits(8)?;
        let _level = br.read_bits(8)?;
        let _sps_id = br.read_ue()?;

        let mut chroma_format_idc = 1u32;
        let mut separate_colour_plane_flag = 0u32;
        if matches!(
            p_idc,
            100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134
        ) {
            chroma_format_idc = br.read_ue()?;
            if chroma_format_idc == 3 {
                separate_colour_plane_flag = br.read_bit()?;
            }
            let _bit_depth_luma = br.read_ue()?;
            let _bit_depth_chroma = br.read_ue()?;
            let _qpprime = br.read_bit()?;
            let scaling_present = br.read_bit()?;
            if scaling_present == 1 {
                let count = if chroma_format_idc != 3 { 8 } else { 12 };
                for i in 0..count {
                    if br.read_bit()? == 1 {
                        let list_sz = if i < 6 { 16 } else { 64 };
                        let mut last_scale = 8i32;
                        let mut next_scale = 8i32;
                        for _ in 0..list_sz {
                            if next_scale != 0 {
                                let delta = br.read_se()?;
                                next_scale = (i64::from(last_scale) + i64::from(delta))
                                    .rem_euclid(256)
                                    as i32;
                            }
                            last_scale = if next_scale == 0 {
                                last_scale
                            } else {
                                next_scale
                            };
                        }
                    }
                }
            }
        }

        let _log2_max_frame_num_m4 = br.read_ue()?;
        let poc_type = br.read_ue()?;
        if poc_type == 0 {
            let _log2_max_poc_lsb_m4 = br.read_ue()?;
        } else if poc_type == 1 {
            let _delta_always_zero = br.read_bit()?;
            let _off_non_ref = br.read_se()?;
            let _off_top_bot = br.read_se()?;
            let cycle_len = br.read_ue()?.min(256);
            for _ in 0..cycle_len {
                let _ = br.read_se()?;
            }
        }

        let _max_num_ref_frames = br.read_ue()?;
        let _gaps_allowed = br.read_bit()?;
        let width_mbs_m1 = br.read_ue()?;
        let height_map_m1 = br.read_ue()?;
        let frame_mbs_only = br.read_bit()?;
        if frame_mbs_only == 0 {
            let _mb_adaptive = br.read_bit()?;
        }
        let _direct_8x8 = br.read_bit()?;
        let cropping = br.read_bit()?;
        let (crop_l, crop_r, crop_t, crop_b) = if cropping == 1 {
            (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
        } else {
            (0, 0, 0, 0)
        };

        let raw_w = width_mbs_m1.checked_add(1)?.checked_mul(16)?;
        let raw_h = (2 - frame_mbs_only)
            .checked_mul(height_map_m1.checked_add(1)?)?
            .checked_mul(16)?;
        let (crop_ux, crop_uy) = if chroma_format_idc == 0 || separate_colour_plane_flag == 1 {
            (1, 2 - frame_mbs_only)
        } else if chroma_format_idc == 1 {
            (2, 2 * (2 - frame_mbs_only))
        } else if chroma_format_idc == 2 {
            (2, 2 - frame_mbs_only)
        } else {
            (1, 2 - frame_mbs_only)
        };

        let w = raw_w.checked_sub(crop_l.checked_add(crop_r)?.checked_mul(crop_ux)?)?;
        let h = raw_h.checked_sub(crop_t.checked_add(crop_b)?.checked_mul(crop_uy)?)?;
        if (16..=16_384).contains(&w) && (16..=16_384).contains(&h) {
            Some((w, h))
        } else {
            None
        }
    };

    match parse_dims() {
        Some((width, height)) => SpsInfo {
            profile_idc,
            profile_compat,
            level_idc,
            width,
            height,
        },
        None => fallback,
    }
}

#[derive(Clone, Debug)]
pub(super) struct VideoSample {
    pub(super) offset: u64,
    pub(super) size: u32,
    pub(super) is_sync: bool,
}

pub(super) struct RecoveredH264Stream {
    pub(super) sps: Vec<u8>,
    pub(super) pps: Vec<u8>,
    pub(super) samples: Vec<VideoSample>,
    pub(super) is_annex_b: bool,
    pub(super) annex_b_frames: Vec<(Vec<u8>, bool)>, // (length-prefixed NAL bytes, is_sync) when converted from Annex-B
}

fn is_plausible_avcc_nal(mdat: &[u8], pos: usize) -> Option<(usize, u8)> {
    let nal_len = read_u32_be(mdat, pos)? as usize;
    if nal_len == 0 || nal_len > 16 * 1024 * 1024 || pos + 4 + nal_len > mdat.len() {
        return None;
    }
    let header = mdat[pos + 4];
    if (header & 0x80) != 0 {
        return None;
    }
    let nal_type = header & 0x1F;
    let nal_ref_idc = (header >> 5) & 0x03;
    let nal = &mdat[pos + 4..pos + 4 + nal_len];

    let valid = match nal_type {
        7 => looks_like_h264_sps(nal),
        8 => looks_like_h264_pps(nal),
        5 => nal_ref_idc != 0 && nal_len >= 4,
        1 => nal_len >= 4,
        6 | 9 | 10 | 11 | 12 => nal_len <= 65_536,
        _ => false,
    };
    valid.then_some((nal_len, nal_type))
}

pub(super) fn scan_mdat_h264_avcc(
    mdat: &[u8],
    mdat_file_payload_off: u64,
) -> Option<RecoveredH264Stream> {
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut samples: Vec<VideoSample> = Vec::new();
    let mut has_idr = false;

    let mut pos = 0usize;
    let mut in_sync_chain = true; // Offset 0 starts in strict AVCC chain mode.

    while pos + 5 <= mdat.len() {
        if let Some((nal_len, nal_type)) = is_plausible_avcc_nal(mdat, pos) {
            let next_pos = pos + 4 + nal_len;
            // Outside an active contiguous AVCC chain, require either validated SPS/PPS or
            // chain confirmation (another valid NAL immediately following, or clean EOF).
            let confirmed = in_sync_chain
                || matches!(nal_type, 7 | 8)
                || next_pos == mdat.len()
                || is_plausible_avcc_nal(mdat, next_pos).is_some();

            if confirmed {
                let nal = &mdat[pos + 4..next_pos];
                match nal_type {
                    7 => {
                        if sps.is_none() {
                            sps = Some(nal.to_vec());
                        }
                    }
                    8 => {
                        if pps.is_none() {
                            pps = Some(nal.to_vec());
                        }
                    }
                    5 => {
                        has_idr = true;
                        samples.push(VideoSample {
                            offset: mdat_file_payload_off + pos as u64,
                            size: (4 + nal_len) as u32,
                            is_sync: true,
                        });
                    }
                    1 => {
                        samples.push(VideoSample {
                            offset: mdat_file_payload_off + pos as u64,
                            size: (4 + nal_len) as u32,
                            is_sync: false,
                        });
                    }
                    _ => {}
                }
                pos = next_pos;
                in_sync_chain = true;
                continue;
            }
        }

        // Lost contiguous AVCC sync (e.g. interleaved AAC audio packet): scan forward for next NAL.
        in_sync_chain = false;
        pos += 1;
    }

    if let (Some(sps_bytes), Some(pps_bytes)) = (sps, pps) {
        if has_idr && !samples.is_empty() {
            return Some(RecoveredH264Stream {
                sps: sps_bytes,
                pps: pps_bytes,
                samples,
                is_annex_b: false,
                annex_b_frames: Vec::new(),
            });
        }
    }
    None
}

fn find_annex_b_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i + 2 < data.len() {
        if data[i] == 0x00 && data[i + 1] == 0x00 {
            if data[i + 2] == 0x01 {
                return Some((i, 3));
            }
            if i + 3 < data.len() && data[i + 2] == 0x00 && data[i + 3] == 0x01 {
                return Some((i, 4));
            }
        }
        i += 1;
    }
    None
}

pub(super) fn scan_mdat_h264_annex_b(mdat: &[u8]) -> Option<RecoveredH264Stream> {
    let mut sps: Option<Vec<u8>> = None;
    let mut pps: Option<Vec<u8>> = None;
    let mut frames: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut has_idr = false;

    let mut cur = find_annex_b_start_code(mdat, 0);
    while let Some((sc_pos, sc_len)) = cur {
        let nal_start = sc_pos + sc_len;
        let next = find_annex_b_start_code(mdat, nal_start);
        let nal_end = next.map(|(p, _)| p).unwrap_or(mdat.len());
        if nal_end > nal_start {
            let nal = &mdat[nal_start..nal_end];
            let b0 = nal[0];
            if (b0 & 0x80) == 0 {
                let nal_type = b0 & 0x1F;
                let nal_ref = (b0 >> 5) & 0x03;
                match nal_type {
                    7 if looks_like_h264_sps(nal) => {
                        if sps.is_none() {
                            sps = Some(nal.to_vec());
                        }
                    }
                    8 if looks_like_h264_pps(nal) => {
                        if pps.is_none() {
                            pps = Some(nal.to_vec());
                        }
                    }
                    5 if nal_ref != 0 && nal.len() >= 4 => {
                        has_idr = true;
                        let mut avcc = Vec::with_capacity(4 + nal.len());
                        avcc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                        avcc.extend_from_slice(nal);
                        frames.push((avcc, true));
                    }
                    1 if nal.len() >= 4 => {
                        let mut avcc = Vec::with_capacity(4 + nal.len());
                        avcc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                        avcc.extend_from_slice(nal);
                        frames.push((avcc, false));
                    }
                    _ => {}
                }
            }
        }
        cur = next;
    }

    if let (Some(sps_bytes), Some(pps_bytes)) = (sps, pps) {
        if has_idr && !frames.is_empty() {
            return Some(RecoveredH264Stream {
                sps: sps_bytes,
                pps: pps_bytes,
                samples: Vec::new(),
                is_annex_b: true,
                annex_b_frames: frames,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_annex_b_start_code_detects_trailing_three_byte_and_four_byte_markers() {
        assert_eq!(
            find_annex_b_start_code(&[0xAA, 0x00, 0x00, 0x01], 0),
            Some((1, 3))
        );
        assert_eq!(
            find_annex_b_start_code(&[0xAA, 0x00, 0x00, 0x00, 0x01], 0),
            Some((1, 4))
        );
        assert_eq!(
            find_annex_b_start_code(&[0x00, 0x00, 0x01], 0),
            Some((0, 3))
        );
        assert_eq!(find_annex_b_start_code(&[0x00, 0x00], 0), None);
    }
}
