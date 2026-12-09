use super::codecs::{decode_utf16le, filetime_to_rfc3339};

pub fn parse_recycle_i_bytes(bytes: &[u8]) -> Option<(u64, Option<String>, String)> {
    if bytes.len() < 26 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let size = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let ft = i64::from_le_bytes(bytes[16..24].try_into().ok()?);
    let path_slice = match version {
        1 => &bytes[24..],
        2 if bytes.len() >= 30 => {
            let chars = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
            let max_end = 28usize
                .saturating_add(chars.saturating_mul(2))
                .min(bytes.len());
            &bytes[28..max_end]
        }
        _ => return None,
    };
    let original_path = decode_utf16le(path_slice);
    if original_path.trim().is_empty() {
        return None;
    }
    Some((size, filetime_to_rfc3339(ft), original_path))
}
