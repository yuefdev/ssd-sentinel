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

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_bytes(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(std::iter::once(0u16))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    #[test]
    fn reject_short_and_unknown_version_headers() {
        assert!(parse_recycle_i_bytes(&[]).is_none());
        assert!(parse_recycle_i_bytes(&[1u8; 25]).is_none());
        let mut bad_ver = vec![0u8; 40];
        bad_ver[0..8].copy_from_slice(&3u64.to_le_bytes());
        assert!(parse_recycle_i_bytes(&bad_ver).is_none());
    }

    #[test]
    fn parses_v1_and_v2_recycle_headers_and_rejects_empty_path() {
        let path_bytes = utf16le_bytes(r"C:\Users\Test\report.pdf");
        let mut v1 = Vec::new();
        v1.extend_from_slice(&1u64.to_le_bytes());
        v1.extend_from_slice(&4096u64.to_le_bytes());
        v1.extend_from_slice(&133_500_000_000_000_000i64.to_le_bytes());
        v1.extend_from_slice(&path_bytes);
        let (size, ts, path) = parse_recycle_i_bytes(&v1).expect("v1 should parse");
        assert_eq!(size, 4096);
        assert!(ts.is_some());
        assert_eq!(path, r"C:\Users\Test\report.pdf");

        let mut v2 = Vec::new();
        v2.extend_from_slice(&2u64.to_le_bytes());
        v2.extend_from_slice(&8192u64.to_le_bytes());
        v2.extend_from_slice(&0i64.to_le_bytes());
        let char_len = (path_bytes.len() / 2) as u32;
        v2.extend_from_slice(&char_len.to_le_bytes());
        v2.extend_from_slice(&path_bytes);
        let (size2, ts2, path2) = parse_recycle_i_bytes(&v2).expect("v2 should parse");
        assert_eq!(size2, 8192);
        assert!(ts2.is_none());
        assert_eq!(path2, r"C:\Users\Test\report.pdf");

        let mut empty_v1 = vec![0u8; 32];
        empty_v1[0..8].copy_from_slice(&1u64.to_le_bytes());
        assert!(parse_recycle_i_bytes(&empty_v1).is_none());
    }
}
