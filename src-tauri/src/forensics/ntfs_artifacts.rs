use super::time_utf16::{decode_utf16le, decode_utf16le_exact, filetime_to_rfc3339};
use super::types::{IndxGhostEntry, UsnDeletedRecord};
use std::collections::HashSet;

/// Parses `USN_RECORD_V2` structures returned by `FSCTL_READ_USN_JOURNAL`.
pub fn parse_usn_records_v2(buf: &[u8]) -> Vec<UsnDeletedRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 60 <= buf.len() {
        let rec_len =
            u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        if rec_len < 60 || pos + rec_len > buf.len() {
            break;
        }
        let major = u16::from_le_bytes([buf[pos + 4], buf[pos + 5]]);
        if major == 2 {
            let file_ref = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap_or([0; 8]))
                & 0x0000_FFFF_FFFF_FFFF;
            let parent_ref =
                u64::from_le_bytes(buf[pos + 16..pos + 24].try_into().unwrap_or([0; 8]))
                    & 0x0000_FFFF_FFFF_FFFF;
            let ts = i64::from_le_bytes(buf[pos + 32..pos + 40].try_into().unwrap_or([0; 8]));
            let reason =
                u32::from_le_bytes([buf[pos + 40], buf[pos + 41], buf[pos + 42], buf[pos + 43]]);
            let attrs =
                u32::from_le_bytes([buf[pos + 52], buf[pos + 53], buf[pos + 54], buf[pos + 55]]);
            let name_len = u16::from_le_bytes([buf[pos + 56], buf[pos + 57]]) as usize;
            let name_off = u16::from_le_bytes([buf[pos + 58], buf[pos + 59]]) as usize;
            let is_dir = (attrs & 0x10) != 0;
            let is_delete = (reason & 0x0000_0200) != 0;
            if is_delete
                && !is_dir
                && name_len >= 4
                && name_off >= 60
                && pos + name_off + name_len <= pos + rec_len
            {
                let file_name =
                    decode_utf16le_exact(&buf[pos + name_off..pos + name_off + name_len]);
                if !file_name.is_empty() && !file_name.starts_with('$') {
                    out.push(UsnDeletedRecord {
                        file_ref,
                        parent_ref,
                        file_name,
                        deleted_at: filetime_to_rfc3339(ts),
                    });
                }
            }
        }
        pos += rec_len;
    }
    out
}

/// Carves ghost `$FILE_NAME` entries from the slack area of an NTFS `$I30` (`INDX`) block.
pub fn parse_indx_slack(block: &[u8]) -> Vec<IndxGhostEntry> {
    let mut out = Vec::new();
    if block.len() < 4096 || &block[0..4] != b"INDX" {
        return out;
    }
    let mut buf = block[..4096].to_vec();
    let usa_off = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if usa_cnt >= 2 && usa_off + usa_cnt * 2 <= buf.len() {
        let usn = [buf[usa_off], buf[usa_off + 1]];
        for s in 1..usa_cnt {
            let end = s * 512 - 2;
            if end + 2 <= buf.len() && buf[end..end + 2] == usn {
                let seq_off = usa_off + s * 2;
                buf[end] = buf[seq_off];
                buf[end + 1] = buf[seq_off + 1];
            }
        }
    }
    let total_entries = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) as usize;
    let slack_start = 24usize.saturating_add(total_entries).clamp(64, buf.len());
    let mut pos = (slack_start / 8) * 8;
    let mut seen = HashSet::new();

    while pos + 88 <= buf.len() {
        let entry_len = u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        let stream_len = u16::from_le_bytes([buf[pos + 10], buf[pos + 11]]) as usize;
        if (82..=580).contains(&entry_len)
            && (68..=560).contains(&stream_len)
            && stream_len <= entry_len
            && pos + entry_len <= buf.len()
        {
            let fn_base = pos + 16;
            let parent_ref =
                u64::from_le_bytes(buf[fn_base..fn_base + 8].try_into().unwrap_or([0; 8]))
                    & 0x0000_FFFF_FFFF_FFFF;
            let mtime =
                i64::from_le_bytes(buf[fn_base + 16..fn_base + 24].try_into().unwrap_or([0; 8]));
            let real_size =
                u64::from_le_bytes(buf[fn_base + 48..fn_base + 56].try_into().unwrap_or([0; 8]));
            let name_chars = buf[fn_base + 64] as usize;
            let ns = buf[fn_base + 65];
            let modified_at = filetime_to_rfc3339(mtime);
            if modified_at.is_some()
                && (3..=120).contains(&name_chars)
                && ns <= 3
                && ns != 2
                && real_size < 100 * 1024 * 1024 * 1024
                && fn_base + 66 + name_chars * 2 <= pos + entry_len
            {
                let name = decode_utf16le_exact(&buf[fn_base + 66..fn_base + 66 + name_chars * 2]);
                let ok_chars = name.contains('.')
                    && !name.starts_with('$')
                    && name.chars().all(|c| {
                        !c.is_control()
                            && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
                    });
                if ok_chars && seen.insert(name.to_ascii_lowercase()) {
                    out.push(IndxGhostEntry {
                        parent_ref,
                        file_name: name,
                        real_size,
                        modified_at,
                    });
                    pos += entry_len.div_ceil(8) * 8;
                    continue;
                }
            }
        }
        pos += 8;
    }
    out
}

/// Pure-Rust MS-SHLLINK (`.lnk`) binary parser for local target path extraction.
pub fn parse_lnk_target_path(bytes: &[u8]) -> Option<String> {
    const LNK_CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if bytes.len() < 78 {
        return None;
    }
    let hdr_sz = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if hdr_sz != 0x4C || bytes[4..20] != LNK_CLSID {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
    let mut pos = 76usize;
    if (flags & 0x01) != 0 {
        if pos + 2 > bytes.len() {
            return None;
        }
        let id_sz = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(id_sz);
    }
    if (flags & 0x02) == 0 || pos + 28 > bytes.len() {
        return None;
    }
    let li_size = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
    let li_hdr_sz = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().ok()?) as usize;
    let li_flags = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().ok()?);
    if (li_flags & 0x01) == 0 || li_size < 28 || pos + li_size > bytes.len() {
        return None;
    }
    let li_end = pos + li_size;
    if li_hdr_sz >= 36 && pos + 32 <= li_end {
        let uni_off = u32::from_le_bytes(bytes[pos + 28..pos + 32].try_into().ok()?) as usize;
        if uni_off >= 36 && pos + uni_off < li_end {
            let p = decode_utf16le(&bytes[pos + uni_off..li_end]);
            if p.len() >= 4 {
                return Some(p);
            }
        }
    }
    let ansi_off = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().ok()?) as usize;
    if ansi_off >= 28 && pos + ansi_off < li_end {
        let slice = &bytes[pos + ansi_off..li_end];
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let p = String::from_utf8_lossy(&slice[..nul]).trim().to_owned();
        if p.len() >= 4 {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_artifact_parsers_handle_empty_and_invalid_inputs() {
        assert!(parse_usn_records_v2(&[]).is_empty());
        assert!(parse_usn_records_v2(&[0u8; 16]).is_empty());
        assert!(parse_indx_slack(&[0u8; 64]).is_empty());
        assert_eq!(parse_lnk_target_path(&[0u8; 32]), None);
    }
}
