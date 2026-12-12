use super::codecs::{decode_utf16le, filetime_to_rfc3339};
use super::types::{MftEntry, ParsedMftDeleted};
use std::collections::{HashMap, HashSet};

pub fn decode_ntfs_data_runs(bytes: &[u8]) -> Vec<(i64, u64)> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut cur_lcn = 0i64;
    while pos < bytes.len() {
        let header = bytes[pos];
        if header == 0 {
            break;
        }
        pos += 1;
        let len_sz = (header & 0x0F) as usize;
        let off_sz = (header >> 4) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || pos + len_sz + off_sz > bytes.len() {
            break;
        }
        let mut run_len = 0u64;
        for i in 0..len_sz {
            run_len |= u64::from(bytes[pos + i]) << (i * 8);
        }
        pos += len_sz;
        if off_sz == 0 {
            continue;
        }
        let mut delta = 0i64;
        for i in 0..off_sz {
            delta |= i64::from(bytes[pos + i]) << (i * 8);
        }
        if off_sz < 8 && (bytes[pos + off_sz - 1] & 0x80) != 0 {
            for i in off_sz..8 {
                delta |= 0xFFi64 << (i * 8);
            }
        }
        pos += off_sz;
        let Some(next_lcn) = cur_lcn.checked_add(delta) else {
            break;
        };
        cur_lcn = next_lcn;
        if cur_lcn >= 0 && run_len > 0 {
            runs.push((cur_lcn, run_len));
        }
    }
    runs
}

fn apply_usa_fixup(record: &[u8]) -> Option<Vec<u8>> {
    if record.len() < 1024 || &record[0..4] != b"FILE" {
        return None;
    }
    let mut buf = record[..1024].to_vec();
    let usa_off = u16::from_le_bytes(buf[4..6].try_into().ok()?) as usize;
    let usa_cnt = u16::from_le_bytes(buf[6..8].try_into().ok()?) as usize;
    if usa_cnt >= 2 && usa_off + usa_cnt * 2 <= buf.len() {
        let usn = [buf[usa_off], buf[usa_off + 1]];
        for s in 1..usa_cnt {
            let end = s * 512 - 2;
            if end + 2 > buf.len() || buf[end..end + 2] != usn {
                return None;
            }
            let seq_off = usa_off + s * 2;
            buf[end] = buf[seq_off];
            buf[end + 1] = buf[seq_off + 1];
        }
    }
    Some(buf)
}

#[cfg(any(windows, target_os = "linux"))]
pub(super) fn extract_mft_runs(record: &[u8], cluster_bytes: u64) -> Option<Vec<(i64, u64)>> {
    let _ = cluster_bytes;
    let buf = apply_usa_fixup(record)?;
    let mut attr_off = u16::from_le_bytes(buf[20..22].try_into().ok()?) as usize;
    while attr_off + 16 <= buf.len() {
        let attr_type = u32::from_le_bytes(buf[attr_off..attr_off + 4].try_into().ok()?);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len =
            u32::from_le_bytes(buf[attr_off + 4..attr_off + 8].try_into().ok()?) as usize;
        if attr_len < 16 || attr_off + attr_len > buf.len() {
            break;
        }
        let non_resident = buf[attr_off + 8] != 0;
        let name_len = buf[attr_off + 9];
        if attr_type == 0x80 && name_len == 0 && non_resident && attr_len >= 56 {
            let run_off =
                u16::from_le_bytes(buf[attr_off + 32..attr_off + 34].try_into().ok()?) as usize;
            if attr_off + run_off <= attr_off + attr_len {
                let runs = decode_ntfs_data_runs(&buf[attr_off + run_off..attr_off + attr_len]);
                if !runs.is_empty() {
                    return Some(runs);
                }
            }
        }
        attr_off += attr_len;
    }
    None
}

pub fn parse_mft_entry(record: &[u8], record_index: u64, cluster_bytes: u64) -> Option<MftEntry> {
    let buf = apply_usa_fixup(record)?;
    let flags = u16::from_le_bytes(buf[22..24].try_into().ok()?);
    let in_use = (flags & 0x0001) != 0;
    let is_dir = (flags & 0x0002) != 0;
    // Skip active files; keep directories (for full path resolution) and deleted files.
    if in_use && !is_dir {
        return None;
    }

    let mut attr_off = u16::from_le_bytes(buf[20..22].try_into().ok()?) as usize;
    let mut best_name = String::new();
    let mut best_ns = u8::MAX;
    let mut parent_record = 5u64;
    let mut deleted_at = None;
    let mut resident_bytes = None;
    let mut runs = Vec::new();
    let mut real_size = 0u64;

    while attr_off + 16 <= buf.len() {
        let attr_type = u32::from_le_bytes(buf[attr_off..attr_off + 4].try_into().ok()?);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len =
            u32::from_le_bytes(buf[attr_off + 4..attr_off + 8].try_into().ok()?) as usize;
        if attr_len < 16 || attr_off + attr_len > buf.len() {
            break;
        }
        let non_resident = buf[attr_off + 8] != 0;
        let name_len = buf[attr_off + 9];

        if attr_type == 0x10 && !non_resident && !is_dir && attr_off + 22 <= buf.len() {
            let val_off =
                u16::from_le_bytes(buf[attr_off + 20..attr_off + 22].try_into().ok()?) as usize;
            if attr_off + val_off + 16 <= attr_off + attr_len {
                let ft = i64::from_le_bytes(
                    buf[attr_off + val_off + 8..attr_off + val_off + 16]
                        .try_into()
                        .ok()?,
                );
                deleted_at = filetime_to_rfc3339(ft);
            }
        } else if attr_type == 0x30 && !non_resident && attr_off + 22 <= buf.len() {
            let val_off =
                u16::from_le_bytes(buf[attr_off + 20..attr_off + 22].try_into().ok()?) as usize;
            let base = attr_off + val_off;
            if base + 66 <= attr_off + attr_len {
                let p_raw = u64::from_le_bytes(buf[base..base + 8].try_into().ok()?);
                let p_idx = p_raw & 0x0000_FFFF_FFFF_FFFF;
                let fn_chars = buf[base + 64] as usize;
                let ns = buf[base + 65];
                let name_end = (base + 66 + fn_chars * 2).min(attr_off + attr_len);
                let decoded = decode_utf16le(&buf[base + 66..name_end]);
                if !decoded.is_empty()
                    && !decoded.starts_with('$')
                    && (best_name.is_empty() || best_ns == 2 || ns != 2)
                {
                    best_name = decoded;
                    best_ns = ns;
                    parent_record = p_idx;
                }
            }
        } else if attr_type == 0x80 && name_len == 0 && !is_dir {
            if !non_resident && attr_off + 22 <= buf.len() {
                let val_len =
                    u32::from_le_bytes(buf[attr_off + 16..attr_off + 20].try_into().ok()?) as usize;
                let val_off =
                    u16::from_le_bytes(buf[attr_off + 20..attr_off + 22].try_into().ok()?) as usize;
                let start = attr_off + val_off;
                let end = start.saturating_add(val_len).min(attr_off + attr_len);
                if start <= end {
                    real_size = (end - start) as u64;
                    resident_bytes = Some(buf[start..end].to_vec());
                }
            } else if non_resident && attr_len >= 56 {
                let run_off =
                    u16::from_le_bytes(buf[attr_off + 32..attr_off + 34].try_into().ok()?) as usize;
                let rs = u64::from_le_bytes(buf[attr_off + 48..attr_off + 56].try_into().ok()?);
                if attr_off + run_off <= attr_off + attr_len {
                    runs = decode_ntfs_data_runs(&buf[attr_off + run_off..attr_off + attr_len]);
                    let total_run_bytes = runs
                        .iter()
                        .map(|(_, c)| c.saturating_mul(cluster_bytes))
                        .sum::<u64>();
                    real_size = if rs > 0 && rs <= total_run_bytes.saturating_add(cluster_bytes) {
                        rs
                    } else {
                        total_run_bytes
                    };
                }
            }
        }
        attr_off += attr_len;
    }

    if best_name.is_empty() {
        return None;
    }
    if is_dir {
        return Some(MftEntry::Directory {
            record_index,
            parent_record,
            name: best_name,
        });
    }
    if resident_bytes.is_none() && runs.is_empty() {
        return None;
    }
    Some(MftEntry::DeletedFile(ParsedMftDeleted {
        record_index,
        parent_record,
        name: best_name,
        real_size,
        deleted_at,
        resident_bytes,
        runs,
    }))
}

pub fn parse_mft_record(
    record: &[u8],
    record_index: u64,
    cluster_bytes: u64,
) -> Option<ParsedMftDeleted> {
    match parse_mft_entry(record, record_index, cluster_bytes)? {
        MftEntry::DeletedFile(f) => Some(f),
        MftEntry::Directory { .. } => None,
    }
}

pub fn reconstruct_mft_path(
    letter: &str,
    parent_record: u64,
    file_name: &str,
    dirs: &HashMap<u64, (u64, String)>,
) -> String {
    let mut parts = Vec::new();
    let mut cur = parent_record;
    let mut seen = HashSet::new();
    let mut reached_root = cur == 5;
    for _ in 0..12 {
        if cur == 5 {
            reached_root = true;
            break;
        }
        if !seen.insert(cur) {
            break;
        }
        let Some((next_parent, dir_name)) = dirs.get(&cur) else {
            break;
        };
        parts.push(dir_name.clone());
        if *next_parent == cur || *next_parent == 5 {
            reached_root = *next_parent == 5;
            break;
        }
        cur = *next_parent;
    }
    parts.reverse();
    if parts.is_empty() {
        return format!("{letter}:\\{file_name}");
    }
    let joined = parts.join("\\");
    if reached_root {
        format!("{letter}:\\{joined}\\{file_name}")
    } else {
        format!("{letter}:\\...\\{joined}\\{file_name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multi_run_sparse_and_negative_delta_runs() {
        // Header 0x21: 1-byte len (10), 2-byte offset (0x0100 = 256)
        // Header 0x01: sparse run (len=4, off_sz=0) -> skipped
        // Header 0x11: 1-byte len (5), 1-byte signed offset (-56 = 0xC8 -> cur_lcn = 200)
        // Terminator 0x00
        let raw = [0x21, 10, 0x00, 0x01, 0x01, 4, 0x11, 5, 0xC8, 0x00];
        let runs = decode_ntfs_data_runs(&raw);
        assert_eq!(runs, vec![(256, 10), (200, 5)]);
    }

    #[test]
    fn decode_data_runs_handles_truncated_and_invalid_lengths() {
        assert!(decode_ntfs_data_runs(&[0x00]).is_empty());
        // len_sz=0 with header=0x10 is invalid and stops parsing
        assert!(decode_ntfs_data_runs(&[0x10, 0x05]).is_empty());
        // len_sz=2 exceeds remaining bytes
        assert!(decode_ntfs_data_runs(&[0x12, 0x01]).is_empty());
    }

    #[test]
    fn reconstruct_mft_path_handles_root_cycles_and_orphans() {
        let mut dirs = HashMap::new();
        dirs.insert(10u64, (5u64, "Users".to_string()));
        dirs.insert(11u64, (10u64, "Docs".to_string()));
        dirs.insert(20u64, (21u64, "LoopA".to_string()));
        dirs.insert(21u64, (20u64, "LoopB".to_string()));

        assert_eq!(
            reconstruct_mft_path("C", 5, "root.txt", &dirs),
            r"C:\root.txt"
        );
        assert_eq!(
            reconstruct_mft_path("D", 11, "note.md", &dirs),
            r"D:\Users\Docs\note.md"
        );
        let orphan = reconstruct_mft_path("E", 20, "lost.bin", &dirs);
        assert_eq!(orphan, r"E:\...\LoopB\LoopA\lost.bin");
    }

    #[test]
    fn parse_mft_record_rejects_invalid_signature() {
        let junk = vec![0u8; 1024];
        assert!(parse_mft_record(&junk, 42, 4096).is_none());
        assert!(parse_mft_record(b"FILE", 42, 4096).is_none());
    }
}
