use super::types::{MAX_VALID_UNIX_SEC, MIN_VALID_UNIX_SEC, WINDOWS_EPOCH_OFFSET_100NS};
use chrono::{DateTime, TimeZone, Utc};
use std::time::SystemTime;

pub(super) fn filetime_to_rfc3339(ft: i64) -> Option<String> {
    if ft <= WINDOWS_EPOCH_OFFSET_100NS {
        return None;
    }
    let secs = (ft - WINDOWS_EPOCH_OFFSET_100NS) / 10_000_000;
    if !(MIN_VALID_UNIX_SEC..=MAX_VALID_UNIX_SEC).contains(&secs) {
        return None;
    }
    Utc.timestamp_opt(secs, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
}

#[cfg(windows)]
pub(super) fn system_time_to_rfc3339(st: SystemTime) -> Option<String> {
    let dt: DateTime<Utc> = st.into();
    let secs = dt.timestamp();
    if !(MIN_VALID_UNIX_SEC..=MAX_VALID_UNIX_SEC).contains(&secs) {
        return None;
    }
    Some(dt.to_rfc3339())
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(super) fn system_time_to_rfc3339(st: SystemTime) -> Option<String> {
    let dt: DateTime<Utc> = st.into();
    Some(dt.to_rfc3339())
}

pub(super) fn decode_utf16le(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words)
}

pub(super) fn decode_utf16le_exact(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&words)
        .trim_end_matches('\0')
        .to_owned()
}
