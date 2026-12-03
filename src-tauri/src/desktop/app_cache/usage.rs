use std::{collections::HashMap, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};

extern "C" {
    fn sentinel_foreground_exe(dst: *mut u16, cap: u32) -> u32;
}

pub(super) fn foreground_target(targets: &[PathBuf]) -> Option<&PathBuf> {
    if targets.is_empty() {
        return None;
    }
    let mut buf = vec![0; 32768];
    // SAFETY: the length passed in WCHARs matches the writable buffer.
    let n = unsafe { sentinel_foreground_exe(buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let exe = OsString::from_wide(&buf[..n as usize]);
    targets
        .iter()
        .find(|p| p.as_os_str().eq_ignore_ascii_case(&exe))
}

pub(super) type Counts = HashMap<PathBuf, u64>;

pub(super) fn favourite<'a>(targets: &'a [PathBuf], counts: &Counts) -> Option<&'a PathBuf> {
    // Keep discovery order on a tie; never guess when nothing has been observed.
    targets
        .iter()
        .rev()
        .filter_map(|p| counts.get(p).filter(|n| **n > 0).map(|n| (n, p)))
        .max_by_key(|(n, _)| *n)
        .map(|(_, p)| p)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranks_only_eligible_observed_targets_and_breaks_ties_stably() {
        let targets = [PathBuf::from("A.exe"), PathBuf::from("B.exe")];
        let mut counts = Counts::from([(PathBuf::from("removed.exe"), 100)]);
        assert_eq!(favourite(&targets, &counts), None);
        counts.insert(targets[0].clone(), 2);
        counts.insert(targets[1].clone(), 2);
        assert_eq!(favourite(&targets, &counts), Some(&targets[0]));
        counts.insert(targets[1].clone(), 3);
        assert_eq!(favourite(&targets, &counts), Some(&targets[1]));
    }
}
