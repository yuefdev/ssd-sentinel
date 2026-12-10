use super::watchdog::SLOW_LBA_MS;
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct ZbrZonePoint {
    pub index: usize,
    pub mb_s: Option<f64>,
    pub status: &'static str,
}

pub fn compute_zbr_profile(zones: &[ZbrZonePoint]) -> Value {
    let avg = |slice: &[ZbrZonePoint]| -> Option<f64> {
        let vals: Vec<f64> = slice.iter().filter_map(|z| z.mb_s).collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f64>() / vals.len() as f64)
        }
    };
    let head_len = zones.len().min(20);
    let tail_start = zones.len().saturating_sub(20);
    let outer_mb_s = avg(&zones[..head_len]);
    let inner_mb_s = avg(&zones[tail_start..]);
    let drop_percent = match (outer_mb_s, inner_mb_s) {
        (Some(o), Some(i)) if o > 0.0 => Some((((o - i) / o) * 100.0).clamp(0.0, 99.9)),
        _ => None,
    };
    let tail_bad_count = zones
        .iter()
        .filter(|z| z.index >= (zones.len() * 85 / 100) && matches!(z.status, "bad" | "warning"))
        .count();
    let tail_degraded = tail_bad_count >= 2;
    let suggested_tail_guard_pct = if tail_bad_count >= 8 {
        Some(15)
    } else if tail_bad_count >= 4 {
        Some(10)
    } else if tail_degraded {
        Some(5)
    } else {
        None
    };
    json!({
        "outer_mb_s": outer_mb_s,
        "inner_mb_s": inner_mb_s,
        "drop_percent": drop_percent,
        "tail_bad_count": tail_bad_count,
        "tail_degraded": tail_degraded,
        "suggested_tail_guard_pct": suggested_tail_guard_pct,
    })
}

/// Latency verification ceiling for `pin_region` re-read after rewriting a bad/weak sector.
/// Uses a strict smaller limit `(slow_ms_per_mib * 0.45).clamp(18.0, 45.0)` for `<= 128 KiB`
/// reads so weak 60 ms 4K sectors are quarantined rather than falsely marked Healed, ramps
/// smoothly to `slow_ms_per_mib` at `1 MiB`, and scales linearly above `1 MiB`.
pub fn pin_verify_limit_ms(slow_ms_per_mib: f64, len_bytes: usize) -> f64 {
    const SMALL_BYTES: f64 = 128.0 * 1024.0;
    const ONE_MIB: f64 = 1_048_576.0;
    let base = if slow_ms_per_mib.is_finite() && slow_ms_per_mib > 0.0 {
        slow_ms_per_mib
    } else {
        SLOW_LBA_MS
    };
    let small = (base * 0.45).clamp(18.0, 45.0).min(base);
    let len = len_bytes as f64;
    if len <= SMALL_BYTES {
        small
    } else if len < ONE_MIB {
        let t = (len - SMALL_BYTES) / (ONE_MIB - SMALL_BYTES);
        small + (base - small) * t
    } else {
        base * (len / ONE_MIB)
    }
}
