# SSD Sentinel — Health Scoring & Endurance Forecast Specification

This document describes the exact deterministic formulas implemented in [`src-tauri/src/model.rs`](../src-tauri/src/model.rs) (`health_with_mode` and `compute_health_forecast`). SSD Sentinel uses **zero opaque AI/ML models** — every health percentage, severity status, and years-left projection is computed transparently from SMART counters and local SQLite history.

---

## 1. Universal Safety Rules (Invariant S7)

Before protocol-specific scoring runs, `model::health_with_mode(s, strict)` enforces strict fail-closed rules:

1. **Incomplete / Failing `smartctl` Read:** If `smartctl.exit_status & 7 != 0`, health remains `percent: null`, `status: "unknown"` (never fabricated as `100% Healthy`).
2. **Drive Firmware Self-Assessment Failure:** If `smart_status.passed == false`, or any ATA SMART row has `when_failed == "now"`, `status` immediately becomes `"critical"`.
3. **Zero-Percent or Non-Zero SMART Exit Bitmask:** If `percent == Some(0)` or (`smartctl.exit_status > 0` and `percent.is_some()`), `status` escalates to at least `"warning"`.
4. **Missing Required Fields:** Whenever required attributes are missing or malformed, `percent` stays `None` and `status` stays `"unknown"`.

---

## 2. NVMe Health Model (`nvme-remaining-endurance`)

Evaluated from `nvme_smart_health_information_log`:

- **Critical conditions (`status = "critical"`):**
  - `critical_warning != 0`
  - `available_spare < available_spare_threshold`
- **Remaining health percentage:**
  $$\text{percent} = \max(0,\; 100 - \text{percentage\_used})$$
- **Warning escalation (`status = "warning"`):**
  - `media_errors != 0` or `num_err_log_entries != 0` (otherwise `"ok"`).

---

## 3. SATA SSD Health Model

Applies when `device.protocol == "ATA"` and `rotation_rate == 0`:

1. **Vendor Wear Attribute Selection (`sata_ssd_wear_indicator`):** Inspects unique normalized `value` (`<= 100`) in priority order:
   - `177` (Wear Leveling Count)
   - `233` (Media Wearout Indicator)
   - `202` (name matching `life`, `percent`, or `wear`)
   - `231` (name matching `life`, `wear`, or `remain`)
   - `169` / `173` (name matching `life`, `wear`, or `erase`)
2. **Default Mode (`sata-ssd-wear-indicator`):**
   - `percent = base` (vendor wear attribute normalized value).
   - `status = "warning"` if any raw value of IDs `5`, `184`, `187`, `197`, or `198` is non-zero; otherwise `"ok"`.
3. **Strict Mode (`sata-ssd-strict-wear`):**
   - Applies multiplicative error penalties on top of `base` using the low 16 bits (`low16_raw`) of critical counters:
     - ID `5` (Reallocated Sectors): weight `6`, cap `72%`
     - ID `187` (Reported Uncorrectable): weight `4`, cap `50%`
     - ID `197` (Current Pending): weight `4`, cap `52%`
     - ID `198` (Offline Uncorrectable): weight `6`, cap `72%`
   - Formula per non-zero counter: $p \leftarrow p \times \frac{100 - \min(\text{low} \times w,\; \text{cap})}{100}$, clamped to `[0, 100]` and rounded ties-to-even.

---

## 4. Mechanical HDD Health Model (Multiplicative Penalty)

Applies when `device.protocol == "ATA"` and `rotation_rate > 0`. Requires unique attributes for all six critical SMART IDs (using `low16_raw` so multi-byte vendor upper fields do not inflate sector counts):

| SMART ID | Attribute | Default Weight / Cap | Strict Weight / Cap |
|---:|---|---:|---:|
| `5` (`0x05`) | Reallocated Sectors Count | `10` / `700` | `60` / `720` |
| `7` (`0x07`) | Seek Error Rate | `5` / `200` | `20` / `200` |
| `10` (`0x0A`) | Spin Retry Count | `30` / `600` | `60` / `660` |
| `196` (`0xC4`) | Reallocation Event Count | `6` / `300` | `40` / `360` |
| `197` (`0xC5`) | Current Pending Sector Count | `6` / `480` | `40` / `520` |
| `198` (`0xC6`) | Offline Uncorrectable Sector Count | `10` / `700` | `60` / `720` |

### Step 1: Multiplicative Score
$$\text{score}_{\text{base}} = 100 \times \prod_{i=1}^{6} \frac{1000 - \min(\text{low}_i \times w_i,\; \text{cap}_i)}{1000}$$

### Step 2: Bad/Pending Sector Tail Penalty
Let $s\_\text{count} = \text{raw}_{5} + \text{raw}_{198}$ (plus $+\,\text{raw}_{197}$ in Strict mode):

- **Default Mode (`hdd-generic-core-estimate`):**
  - $s\_\text{count} \le 70$: no tail multiplier (exact integer rounding ties-to-even).
  - $71 \le s\_\text{count} \le 99$: $\times\, 0.99^{(s\_\text{count} - 70) / 3}$
  - $100 \le s\_\text{count} \le 1200$: $\times\, 0.99^{s\_\text{count} / 10}$
  - $s\_\text{count} > 1200$: capped at `9%` (`min(p, 9.0)`).
- **Strict Mode (`hdd-strict-estimate`):**
  - $11 \le s\_\text{count} \le 99$: $\times\, 0.99^{(s\_\text{count} - 10) \times 5 / 9}$
  - $100 \le s\_\text{count} \le 300$: $\times\, 0.99^{s\_\text{count} / 2}$
  - $s\_\text{count} > 300$: capped at `9%` (`min(p, 9.0)`).

Any rounded HDD health score `< 100` elevates `status` to `"warning"` (unless already `"critical"`).

---

## 5. Endurance & Lifespan Forecast (`compute_health_forecast`)

Computed locally from up to 720 SQLite telemetry snapshots (`store.rs`, 90-day retention):

1. **Minimum Evidence Gate (`ready: false`):** Requires at least **2 distinct timestamps at least 1 hour apart (`>= 3600 s`)**. Never extrapolates from a single launch.
2. **7-Day Counter Deltas:** Tracks increases across the trailing 7-day window for Pending Sectors (`197`), Reallocated Sectors (`5`), Uncorrectable/Media Errors (`198` / `media_errors`), and average temperature (`temp_avg_7d`).
3. **Daily Write Rate (`daily_written_gb`):** Computed over the observed span $\Delta t \ge 3600\,\text{s}$ in decimal GB/day (`1_000_000_000` bytes/GB).
4. **Estimated Remaining SSD Years (`estimated_remaining_years`):**
   - Disabled (`null`) for mechanical HDDs (wear percentage does not model mechanical failure).
   - For SSDs with `percentage_used >= 1%` (or derived `100 - health%`):
     $$\text{GB/\%} = \frac{\text{total\_written\_gb}}{\text{used\_pct}}, \quad \text{years} = \frac{\text{GB/\%} \times \text{rem\_pct}}{\text{daily\_written\_gb} \times 365.25}$$
   - Clamped to `[0.0, 99.9]` years. If `used_pct < 1%`, falls back to observed health percentage drop rate when at least a 1-hour span exists.
5. **Risk Escalation (`risk_level`):**
   - `"critical"`: `health.status == "critical"`, `health <= 20%`, `pending_delta_7d > 0`, `uncorrectable_delta_7d > 0`, `reallocated_delta_7d >= 5`, or `estimated_remaining_years < 0.5`.
   - `"warning"`: `health.status == "warning"`, `health <= 40%`, `reallocated_delta_7d > 0`, `temp_avg_7d >= hot_threshold` (`50 °C` HDD / `55 °C` SSD), or `estimated_remaining_years < 2.0`.
   - `"ok"`: otherwise.
