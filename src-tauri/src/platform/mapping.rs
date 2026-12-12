use crate::model::{Alert, Disk};
use serde_json::{json, Value};

pub(super) fn canonical(text: &str) -> String {
    text.trim().to_lowercase()
}

pub(super) fn normalize_model(s: &str) -> String {
    let mut cur: String = s
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    loop {
        let mut changed = false;
        for prefix in [
            "nvme ", "ata ", "scsi ", "sata ", "usb ", "raid ", "nvme-", "ata-",
        ] {
            if let Some(rest) = cur.strip_prefix(prefix) {
                cur = rest.trim().to_owned();
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }
        for suffix in [
            " scsi disk device",
            " ata device",
            " usb device",
            " disk device",
        ] {
            if let Some(rest) = cur.strip_suffix(suffix) {
                cur = rest.trim().to_owned();
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    cur
}

fn compact_alnum(s: &str) -> String {
    normalize_model(s)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

pub(super) fn model_strings_compatible(a: &str, b: &str) -> bool {
    let na = normalize_model(a);
    let nb = normalize_model(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let ca = compact_alnum(&na);
    let cb = compact_alnum(&nb);
    if ca.is_empty() || cb.is_empty() {
        return false;
    }
    if ca == cb {
        return true;
    }
    let (short, long) = if ca.len() <= cb.len() {
        (&ca, &cb)
    } else {
        (&cb, &ca)
    };
    short.len() >= 8 && (long.starts_with(short.as_str()) || long.ends_with(short.as_str()))
}

fn models_compatible(disk: &Disk, item: &Value) -> bool {
    item["nvme_model"]
        .as_str()
        .is_some_and(|m| model_strings_compatible(&disk.model, m))
        || item["model"]
            .as_str()
            .is_some_and(|m| model_strings_compatible(&disk.model, m))
}

fn swap_byte_pairs(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes.chunks(2) {
        if chunk.len() == 2 {
            out.push(chunk[1]);
            out.push(chunk[0]);
        } else {
            out.push(chunk[0]);
        }
    }
    out
}

fn bytes_to_clean_ascii(bs: &[u8]) -> Option<String> {
    if !bs.iter().all(|&b| b == 0 || (0x20..=0x7E).contains(&b)) {
        return None;
    }
    let text: String = bs.iter().filter(|&&b| b != 0).map(|&b| b as char).collect();
    let trimmed = text.trim().to_owned();
    (trimmed.len() >= 4 && trimmed.chars().any(|c| c.is_ascii_alphanumeric())).then_some(trimmed)
}

fn push_unique_str(out: &mut Vec<String>, val: String) {
    if !val.is_empty() && !out.iter().any(|existing| existing == &val) {
        out.push(val);
    }
}

fn decode_serial_variants(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = vec![trimmed.to_owned()];
    let no_ws: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if (12..=80).contains(&no_ws.len())
        && no_ws.len().is_multiple_of(2)
        && no_ws.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut raw_bytes = Vec::with_capacity(no_ws.len() / 2);
        let bytes = no_ws.as_bytes();
        let mut valid = true;
        for pair in bytes.as_chunks::<2>().0 {
            let Ok(s) = std::str::from_utf8(pair) else {
                valid = false;
                break;
            };
            let Ok(b) = u8::from_str_radix(s, 16) else {
                valid = false;
                break;
            };
            raw_bytes.push(b);
        }
        if valid {
            if let Some(s) = bytes_to_clean_ascii(&raw_bytes) {
                push_unique_str(&mut out, s);
            }
            if let Some(s) = bytes_to_clean_ascii(&swap_byte_pairs(&raw_bytes)) {
                push_unique_str(&mut out, s);
            }
        }
    }
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        if trimmed.len().is_multiple_of(2) {
            let swapped = String::from_utf8_lossy(&swap_byte_pairs(trimmed.as_bytes()))
                .trim()
                .to_owned();
            push_unique_str(&mut out, swapped);
        } else {
            for padded in [format!("{trimmed} "), format!(" {trimmed}")] {
                let swapped = String::from_utf8_lossy(&swap_byte_pairs(padded.as_bytes()))
                    .trim()
                    .to_owned();
                push_unique_str(&mut out, swapped);
            }
        }
    }
    out
}

fn canon_serial_forms(s: &str) -> Vec<String> {
    let low = canonical(s);
    let base = low.trim_end_matches('.').trim();
    if base.is_empty() {
        return Vec::new();
    }
    let mut forms = vec![base.to_owned()];
    let compact: String = base
        .chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-' | '.'))
        .collect();
    push_unique_str(&mut forms, compact);
    if let Some(rest) = base.strip_prefix("wd-") {
        if rest.len() >= 8 {
            push_unique_str(&mut forms, rest.to_owned());
            let rest_compact: String = rest
                .chars()
                .filter(|c| !matches!(c, ' ' | '_' | '-' | '.'))
                .collect();
            push_unique_str(&mut forms, rest_compact);
        }
    }
    forms
}

pub(super) fn serials_match(disk_serial: &str, os_raw: &str) -> bool {
    if disk_serial.trim().is_empty() || os_raw.trim().is_empty() {
        return false;
    }
    let disk_forms = canon_serial_forms(disk_serial);
    if disk_forms.is_empty() {
        return false;
    }
    for variant in decode_serial_variants(os_raw) {
        for vf in canon_serial_forms(&variant) {
            if vf.len() >= 4 && disk_forms.iter().any(|df| df == &vf) {
                return true;
            }
        }
    }
    false
}

pub(super) fn normalize_hex_id(raw: &str) -> Option<String> {
    let low = raw.trim().to_ascii_lowercase();
    let stripped = low
        .strip_prefix("eui.")
        .or_else(|| low.strip_prefix("naa."))
        .or_else(|| low.strip_prefix("nguid."))
        .unwrap_or(&low);
    let hex: String = stripped
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.') && !c.is_ascii_whitespace())
        .collect();
    (matches!(hex.len(), 16 | 32)
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && hex.bytes().any(|b| b != b'0'))
    .then_some(hex)
}

fn disk_unique_ids(disk: &Disk) -> Vec<String> {
    let mut ids = Vec::new();
    for raw in disk
        .nvme_eui64
        .iter()
        .chain(disk.nvme_nguid.iter())
        .chain(disk.wwn.iter())
    {
        if let Some(id) = normalize_hex_id(raw) {
            push_unique_str(&mut ids, id);
        }
    }
    ids
}

fn os_unique_ids(item: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    for raw in item["unique_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(item["serial"].as_str())
    {
        if let Some(id) = normalize_hex_id(raw) {
            push_unique_str(&mut ids, id);
        }
    }
    ids
}

fn unique_id_matches(disk: &Disk, item: &Value) -> bool {
    if !models_compatible(disk, item) {
        return false;
    }
    let d_ids = disk_unique_ids(disk);
    if d_ids.is_empty() {
        return false;
    }
    let o_ids = os_unique_ids(item);
    d_ids.iter().any(|d| o_ids.iter().any(|o| o == d))
}

fn tier1_matches(disk: &Disk, item: &Value) -> bool {
    if !models_compatible(disk, item) {
        return false;
    }
    let disk_serial = disk.serial.as_deref().unwrap_or("");
    item["nvme_serial"]
        .as_str()
        .is_some_and(|s| serials_match(disk_serial, s))
        || item["serial"]
            .as_str()
            .is_some_and(|s| serials_match(disk_serial, s))
}

fn looks_like_synthesized_os_id(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || normalize_hex_id(t).is_some() {
        return true;
    }
    let stripped: String = t
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .collect();
    !stripped.is_empty() && stripped.bytes().all(|b| b == b'0')
}

fn tier3_compatible(disk: &Disk, item: &Value) -> bool {
    if !disk.stable_identity || !models_compatible(disk, item) {
        return false;
    }
    let has_os_id = item["serial"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty())
        || item["nvme_serial"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
        || item["unique_ids"].as_array().is_some_and(|a| !a.is_empty());
    if !has_os_id {
        return false;
    }
    let disk_serial = disk.serial.as_deref().unwrap_or("");
    if let Some(nvme_ser) = item["nvme_serial"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        if !serials_match(disk_serial, nvme_ser) {
            return false;
        }
    }
    if let Some(os_ser) = item["serial"].as_str().filter(|s| !s.trim().is_empty()) {
        if let Some(os_hex) = normalize_hex_id(os_ser) {
            let d_ids = disk_unique_ids(disk);
            if !d_ids.is_empty() && !d_ids.iter().any(|d| d == &os_hex) {
                return false;
            }
        } else if !looks_like_synthesized_os_id(os_ser) && !serials_match(disk_serial, os_ser) {
            return false;
        }
    }
    let Some(d_cap) = metric_u64(&disk.metrics["capacity_bytes"]).filter(|&c| c > 0) else {
        return false;
    };
    let Some(o_cap) = item["disk_bytes"].as_u64().filter(|&c| c > 0) else {
        return false;
    };
    if d_cap != o_cap {
        return false;
    }
    if let Some(bt) = item["bus_type"].as_u64() {
        if disk.protocol.as_deref() == Some("NVMe") && matches!(bt, 3 | 11) {
            return false;
        }
        if disk.protocol.as_deref() == Some("ATA") && bt == 17 {
            return false;
        }
    }
    true
}

pub(super) fn pcie_ceiling_mb_s(gen: u64, width: u64) -> Option<u64> {
    let per_lane: u64 = match gen {
        1 => 250,
        2 => 500,
        3 => 985,
        4 => 1969,
        5 => 3938,
        _ => return None,
    };
    Some(per_lane.saturating_mul(width))
}

fn metric_u64(val: &Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
}

pub fn attach_volumes(disks: &mut [Disk], inventory: &Value) {
    let os: Vec<&Value> = inventory["disks"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let unique_serial_ok: Vec<bool> = disks
        .iter()
        .map(|disk| {
            let ser = canonical(disk.serial.as_deref().unwrap_or(""));
            disk.stable_identity
                && !ser.is_empty()
                && disks
                    .iter()
                    .filter(|d| canonical(d.serial.as_deref().unwrap_or("")) == ser)
                    .count()
                    == 1
        })
        .collect();
    let mut mappings: Vec<Option<usize>> = vec![None; disks.len()];
    let mut used_os = vec![false; os.len()];

    let tier1_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| tier1_matches(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            (disks.iter().filter(|d| tier1_matches(d, os[oi])).count() == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier1_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    let tier2_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| mappings[di].is_none() && unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| !used_os[oi] && unique_id_matches(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            let disk_hits = (0..disks.len())
                .filter(|&k| mappings[k].is_none() && unique_id_matches(&disks[k], os[oi]))
                .count();
            (disk_hits == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier2_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    let tier3_pairs: Vec<(usize, usize)> = (0..disks.len())
        .filter(|&di| mappings[di].is_none() && unique_serial_ok[di])
        .filter_map(|di| {
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| !used_os[oi] && tier3_compatible(&disks[di], os[oi]))
                .collect();
            if cands.len() != 1 {
                return None;
            }
            let oi = cands[0];
            let d_cap = metric_u64(&disks[di].metrics["capacity_bytes"]).filter(|&c| c > 0)?;
            let o_cap = os[oi]["disk_bytes"].as_u64().filter(|&c| c > 0)?;
            let os_model_cap_hits = os
                .iter()
                .filter(|item| {
                    models_compatible(&disks[di], item)
                        && item["disk_bytes"].as_u64() == Some(d_cap)
                })
                .count();
            let disk_model_cap_hits = disks
                .iter()
                .filter(|d| {
                    models_compatible(d, os[oi])
                        && metric_u64(&d.metrics["capacity_bytes"]) == Some(o_cap)
                })
                .count();
            (os_model_cap_hits == 1 && disk_model_cap_hits == 1).then_some((di, oi))
        })
        .collect();
    for (di, oi) in tier3_pairs {
        if mappings[di].is_none() && !used_os[oi] {
            mappings[di] = Some(oi);
            used_os[oi] = true;
        }
    }

    #[cfg(target_os = "linux")]
    {
        for di in 0..disks.len() {
            if mappings[di].is_some() {
                continue;
            }
            let dtype = disks[di].device_type.to_ascii_lowercase();
            if dtype.contains("megaraid")
                || dtype.contains("cciss")
                || dtype.contains("areca")
                || dtype.contains("3ware")
                || dtype.contains("aacraid")
            {
                continue;
            }
            let d_dev = disks[di].device.trim();
            if d_dev.is_empty() {
                continue;
            }
            let cands: Vec<usize> = (0..os.len())
                .filter(|&oi| {
                    if used_os[oi] || os[oi]["device_path"].as_str() != Some(d_dev) {
                        return false;
                    }
                    let has_os_model = os[oi]["model"]
                        .as_str()
                        .is_some_and(|m| !m.trim().is_empty())
                        || os[oi]["nvme_model"]
                            .as_str()
                            .is_some_and(|m| !m.trim().is_empty());
                    !has_os_model || models_compatible(&disks[di], os[oi])
                })
                .collect();
            if cands.len() == 1 {
                let oi = cands[0];
                mappings[di] = Some(oi);
                used_os[oi] = true;
            }
        }
    }

    for (disk, index) in disks.iter_mut().zip(mappings) {
        disk.alerts.retain(|a| {
            !a.code.starts_with("space-")
                && a.code != "pcie-link-bottleneck"
                && a.code != "alignment-4k"
        });
        disk.os_disk_number = None;
        disk.os_serial = None;
        disk.os_model = None;
        disk.volumes.clear();
        disk.optimization = Value::Null;
        if disk.protocol.as_deref() == Some("NVMe") {
            disk.bus_link = Value::Null;
        }
        if let Some(index) = index {
            let item = os[index];
            disk.os_disk_number = item["number"].as_u64();
            disk.os_serial = item["serial"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    item["nvme_serial"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                })
                .or_else(|| {
                    item["unique_ids"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                })
                .map(str::to_owned);
            disk.os_model = item["model"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| item["nvme_model"].as_str().filter(|s| !s.trim().is_empty()))
                .map(str::to_owned);
            disk.volumes = item["volumes"].as_array().cloned().unwrap_or_default();
            for volume in &disk.volumes {
                if let (Some(size), Some(free)) =
                    (volume["size_bytes"].as_f64(), volume["free_bytes"].as_f64())
                {
                    if size > 0.0 && free / size < 0.1 {
                        disk.alerts.push(Alert {
                            code: format!("space-{}", volume["letter"].as_str().unwrap_or("?")),
                            level: "warning".into(),
                            title: format!(
                                "{}: boş alanı %10'un altında",
                                volume["letter"].as_str().unwrap_or("?")
                            ),
                            detail: "Büyük dosyaları taşıyın veya Windows depolama ayarlarını inceleyin.".into(),
                        });
                    }
                }
            }
            if disk.protocol.as_deref() == Some("NVMe") && item["pcie"].is_object() {
                let pcie = &item["pcie"];
                let cg = pcie["current_gen"].as_u64().unwrap_or(0);
                let mg = pcie["max_gen"].as_u64().unwrap_or(0);
                let cw = pcie["current_width"].as_u64().unwrap_or(0);
                let mw = pcie["max_width"].as_u64().unwrap_or(0);
                if cg > 0 && cw > 0 && mg > 0 && mw > 0 {
                    let bottleneck = cg < mg || cw < mw;
                    disk.bus_link = json!({
                        "kind": "PCIe",
                        "current": format!("PCIe {cg}.0 x{cw}"),
                        "max": format!("PCIe {mg}.0 x{mw}"),
                        "current_gen": cg,
                        "max_gen": mg,
                        "current_width": cw,
                        "max_width": mw,
                        "ceiling_mb_s": pcie_ceiling_mb_s(cg, cw),
                        "bottleneck": bottleneck
                    });
                    if bottleneck {
                        disk.alerts.push(Alert {
                            code: "pcie-link-bottleneck".into(),
                            level: "warning".into(),
                            title: "PCIe hat hızı darboğazı".into(),
                            detail: format!("NVMe sürücü şu an PCIe {cg}.0 x{cw} hattında çalışıyor; desteklenen tepe hat PCIe {mg}.0 x{mw}. M.2 yuvasını veya BIOS ayarlarını kontrol edin."),
                        });
                    }
                }
            }
            let cap =
                metric_u64(&disk.metrics["capacity_bytes"]).or_else(|| item["disk_bytes"].as_u64());
            let allocated = item["layout"]["allocated_bytes"].as_u64();
            let unallocated = cap.and_then(|c| allocated.map(|a| c.saturating_sub(a)));
            let op_pct = cap
                .zip(unallocated)
                .filter(|(c, _)| *c > 0)
                .map(|(c, u)| (u as f64 / c as f64) * 100.0);
            let misaligned = item["layout"]["misaligned_partitions"].as_u64();
            let aligned_4k = misaligned.map(|m| m == 0);
            if !item["write_cache"].is_null()
                || !item["layout"].is_null()
                || !item["io_scheduler"].is_null()
            {
                disk.optimization = json!({
                    "write_cache": item["write_cache"],
                    "io_scheduler": item["io_scheduler"],
                    "aligned_4k": aligned_4k,
                    "misaligned_partitions": misaligned,
                    "allocated_bytes": allocated,
                    "unallocated_bytes": unallocated,
                    "over_provisioning_percent": op_pct
                });
            }
            if misaligned.is_some_and(|m| m > 0) {
                disk.alerts.push(Alert {
                    code: "alignment-4k".into(),
                    level: "warning".into(),
                    title: "4K bölüm hizalaması bozuk".into(),
                    detail: "En az bir bölüm 4096 bayt sınırına hizalanmamış; rastgele yazma hızı düşebilir.".into(),
                });
            }
        }
    }
}

pub fn verify_disk_mapping(
    disks: &[Disk],
    expected: &Disk,
    inventory: &Value,
) -> Result<Disk, String> {
    let mut current = disks.to_vec();
    attach_volumes(&mut current, inventory);
    let matches: Vec<_> = current
        .into_iter()
        .filter(|disk| disk.id == expected.id)
        .collect();
    if matches.len() != 1 {
        return Err("Disk kimliği benzersiz değil.".into());
    }
    let mapped = &matches[0];
    if expected.os_disk_number.is_none()
        || expected.os_serial.is_none()
        || expected.os_model.is_none()
        || mapped.os_disk_number != expected.os_disk_number
        || mapped.os_serial != expected.os_serial
        || mapped.os_model != expected.os_model
    {
        return Err("Güncel işletim sistemi disk kimliği değişti veya eşleme belirsiz.".into());
    }
    Ok(mapped.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_model_normalization_and_compatibility() {
        assert_eq!(canonical("  MixedCase  "), "mixedcase");
        assert_eq!(
            normalize_model("NVMe Samsung SSD 980 PRO SCSI Disk Device"),
            "samsung ssd 980 pro"
        );
        assert!(model_strings_compatible(
            "Samsung SSD 980 PRO 1TB",
            "NVMe Samsung SSD 980 PRO 1TB SCSI Disk Device"
        ));
        assert!(!model_strings_compatible("Samsung 980", "WDC WD10EZEX"));
    }

    #[test]
    fn serial_variants_hex_ids_and_pcie_ceiling() {
        assert!(serials_match("WD-WCC6Y1234567", "wcc6y1234567"));
        // Byte-swapped ASCII serial decoded from Windows storage property string.
        assert!(serials_match("ABCD1234", "BADC2143"));
        assert!(
            serials_match("ABCD1234", "3132333441424344")
                || serials_match("1234ABCD", "3132333441424344")
        );
        assert!(!serials_match("", "ABCD1234"));

        assert_eq!(
            normalize_hex_id("eui.0025-38B1-2345-6789"),
            Some("002538b123456789".to_owned())
        );
        assert_eq!(normalize_hex_id("0000000000000000"), None);
        assert_eq!(pcie_ceiling_mb_s(4, 4), Some(7876));
        assert_eq!(pcie_ceiling_mb_s(9, 4), None);
    }
}
