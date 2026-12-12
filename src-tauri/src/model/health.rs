use serde_json::{json, Value};

use super::{unsigned, Health};

pub fn health(s: &Value) -> Health {
    health_with_mode(s, false)
}

pub(super) fn find_unique_attr(rows: &[Value], id: u64) -> Option<&Value> {
    let mut iter = rows.iter().filter(|r| r["id"] == id);
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    Some(first)
}

fn low16_raw(row: &Value) -> Option<u32> {
    let raw = unsigned(&row["raw"]["value"])?;
    Some(
        raw.bytes()
            .fold(0u32, |n, b| (n * 10 + u32::from(b - b'0')) & 0xffff),
    )
}

fn sata_ssd_wear_indicator(rows: &[Value]) -> Option<(u64, &str, u32)> {
    let check_name = |row: &Value, needles: &[&str]| {
        let name = row["name"].as_str().unwrap_or("").to_ascii_lowercase();
        needles.iter().any(|k| name.contains(k))
    };
    for (id, needles) in [
        (177u64, &["wear", "life", "remain"][..]),
        (233u64, &["wear", "life", "remain", "media"][..]),
        (202u64, &["life", "percent", "wear"][..]),
        (231u64, &["life", "wear", "remain"][..]),
        (169u64, &["life", "wear", "erase"][..]),
        (173u64, &["life", "wear", "erase"][..]),
    ] {
        if let Some(row) = find_unique_attr(rows, id) {
            if !needles.is_empty() && !check_name(row, needles) {
                continue;
            }
            if let Some(val) = row["value"].as_u64().filter(|v| *v <= 100) {
                let name = row["name"].as_str().unwrap_or("SMART");
                return Some((id, name, val as u32));
            }
        }
    }
    None
}

pub fn health_with_mode(s: &Value, strict: bool) -> Health {
    let mut h = Health {
        percent: None,
        status: "unknown".into(),
        method: None,
        explanation: "Gerekli alanlar eksik veya model kuralı desteklenmiyor. Bilinmeyen veri sağlıklı sayılmaz.".into(),
    };
    if s.get("smartctl").is_some_and(|v| !v.is_object()) {
        return h;
    }
    let exit = s
        .pointer("/smartctl/exit_status")
        .cloned()
        .unwrap_or(json!(0));
    let Some(exit) = exit.as_u64().filter(|x| *x <= 255) else {
        return h;
    };
    if exit & 7 != 0 {
        h.explanation =
            "SMART okuması eksik. Yönetici erişimini ve aygıt bağlantısını kontrol edin.".into();
        return h;
    }
    if exit & (8 | 16) != 0 || s.pointer("/smart_status/passed") == Some(&json!(false)) {
        h.status = "critical".into();
        return h;
    }
    if s.pointer("/device/protocol").and_then(Value::as_str) == Some("NVMe") {
        h.method = Some("nvme-remaining-endurance".into());
        let log = &s["nvme_smart_health_information_log"];
        let Some(critical) = log["critical_warning"].as_u64().filter(|v| *v <= 255) else {
            return h;
        };
        if critical != 0 {
            h.status = "critical".into();
            h.explanation =
                format!("NVMe kritik uyarı maskesi: {critical}. Önce yedeğinizi doğrulayın.");
            return h;
        }
        let (Some(spare), Some(threshold)) = (
            log["available_spare"].as_u64().filter(|x| *x <= 100),
            log["available_spare_threshold"]
                .as_u64()
                .filter(|x| *x <= 100),
        ) else {
            return h;
        };
        if spare < threshold {
            h.status = "critical".into();
            h.explanation = "Kullanılabilir yedek alan üretici eşiğinin altında.".into();
            return h;
        }
        let Some(used) = log["percentage_used"].as_u64().filter(|v| *v <= 255) else {
            return h;
        };
        if unsigned(&log["media_errors"]).is_none() {
            return h;
        }
        let rem_pct = 100u64.saturating_sub(used) as u32;
        h.percent = Some(rem_pct);
        h.status = if rem_pct == 0 {
            "critical"
        } else if rem_pct <= 20
            || unsigned(&log["media_errors"]).is_some_and(|v| v != "0")
            || unsigned(&log["num_err_log_entries"]).is_some_and(|v| v != "0")
        {
            "warning"
        } else {
            "ok"
        }
        .into();
        h.explanation = format!("Üretici tüketilen dayanımı %{used} bildiriyor. Kalan dayanım = max(0, 100 − {used}). Bu bir hız ölçümü veya kesin arıza tarihi değildir.");
    } else if s.pointer("/device/protocol").and_then(Value::as_str) == Some("ATA")
        && s["rotation_rate"].as_u64().is_some_and(|r| r > 0)
    {
        h.method = Some(
            if strict {
                "hdd-strict-estimate"
            } else {
                "hdd-generic-core-estimate"
            }
            .into(),
        );
        if s.pointer("/smart_status/passed") != Some(&json!(true)) {
            return h;
        }
        let Some(rows) = s
            .pointer("/ata_smart_attributes/table")
            .and_then(Value::as_array)
        else {
            return h;
        };
        if rows.iter().any(|r| !r.is_object()) {
            return h;
        }
        if rows.iter().any(|r| r["when_failed"] == "now") {
            h.status = "critical".into();
            return h;
        }
        let coeffs = if strict {
            [
                (5, 60, 720),
                (7, 20, 200),
                (10, 60, 660),
                (196, 40, 360),
                (197, 40, 520),
                (198, 60, 720),
            ]
        } else {
            [
                (5, 10, 700),
                (7, 5, 200),
                (10, 30, 600),
                (196, 6, 300),
                (197, 6, 480),
                (198, 10, 700),
            ]
        };
        let mut numerator = 100u128;
        let mut s_count: u64 = 0;
        for (id, weight, cap) in coeffs {
            let low = match find_unique_attr(rows, id) {
                Some(row) => {
                    let Some(v) = low16_raw(row) else {
                        return h;
                    };
                    v
                }
                None if id == 196 => 0,
                None => return h,
            };
            if id == 5 || id == 198 || (strict && id == 197) {
                s_count = s_count.saturating_add(u64::from(low));
            }
            numerator *= u128::from(1000 - (low * weight).min(cap));
        }
        let denominator = 1000u128.pow(6);
        let rounded = if !strict && s_count <= 70 {
            let whole = numerator / denominator;
            let remainder = numerator % denominator;
            (whole
                + u128::from(
                    remainder * 2 > denominator || (remainder * 2 == denominator && whole % 2 == 1),
                )) as u32
        } else {
            let mut p = (numerator as f64) / (denominator as f64);
            if strict {
                if (11..=99).contains(&s_count) {
                    p *= 0.99_f64.powf(((s_count - 10) as f64) * 5.0 / 9.0);
                } else if (100..=300).contains(&s_count) {
                    p *= 0.99_f64.powf(s_count as f64 / 2.0);
                } else if s_count > 300 {
                    p = p.min(9.0);
                }
            } else if (71..=99).contains(&s_count) {
                p *= 0.99_f64.powf((s_count - 70) as f64 / 3.0);
            } else if (100..=1200).contains(&s_count) {
                p *= 0.99_f64.powf(s_count as f64 / 10.0);
            } else if s_count > 1200 {
                p = p.min(9.0);
            }
            p.clamp(0.0, 100.0).round_ties_even() as u32
        };
        h.percent = Some(rounded);
        h.status = if rounded < 100 { "warning" } else { "ok" }.into();
        h.explanation = if strict {
            "Sıkı mod: 05, 07, 0A, C4, C5 ve C6 alanlarına yüksek ağırlık ve iç sayaç kuyruk cezası uygulandı.".into()
        } else {
            "05, 07, 0A, C4, C5 ve C6 alanlarının genel ceza çarpımı. Model istisnaları ve ek tavanlar tamamlanmadığından çekirdek tahminidir.".into()
        };
    } else if s.pointer("/device/protocol").and_then(Value::as_str) == Some("ATA")
        && s["rotation_rate"] == 0
    {
        if s.pointer("/smart_status/passed") != Some(&json!(true)) {
            return h;
        }
        let Some(rows) = s
            .pointer("/ata_smart_attributes/table")
            .and_then(Value::as_array)
        else {
            return h;
        };
        if rows.iter().any(|r| !r.is_object()) {
            return h;
        }
        if rows.iter().any(|r| r["when_failed"] == "now") {
            h.status = "critical".into();
            return h;
        }
        if let Some((attr_id, attr_name, base)) = sata_ssd_wear_indicator(rows) {
            let has_err = [5u64, 184, 187, 197, 198].iter().any(|id| {
                find_unique_attr(rows, *id)
                    .and_then(|r| unsigned(&r["raw"]["value"]))
                    .is_some_and(|v| v != "0")
            });
            let mut percent = base;
            if strict {
                let mut p = f64::from(base);
                for (id, w, cap) in [
                    (5u64, 6u32, 72u32),
                    (187, 4, 50),
                    (197, 4, 52),
                    (198, 6, 72),
                ] {
                    if let Some(low) = find_unique_attr(rows, id).and_then(low16_raw) {
                        if low > 0 {
                            let penalty = f64::from((low * w).min(cap));
                            p *= (100.0 - penalty) / 100.0;
                        }
                    }
                }
                percent = p.clamp(0.0, 100.0).round_ties_even() as u32;
            }
            h.method = Some(
                if strict {
                    "sata-ssd-strict-wear"
                } else {
                    "sata-ssd-wear-indicator"
                }
                .into(),
            );
            h.percent = Some(percent);
            h.status = if has_err || (strict && percent < base) {
                "warning"
            } else {
                "ok"
            }
            .into();
            h.explanation = format!(
                "SATA SSD üretici aşınma niteliği #{attr_id} ({attr_name}) üzerinden kalan dayanım %{percent}{} olarak hesaplandı.",
                if strict { " (sıkı hata cezası dahil)" } else { "" }
            );
        }
    }
    if h.percent == Some(0) || (exit > 0 && h.percent.is_some()) {
        h.status = "warning".into();
    }
    h
}
