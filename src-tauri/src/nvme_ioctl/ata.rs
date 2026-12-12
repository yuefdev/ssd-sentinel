use super::nvme::{has_valid_dev_prefix, le_u16, le_u32, le_u64};
use super::types::{AtaIdentifyInfo, AtaSmartAttribute, AtaSmartData, LinuxDiskMeta};
use serde_json::{json, Value};
use std::collections::HashMap;

/// Validates an ATA-8 512-byte SMART Data or Thresholds sector checksum (sum mod 256 == 0).
pub fn verify_ata_smart_checksum(buf: &[u8]) -> bool {
    let Some(page) = buf.get(..512) else {
        return false;
    };
    page.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

pub fn ata_attribute_name(id: u8) -> &'static str {
    match id {
        1 => "Raw_Read_Error_Rate",
        2 => "Throughput_Performance",
        3 => "Spin_Up_Time",
        4 => "Start_Stop_Count",
        5 => "Reallocated_Sector_Ct",
        7 => "Seek_Error_Rate",
        8 => "Seek_Time_Performance",
        9 => "Power_On_Hours",
        10 => "Spin_Retry_Count",
        12 => "Power_Cycle_Count",
        169 => "Remaining_Lifetime_Perc",
        173 => "Wear_Leveling_Count",
        177 => "Wear_Leveling_Count",
        184 => "End-to-End_Error",
        187 => "Reported_Uncorrect",
        188 => "Command_Time_Out",
        190 => "Airflow_Temperature_Cel",
        191 => "G-Sense_Error_Rate",
        192 => "Power-Off_Retract_Count",
        193 => "Load_Cycle_Count",
        194 => "Temperature_Celsius",
        196 => "Reallocated_Event_Count",
        197 => "Current_Pending_Sector",
        198 => "Offline_Uncorrectable",
        199 => "UDMA_CRC_Error_Count",
        202 => "Percent_Lifetime_Remain",
        231 => "SSD_Life_Left",
        233 => "Media_Wearout_Indicator",
        241 => "Total_LBAs_Written",
        242 => "Total_LBAs_Read",
        _ => "Vendor_Specific",
    }
}

/// Parses 512-byte ATA SMART Read Data (`0xB0`/`0xD0`) and optional SMART Read Thresholds
/// (`0xB0`/`0xD1`), enforcing checksum validity on every supplied page.
pub fn parse_ata_smart_data(
    data_512: &[u8],
    thresholds_512: Option<&[u8]>,
) -> Result<AtaSmartData, String> {
    if data_512.len() < 512 {
        return Err(format!(
            "ATA SMART data sector truncated ({} < 512 bytes).",
            data_512.len()
        ));
    }
    if !verify_ata_smart_checksum(data_512) {
        return Err("ATA SMART data sector checksum mismatch.".into());
    }
    if data_512[..362].iter().all(|&b| b == 0) {
        return Err("ATA SMART data sector contains no telemetry.".into());
    }

    let mut thresh_map: HashMap<u8, u8> = HashMap::new();
    if let Some(th) = thresholds_512 {
        if th.len() < 512 {
            return Err(format!(
                "ATA SMART thresholds sector truncated ({} < 512 bytes).",
                th.len()
            ));
        }
        if !verify_ata_smart_checksum(th) {
            return Err("ATA SMART thresholds sector checksum mismatch.".into());
        }
        for i in 0..30 {
            let off = 2 + i * 12;
            let id = th[off];
            if id != 0 {
                thresh_map.insert(id, th[off + 1]);
            }
        }
    }

    let revision = le_u16(data_512, 0).unwrap_or(0);
    let mut attributes = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        let id = data_512[off];
        if id == 0 {
            continue;
        }
        let flags = le_u16(data_512, off + 1).unwrap_or(0);
        let value = data_512[off + 3];
        let worst = data_512[off + 4];
        let raw_bytes = [
            data_512[off + 5],
            data_512[off + 6],
            data_512[off + 7],
            data_512[off + 8],
            data_512[off + 9],
            data_512[off + 10],
        ];
        let raw_u48 = u64::from_le_bytes([
            raw_bytes[0],
            raw_bytes[1],
            raw_bytes[2],
            raw_bytes[3],
            raw_bytes[4],
            raw_bytes[5],
            0,
            0,
        ]);
        let thresh = thresh_map.get(&id).copied().unwrap_or(0);
        let is_prefailure = (flags & 0x01) != 0;
        let when_failed =
            if is_prefailure && thresh > 0 && thresh <= 253 && value > 0 && value <= thresh {
                "now"
            } else {
                ""
            };
        attributes.push(AtaSmartAttribute {
            id,
            name: ata_attribute_name(id),
            flags,
            value,
            worst,
            thresh,
            raw_bytes,
            raw_u48,
            when_failed,
        });
    }

    if attributes.is_empty() {
        return Err("ATA SMART attribute table is empty.".into());
    }

    Ok(AtaSmartData {
        revision,
        attributes,
    })
}

fn decode_ata_swapped_ascii(bytes: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(bytes.len());
    for pair in bytes.as_chunks::<2>().0 {
        let a = pair[1];
        let b = pair[0];
        if (0x20..=0x7e).contains(&a) {
            out.push(a);
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b);
        }
    }
    let s = String::from_utf8(out).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Decodes a 512-byte ATA IDENTIFY DEVICE (`0xEC`) response.
pub fn parse_ata_identify(buf: &[u8]) -> Option<AtaIdentifyInfo> {
    if buf.len() < 512 || buf[..512].iter().all(|&b| b == 0) {
        return None;
    }
    let serial = decode_ata_swapped_ascii(&buf[20..40]);
    let firmware = decode_ata_swapped_ascii(&buf[46..54]);
    let model = decode_ata_swapped_ascii(&buf[54..94]);
    let w82 = le_u16(buf, 164).unwrap_or(0);
    let w83 = le_u16(buf, 166).unwrap_or(0);
    let w85 = le_u16(buf, 170).unwrap_or(0);
    let w169 = le_u16(buf, 338).unwrap_or(0);
    let w217 = le_u16(buf, 434).unwrap_or(0);

    let lba48_supported = (w83 & (1 << 10)) != 0;
    let max_lba = if lba48_supported {
        le_u64(buf, 200).map(|v| v & 0x0000_FFFF_FFFF_FFFF)
    } else {
        le_u32(buf, 120).map(u64::from)
    };
    let w106 = le_u16(buf, 212).unwrap_or(0);
    let logical_sector_bytes =
        if (w106 & (1 << 14)) != 0 && (w106 & (1 << 15)) == 0 && (w106 & (1 << 12)) != 0 {
            le_u32(buf, 234)
                .map(|words| u64::from(words).saturating_mul(2))
                .filter(|&b| (512..=65_536).contains(&b) && b.is_power_of_two())
                .unwrap_or(512)
        } else {
            512
        };
    let user_capacity_bytes = max_lba
        .filter(|&s| s > 0)
        .and_then(|s| s.checked_mul(logical_sector_bytes));

    let rotation_rate = match w217 {
        1 => Some(0),
        0x0401..=0xFFFE => Some(u64::from(w217)),
        _ => None,
    };

    let w108 = le_u16(buf, 216).unwrap_or(0);
    let wwn_hex = if (w108 >> 12) == 0b0101 {
        let w109 = le_u16(buf, 218).unwrap_or(0);
        let w110 = le_u16(buf, 220).unwrap_or(0);
        let w111 = le_u16(buf, 222).unwrap_or(0);
        Some(format!("{w108:04x}{w109:04x}{w110:04x}{w111:04x}"))
    } else {
        None
    };

    Some(AtaIdentifyInfo {
        model,
        serial,
        firmware,
        smart_supported: (w82 & 1) != 0,
        smart_enabled: (w85 & 1) != 0,
        trim_supported: (w169 & 1) != 0,
        rotation_rate,
        user_capacity_bytes,
        wwn_hex,
    })
}

/// Decodes an ATA Status Return descriptor (`0x09`) inside SCSI Descriptor Format Sense Data
/// (`0x72` / `0x73`) returned from `SMART RETURN STATUS` (`0xB0`/`0xDA`).
pub fn parse_ata_return_status_sense(sense: &[u8]) -> Option<bool> {
    if sense.len() < 8 {
        return None;
    }
    let response_code = sense[0] & 0x7f;
    if response_code != 0x72 && response_code != 0x73 {
        return None;
    }
    let add_len = usize::from(sense[7]);
    let limit = (8 + add_len).min(sense.len());
    let mut off = 8usize;
    while off + 2 <= limit {
        let desc_code = sense[off];
        let desc_add_len = usize::from(sense[off + 1]);
        let desc_total = 2 + desc_add_len;
        if off + desc_total > limit {
            break;
        }
        if desc_code == 0x09 && desc_total >= 14 {
            let lba_mid = sense[off + 9];
            let lba_high = sense[off + 11];
            if lba_mid == 0x4F && lba_high == 0xC2 {
                return Some(true);
            }
            if lba_mid == 0xF4 && lba_high == 0x2C {
                return Some(false);
            }
            return None;
        }
        if desc_total == 0 {
            break;
        }
        off += desc_total;
    }
    None
}

/// Strictly validates `/dev/sd<letters>` whole-disk ATA/SCSI block device paths.
pub fn validate_ata_block_device_path(dev: &str) -> bool {
    let Some(name) = has_valid_dev_prefix(dev) else {
        return false;
    };
    let Some(letters) = name.strip_prefix("sd") else {
        return false;
    };
    (1..=4).contains(&letters.len()) && letters.bytes().all(|b| b.is_ascii_lowercase())
}

/// Converts parsed `AtaSmartData` + optional `AtaIdentifyInfo` and kernel inventory metadata
/// into the canonical `smartctl -j` JSON schema consumed by `model::normalise_with_mode`.
pub fn build_ata_smart_snapshot(
    device_name: &str,
    data: &AtaSmartData,
    identify: Option<&AtaIdentifyInfo>,
    return_status_passed: Option<bool>,
    meta: &LinuxDiskMeta,
    now_unix: i64,
) -> Value {
    let model = identify
        .and_then(|id| id.model.as_deref())
        .or(meta.model.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ATA Block Device");
    let serial = identify
        .and_then(|id| id.serial.as_deref())
        .or(meta.serial.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let firmware = identify
        .and_then(|id| id.firmware.as_deref())
        .or(meta.firmware.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rotation_rate = identify
        .and_then(|id| id.rotation_rate)
        .or(match meta.rotational {
            Some(0) => Some(0),
            Some(1) => Some(7200),
            _ => None,
        });
    let capacity_bytes = identify
        .and_then(|id| id.user_capacity_bytes)
        .or(meta.disk_bytes);

    let mut temp_c: Option<i64> = None;
    let mut poh_hours: Option<u64> = None;
    let mut cycles: Option<u64> = None;
    let mut table = Vec::with_capacity(data.attributes.len());

    for attr in &data.attributes {
        if matches!(attr.id, 190 | 194) {
            let candidate = attr.raw_bytes[0];
            if (1..=125).contains(&candidate) && (attr.id == 194 || temp_c.is_none()) {
                temp_c = Some(i64::from(candidate));
            }
        }
        if attr.id == 9 {
            let hours = if attr.raw_u48 > 1_000_000 {
                u64::from(u32::from_le_bytes([
                    attr.raw_bytes[0],
                    attr.raw_bytes[1],
                    attr.raw_bytes[2],
                    attr.raw_bytes[3],
                ]))
            } else {
                attr.raw_u48
            };
            poh_hours = Some(hours);
        }
        if attr.id == 12 {
            cycles = Some(attr.raw_u48);
        }

        let (raw_value_json, raw_string) = if matches!(attr.id, 190 | 194)
            && (1..=125).contains(&attr.raw_bytes[0])
            && attr.raw_u48 > 255
        {
            (u64::from(attr.raw_bytes[0]), attr.raw_bytes[0].to_string())
        } else {
            (attr.raw_u48, attr.raw_u48.to_string())
        };

        table.push(json!({
            "id": attr.id,
            "name": attr.name,
            "value": attr.value,
            "worst": attr.worst,
            "thresh": attr.thresh,
            "flags": {
                "value": attr.flags,
                "prefailure": (attr.flags & 0x01) != 0
            },
            "when_failed": attr.when_failed,
            "raw": {
                "value": raw_value_json,
                "string": raw_string
            }
        }));
    }

    let threshold_failed = data.attributes.iter().any(|a| a.when_failed == "now");
    let passed = return_status_passed.unwrap_or(!threshold_failed) && !threshold_failed;

    let mut out = json!({
        "json_format_version": [1, 0],
        "smartctl": {
            "exit_status": 0,
            "native_ioctl": true,
            "provider": "linux_sg_ata_ioctl"
        },
        "local_time": { "time_t": now_unix },
        "device": {
            "name": device_name,
            "info_name": device_name,
            "type": "sat",
            "protocol": "ATA"
        },
        "model_name": model,
        "smart_support": {
            "available": identify.is_none_or(|id| id.smart_supported),
            "enabled": identify.is_none_or(|id| id.smart_enabled)
        },
        "smart_status": { "passed": passed },
        "ata_smart_data": {
            "revision": data.revision
        },
        "ata_smart_attributes": {
            "revision": data.revision,
            "table": table
        }
    });
    if let Some(sn) = serial {
        out["serial_number"] = json!(sn);
    }
    if let Some(fw) = firmware {
        out["firmware_version"] = json!(fw);
    }
    if let Some(rr) = rotation_rate {
        out["rotation_rate"] = json!(rr);
    }
    if let Some(bytes) = capacity_bytes.filter(|&b| b > 0) {
        out["user_capacity"] = json!({ "bytes": bytes });
    }
    if let Some(t) = temp_c {
        out["temperature"] = json!({ "current": t });
    }
    if let Some(h) = poh_hours {
        out["power_on_time"] = json!({ "hours": h });
    }
    if let Some(c) = cycles {
        out["power_cycle_count"] = json!(c);
    }
    if let Some(id) = identify {
        out["trim"] = json!({ "supported": id.trim_supported });
        if let Some(wwn) = &id.wwn_hex {
            out["wwn_hex"] = json!(wwn);
            out["wwn"] = json!(wwn);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_ata_smart_checksum_validates_sum_mod_256_and_length() {
        assert!(!verify_ata_smart_checksum(&[0u8; 511]));
        let mut page = [0u8; 512];
        page[0] = 16;
        page[511] = 240;
        assert!(verify_ata_smart_checksum(&page));
        page[511] = 241;
        assert!(!verify_ata_smart_checksum(&page));
    }

    #[test]
    fn parse_ata_identify_decodes_swapped_strings_and_trim_flag() {
        assert!(parse_ata_identify(&[0u8; 512]).is_none());
        let mut id = vec![0u8; 512];
        // Byte-swapped model "SSD1" -> b"SS1D" on the wire
        id[54..58].copy_from_slice(b"SS1D");
        id[164..166].copy_from_slice(&1u16.to_le_bytes()); // w82 SMART supported
        id[338..340].copy_from_slice(&1u16.to_le_bytes()); // w169 TRIM supported
        id[434..436].copy_from_slice(&1u16.to_le_bytes()); // w217 non-rotating SSD
        let info = parse_ata_identify(&id).expect("identify should parse");
        assert_eq!(info.model.as_deref(), Some("SSD1"));
        assert!(info.smart_supported);
        assert!(info.trim_supported);
        assert_eq!(info.rotation_rate, Some(0));
    }

    #[test]
    fn parse_ata_return_status_sense_recognizes_passing_and_threshold_exceeded() {
        let mut pass_sense = vec![0u8; 22];
        pass_sense[0] = 0x72;
        pass_sense[7] = 14;
        pass_sense[8] = 0x09;
        pass_sense[9] = 12;
        pass_sense[8 + 9] = 0x4F;
        pass_sense[8 + 11] = 0xC2;
        assert_eq!(parse_ata_return_status_sense(&pass_sense), Some(true));

        let mut fail_sense = pass_sense;
        fail_sense[8 + 9] = 0xF4;
        fail_sense[8 + 11] = 0x2C;
        assert_eq!(parse_ata_return_status_sense(&fail_sense), Some(false));
        assert_eq!(parse_ata_return_status_sense(b"short"), None);
    }

    #[test]
    fn validate_ata_block_device_path_accepts_whole_sd_only() {
        assert!(validate_ata_block_device_path("/dev/sda"));
        assert!(validate_ata_block_device_path("/dev/sdaa"));
        assert!(!validate_ata_block_device_path("/dev/sda1"));
        assert!(!validate_ata_block_device_path("/dev/nvme0n1"));
    }
}
