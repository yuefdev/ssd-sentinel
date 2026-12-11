#[cfg(windows)]
use crate::process;
use crate::{
    core::{lock, Core, JobRequest},
    model::Disk,
    platform,
};
use serde_json::{json, Value};
use std::path::Path;
#[cfg(windows)]
use std::time::Duration;

use super::{cancelled, phase_bi};

/// Safety gate before running HDD `defrag /O` inside Autopilot.
/// Never stress a failing mechanical drive with heavy head seeks when SMART reports
/// critical status, pending (#197), uncorrectable (#198), or >= 50 reallocated (#5) sectors.
pub fn autopilot_hdd_defrag_guard(disk: &Disk) -> Option<String> {
    autopilot_hdd_defrag_guard_for_lang(disk, false)
}

pub fn autopilot_hdd_defrag_guard_for_lang(disk: &Disk, en: bool) -> Option<String> {
    let snap = crate::surface_heal::SmartSnapshot::from_disk(disk);
    let mut reasons = Vec::new();
    if disk.health.status == "critical" {
        reasons.push(
            crate::i18n::pick(
                en,
                "disk sağlık durumu kritik",
                "drive health status is critical",
            )
            .to_owned(),
        );
    }
    if snap.pending_197 > 0 {
        reasons.push(if en {
            format!("{} pending sectors (#197)", snap.pending_197)
        } else {
            format!("{} bekleyen sektör (#197)", snap.pending_197)
        });
    }
    if snap.uncorrectable_198 > 0 {
        reasons.push(if en {
            format!("{} uncorrectable sectors (#198)", snap.uncorrectable_198)
        } else {
            format!("{} düzeltilemeyen sektör (#198)", snap.uncorrectable_198)
        });
    }
    if snap.reallocated_5 >= 50 {
        reasons.push(if en {
            format!("{} reallocated sectors (#5)", snap.reallocated_5)
        } else {
            format!("{} yeniden eşlenen sektör (#5)", snap.reallocated_5)
        });
    }
    if reasons.is_empty() {
        return None;
    }
    Some(if en {
        format!(
            "Safety warning: HDD defragmentation (defrag /O) was skipped ({}). To avoid stressing a failing drive, run a Full Surface Scan and Pinpoint Repair first, then back up your important data.",
            reasons.join(", ")
        )
    } else {
        format!(
            "Güvenlik uyarısı: HDD birleştirme (defrag /O) atlandı ({}). Arızalı diski zorlamamak için önce Tam Yüzey Taraması ve Nokta Atışı Onarım çalıştırın, ardından önemli verilerinizi yedekleyin.",
            reasons.join(", ")
        )
    })
}

/// Read-only advisory steps appended by Autopilot on SSDs when large hibernation
/// files (> 4 GiB) or low over-provisioning (< 5%) are detected. Never mutates silently.
pub fn autopilot_ssd_advisories(disk: &Disk, windows: &Value) -> Vec<String> {
    autopilot_ssd_advisories_for_lang(disk, windows, false)
}

pub fn autopilot_ssd_advisories_for_lang(disk: &Disk, windows: &Value, en: bool) -> Vec<String> {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    let mut notes = Vec::new();
    if let Some(hiber_bytes) = windows["system_tuning"]["hiberfil_bytes"]
        .as_u64()
        .filter(|b| *b > FOUR_GIB)
    {
        let gib = hiber_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        notes.push(if en {
            format!(
                "Tip: The hibernation file (hiberfil.sys) uses {gib:.1} GiB. If you do not use hibernation, you can turn it off under Optimize → Manual tuning to gain free space and write endurance on the SSD."
            )
        } else {
            format!(
                "Öneri: Hazırda bekletme dosyası (hiberfil.sys) {gib:.1} GiB yer kaplıyor. Hazırda bekletmeyi kullanmıyorsanız Hızlandır → Elle Ayarla bölümünden kapatarak SSD'de boş alan ve yazma dayanımı kazanabilirsiniz."
            )
        });
    }
    if let Some(op_pct) = disk.optimization["over_provisioning_percent"]
        .as_f64()
        .filter(|p| p.is_finite() && *p < 5.0)
    {
        notes.push(if en {
            format!(
                "Tip: SSD unallocated reserve (Over-Provisioning) is {op_pct:.1}% (below 5%). For long-term write speed and NAND endurance, consider reserving 7–10% Over-Provisioning under Optimize → Manual tuning."
            )
        } else {
            format!(
                "Öneri: SSD ayrılmamış koruma alanı (Over-Provisioning) %{op_pct:.1} düzeyinde (%5'in altında). Uzun vadeli yazma hızı ve NAND ömrü için Hızlandır → Elle Ayarla altından %7–%10 Over-Provisioning ayırmayı değerlendirebilirsiniz."
            )
        });
    }
    notes
}

pub(super) fn run_autopilot(
    core: &Core,
    request: &JobRequest,
    disk: &Disk,
    root: &Path,
) -> Result<(), String> {
    let en = core.is_en();
    if !platform::is_admin() {
        return Err(core
            .t(
                "Tek Tıkla Otopilot için Yönetici erişimi gereklidir.",
                "One-click Autopilot requires administrator access.",
            )
            .into());
    }
    let _ = root;
    let is_hdd = disk.kind == "HDD";
    let mut steps = Vec::new();
    lock(&core.job)["total"] = json!(4);

    if is_hdd {
        phase_bi(
            core,
            "1/4 · Donanım yazma önbelleği ve APM kafa park kontrolü uygulanıyor",
            "1/4 · Applying hardware write cache and APM head-parking control",
        );
        if disk.optimization["write_cache"]["changeable"] == true
            && disk.optimization["write_cache"]["enabled"] != true
        {
            if let Ok(res) = crate::optimize::execute_unlocked(
                core,
                &crate::optimize::OptimizeRequest {
                    action: "write_cache".into(),
                    target: disk.id.clone(),
                    value: "enable".into(),
                    confirmation: format!("optimize:write_cache:{}", disk.id),
                },
            ) {
                steps.push(
                    res["message"]
                        .as_str()
                        .unwrap_or(core.t("Yazma önbelleği açıldı.", "Write cache enabled."))
                        .to_owned(),
                );
            }
        } else {
            steps.push(
                core.t(
                    "Donanım yazma önbelleği zaten optimum durumda.",
                    "Hardware write cache is already optimal.",
                )
                .into(),
            );
        }
        if crate::optimize::execute_unlocked(
            core,
            &crate::optimize::OptimizeRequest {
                action: "hdd_apm".into(),
                target: disk.id.clone(),
                value: "254".into(),
                confirmation: format!("optimize:hdd_apm:{}", disk.id),
            },
        )
        .is_ok()
        {
            steps.push(
                core.t(
                    "HDD APM seviyesi 254 (gereksiz kafa park azaltıldı) ayarlandı.",
                    "HDD APM level set to 254 (unnecessary head parking reduced).",
                )
                .into(),
            );
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(1);
            j["progress"] = json!(25);
        }
        cancelled(core)?;

        phase_bi(
            core,
            if cfg!(target_os = "linux") {
                "2/4 · Salt-okunur dosya sistemi bütünlüğü denetleniyor"
            } else {
                "2/4 · Çevrimiçi dosya sistemi bütünlüğü denetleniyor (chkdsk /scan)"
            },
            if cfg!(target_os = "linux") {
                "2/4 · Checking read-only file system integrity"
            } else {
                "2/4 · Checking online file system integrity (chkdsk /scan)"
            },
        );
        #[cfg(target_os = "linux")]
        if let Some(vol) = disk.volumes.iter().find(|v| v["letter"] == request.letter) {
            let dev = vol["device"].as_str().unwrap_or("");
            let fs = vol["filesystem"].as_str().unwrap_or("");
            if !dev.is_empty() {
                if let Ok(res) =
                    crate::linux_priv::call(crate::linux_priv::HelperOp::FsCheckReadOnly {
                        device: dev.into(),
                        fstype: fs.into(),
                    })
                {
                    steps.push(format!(
                        "{}: {fs} salt-okunur kontrol ({}).",
                        request.letter,
                        res["status"].as_str().unwrap_or("ok")
                    ));
                }
            }
        }
        #[cfg(windows)]
        if disk
            .volumes
            .iter()
            .any(|v| v["letter"] == request.letter && v["filesystem"] == "NTFS")
        {
            let chk = process::run(
                &platform::system_executable("chkdsk.exe"),
                &[format!("{}:", request.letter), "/scan".into()],
                Duration::from_secs(600),
                &core.job_cancel,
            )?;
            steps.push(if en {
                format!(
                    "{}: NTFS online integrity scan completed (code {}).",
                    request.letter, chk.code
                )
            } else {
                format!(
                    "{}: NTFS çevrimiçi bütünlük taraması tamamlandı (kod {}).",
                    request.letter, chk.code
                )
            });
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(2);
            j["progress"] = json!(50);
        }
        cancelled(core)?;

        if let Some(warning) = autopilot_hdd_defrag_guard_for_lang(disk, en) {
            phase_bi(
                core,
                "3/4 · Güvenlik kontrolü: sağlık uyarısı nedeniyle HDD birleştirme atlandı",
                "3/4 · Safety check: HDD defragmentation skipped because of a health warning",
            );
            steps.push(warning);
        } else {
            phase_bi(
                core,
                "3/4 · HDD akıllı dosya & boş alan hızlandırması çalışıyor",
                "3/4 · Running HDD smart file & free-space optimization",
            );
            #[cfg(target_os = "linux")]
            {
                let fs = disk
                    .volumes
                    .iter()
                    .find(|v| v["letter"] == request.letter)
                    .and_then(|v| v["filesystem"].as_str())
                    .unwrap_or("")
                    .to_owned();
                match crate::linux_priv::call(crate::linux_priv::HelperOp::FsDefrag {
                    path: request.letter.clone(),
                    fstype: fs,
                }) {
                    Ok(_) => steps.push(format!("{} birleştirme uygulandı.", request.letter)),
                    Err(e) => steps.push(format!("{} birleştirme atlandı: {e}", request.letter)),
                }
            }
            #[cfg(windows)]
            {
                let defrag_out = process::run(
                    &platform::system_executable("defrag.exe"),
                    &[format!("{}:", request.letter), "/O".into(), "/V".into()],
                    Duration::from_secs(1800),
                    &core.job_cancel,
                )?;
                if defrag_out.code != 0 {
                    return Err(if en {
                        format!("defrag /O returned error code: {}", defrag_out.code)
                    } else {
                        format!("defrag /O hata kodu döndürdü: {}", defrag_out.code)
                    });
                }
                steps.push(if en {
                    format!(
                        "{}: volume arranged onto the fastest tracks with defrag /O.",
                        request.letter
                    )
                } else {
                    format!(
                        "{}: bölümü defrag /O ile en hızlı izlere düzenlendi.",
                        request.letter
                    )
                });
            }
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(3);
            j["progress"] = json!(85);
        }
    } else {
        phase_bi(
            core,
            "1/4 · Windows TRIM (DisableDeleteNotify) doğrulanıyor",
            "1/4 · Verifying Windows TRIM (DisableDeleteNotify)",
        );
        if lock(&core.data)["windows"]["trim_enabled"] != true {
            if let Ok(res) = crate::optimize::execute_unlocked(
                core,
                &crate::optimize::OptimizeRequest {
                    action: "ntfs_trim".into(),
                    target: "system".into(),
                    value: "enable".into(),
                    confirmation: "optimize:ntfs_trim:system".into(),
                },
            ) {
                steps.push(
                    res["message"]
                        .as_str()
                        .unwrap_or(core.t("TRIM etkinleştirildi.", "TRIM enabled."))
                        .to_owned(),
                );
            }
        } else {
            steps.push(
                core.t(
                    "Windows TRIM zaten etkin.",
                    "Windows TRIM is already enabled.",
                )
                .into(),
            );
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(1);
            j["progress"] = json!(25);
        }
        cancelled(core)?;

        phase_bi(
            core,
            "2/4 · PCIe ASPM düşük gecikme güç ayarı uygulanıyor",
            "2/4 · Applying low-latency PCIe ASPM power setting",
        );
        if lock(&core.data)["windows"]["system_tuning"]["pcie_aspm"] != 0 {
            if let Ok(res) = crate::optimize::execute_unlocked(
                core,
                &crate::optimize::OptimizeRequest {
                    action: "pcie_aspm".into(),
                    target: "system".into(),
                    value: "off".into(),
                    confirmation: "optimize:pcie_aspm:system".into(),
                },
            ) {
                steps.push(
                    res["message"]
                        .as_str()
                        .unwrap_or(core.t(
                            "PCIe ASPM tam performans moduna alındı.",
                            "PCIe ASPM switched to full performance mode.",
                        ))
                        .to_owned(),
                );
            }
        } else {
            steps.push(
                core.t(
                    "PCIe ASPM zaten düşük gecikme modunda.",
                    "PCIe ASPM is already in low-latency mode.",
                )
                .into(),
            );
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(2);
            j["progress"] = json!(50);
        }
        cancelled(core)?;

        phase_bi(
            core,
            "3/4 · Yazma önbelleği ve SSD ReTrim uygulanıyor",
            "3/4 · Applying write cache and SSD ReTrim",
        );
        if disk.optimization["write_cache"]["changeable"] == true
            && disk.optimization["write_cache"]["enabled"] != true
        {
            if let Ok(res) = crate::optimize::execute_unlocked(
                core,
                &crate::optimize::OptimizeRequest {
                    action: "write_cache".into(),
                    target: disk.id.clone(),
                    value: "enable".into(),
                    confirmation: format!("optimize:write_cache:{}", disk.id),
                },
            ) {
                steps.push(
                    res["message"]
                        .as_str()
                        .unwrap_or(core.t("Yazma önbelleği açıldı.", "Write cache enabled."))
                        .to_owned(),
                );
            }
        }
        #[cfg(target_os = "linux")]
        {
            match crate::platform_linux::fstrim_volume(&request.letter) {
                Ok(_) => steps.push(if en {
                    format!("{} SSD TRIM (FITRIM/fstrim) completed.", request.letter)
                } else {
                    format!("{} SSD TRIM (FITRIM/fstrim) tamamlandı.", request.letter)
                }),
                Err(_) => steps.push(
                    core.t(
                        "SSD TRIM adımı sistem tarafından atlandı.",
                        "The SSD TRIM step was skipped by the system.",
                    )
                    .into(),
                ),
            }
        }
        #[cfg(windows)]
        {
            let retrim_out = process::run(
                &platform::system_executable("defrag.exe"),
                &[format!("{}:", request.letter), "/L".into(), "/V".into()],
                Duration::from_secs(600),
                &core.job_cancel,
            );
            match retrim_out {
                Ok(out) if out.code == 0 => {
                    steps.push(if en {
                        format!("{}: SSD ReTrim (/L) completed.", request.letter)
                    } else {
                        format!("{}: SSD ReTrim (/L) tamamlandı.", request.letter)
                    });
                }
                _ => steps.push(
                    core.t(
                        "SSD ReTrim adımı sistem tarafından atlandı.",
                        "The SSD ReTrim step was skipped by the system.",
                    )
                    .into(),
                ),
            }
        }
        {
            let data = lock(&core.data);
            steps.extend(autopilot_ssd_advisories_for_lang(
                disk,
                &data["windows"],
                en,
            ));
        }
        {
            let mut j = lock(&core.job);
            j["completed"] = json!(3);
            j["progress"] = json!(85);
        }
    }

    phase_bi(
        core,
        "4/4 · Otopilot özeti hazırlanıyor",
        "4/4 · Preparing the autopilot summary",
    );
    let mut j = lock(&core.job);
    j["completed"] = json!(4);
    j["progress"] = json!(100);
    j["repair_summary"] = json!({
        "mode": "autopilot",
        "disk_type": disk.kind,
        "steps": steps,
        "scope": if en {
            "One-click Autopilot: every step is applied with a SQLite rollback record."
        } else {
            "Tek Tıkla Otopilot: Tüm adımlar SQLite rollback kaydıyla uygulanır."
        }
    });
    Ok(())
}
