use super::{lock, Core};
use crate::{model::Disk, platform};
use chrono::Utc;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

impl Core {
    pub fn list_tier_moves(&self) -> Result<Value, String> {
        lock(&self.store).list_tier_moves()
    }

    pub(super) fn volume_matches(v_letter: &str, expected: &str) -> bool {
        if expected.starts_with('/') {
            v_letter == expected
        } else {
            v_letter.eq_ignore_ascii_case(expected)
        }
    }

    pub(super) fn resolve_source_volume(disk: &Disk, source_path: &str) -> Option<String> {
        let trimmed = source_path.trim();
        let trimmed = trimmed.strip_prefix("\\\\?\\").unwrap_or(trimmed);
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return Some((bytes[0] as char).to_ascii_uppercase().to_string());
        }
        if trimmed.starts_with('/') {
            let best = disk
                .volumes
                .iter()
                .filter_map(|v| v["letter"].as_str())
                .filter(|mp| {
                    *mp == "/"
                        || trimmed == *mp
                        || trimmed
                            .strip_prefix(mp)
                            .is_some_and(|rest| rest.starts_with('/'))
                })
                .max_by_key(|mp| mp.len());
            if let Some(mp) = best {
                return Some(mp.to_owned());
            }
            return crate::dev_workspace::drive_letter(trimmed);
        }
        None
    }

    pub fn analyze_storage_tiering(&self, disk_id: &str, letter: &str) -> Result<Value, String> {
        let clean_letter = platform::normalize_volume_id(letter);
        let disks = self.disks()?;
        let selected = disks
            .iter()
            .find(|d| d.id == disk_id)
            .ok_or(self.t("Disk bulunamadı.", "Drive not found."))?;
        let active_moves = lock(&self.store)
            .list_tier_moves()?
            .as_array()
            .cloned()
            .unwrap_or_default();
        if self.config.snapshot_dir.is_some() || lock(&self.data)["source"] == "replay" {
            let replay_letter = if platform::is_valid_volume_id(&clean_letter) {
                clean_letter.as_str()
            } else {
                ""
            };
            return Ok(crate::tiering::analyze_volume_replay(
                &disks,
                selected,
                replay_letter,
                &active_moves,
            ));
        }
        if !platform::is_valid_volume_id(&clean_letter) {
            return Err(self
                .t(
                    "Geçersiz bölüm/bağlama noktası.",
                    "Invalid volume identifier.",
                )
                .into());
        }
        if !selected.volumes.iter().any(|v| {
            v["letter"]
                .as_str()
                .is_some_and(|l| Self::volume_matches(l, &clean_letter))
        }) {
            return Err(self
                .t(
                    "Seçilen bölüm bu diske ait değil.",
                    "The selected volume does not belong to this drive.",
                )
                .into());
        }
        crate::tiering::analyze_volume(&disks, selected, &clean_letter, &active_moves)
    }

    pub fn relocate_tier_item(
        &self,
        disk_id: &str,
        source_path: &str,
        target_letter: &str,
        direction: &str,
        confirmation: &str,
    ) -> Result<Value, String> {
        let clean_target = platform::normalize_volume_id(target_letter);
        if !platform::is_valid_volume_id(&clean_target) {
            return Err(self
                .t(
                    "Geçersiz hedef bölüm/bağlama noktası.",
                    "Invalid target volume identifier.",
                )
                .into());
        }
        if !matches!(direction, "to_hdd" | "to_ssd" | "to_archive") {
            return Err(self
                .t(
                    "Geçersiz katmanlama yönü (to_hdd, to_ssd veya to_archive olmalı).",
                    "Invalid tiering direction (must be to_hdd, to_ssd, or to_archive).",
                )
                .into());
        }
        let expected = format!("tier_relocate:{disk_id}:{clean_target}");
        if confirmation != expected {
            return Err(self
                .t(
                    "Katmanlama taşıması için açık onay gerekli.",
                    "Explicit confirmation is required for tier relocation.",
                )
                .into());
        }
        let disk = self.live_disk(disk_id)?;
        self.require_write_unlocked("tier_relocate")?;
        #[cfg(windows)]
        if !platform::is_admin() {
            return Err(
                self.t("Katmanlama taşıması ve NTFS Junction oluşturma için Yönetici yetkisi gereklidir.", "Administrator rights are required for tier relocation and NTFS Junction creation.")
                    .into(),
            );
        }
        let src_letter = Self::resolve_source_volume(&disk, source_path).ok_or_else(|| {
            self.t(
                "Geçersiz kaynak dosya/klasör yolu.",
                "Invalid source file/folder path.",
            )
            .to_owned()
        })?;
        if !disk.volumes.iter().any(|v| {
            v["letter"]
                .as_str()
                .is_some_and(|l| Self::volume_matches(l, &src_letter))
        }) {
            return Err(self
                .t(
                    "Kaynak yol seçilen diske ait değil.",
                    "The source path does not belong to the selected drive.",
                )
                .into());
        }
        let all_disks = self.disks()?;
        let target_disk = all_disks
            .iter()
            .find(|d| {
                d.id != disk.id
                    && d.volumes.iter().any(|v| {
                        v["letter"]
                            .as_str()
                            .is_some_and(|l| Self::volume_matches(l, &clean_target))
                    })
            })
            .ok_or(self.t(
                "Hedef bölüm başka bir canlı diskte doğrulanamadı.",
                "The target volume could not be verified on another live drive.",
            ))?;
        if direction == "to_hdd" && target_disk.kind != "HDD" {
            return Err(self
                .t(
                    "Soğuk veri taşıma hedefi bir HDD bölümü olmalıdır.",
                    "The cold-data target must be an HDD volume.",
                )
                .into());
        }
        if direction == "to_ssd" && !crate::tiering::is_ssd_disk(target_disk) {
            return Err(self
                .t(
                    "Sıcak veri terfi hedefi bir SSD bölümü olmalıdır.",
                    "The hot-data promotion target must be an SSD volume.",
                )
                .into());
        }
        if direction == "to_archive"
            && target_disk.kind != "HDD"
            && !crate::tiering::is_ssd_disk(target_disk)
        {
            return Err(self
                .t(
                    "Arşiv hedefi geçerli bir HDD veya SSD bölümü olmalıdır.",
                    "The archive target must be a valid HDD or SSD volume.",
                )
                .into());
        }
        let job_id = uuid::Uuid::new_v4().simple().to_string();
        let rec = {
            let _permit = self.reserve()?;
            self.job_cancel.store(false, Ordering::SeqCst);
            *lock(&self.job) = json!({
                "id": job_id,
                "kind": "tier_relocate",
                "disk_id": disk.id,
                "model": disk.model,
                "letter": src_letter,
                "options": { "direction": direction, "target_letter": clean_target },
                "status": "running",
                "phase": self.t("Dosyalar kopyalanıyor (SHA-256 doğrulama)", "Copying files (SHA-256 verification)"),
                "progress": 0,
                "completed": 0,
                "total": 100,
                "results": [],
                "blocks": [],
                "summary": {},
                "damaged_files": [],
                "read_bytes": 0,
                "write_bytes": 0,
                "prepared_bytes": 0,
                "started_at": Utc::now().to_rfc3339(),
                "finished_at": null,
                "error": null,
                "cleanup_error": null
            });
            let outcome = (|| -> Result<Value, String> {
                let mut on_progress =
                    |done: u64, total: u64, read_b: u64, write_b: u64, phase: &str| {
                        let pct = ((done.saturating_mul(99)) / total.max(1)).min(99);
                        let mut job = lock(&self.job);
                        job["progress"] = json!(pct);
                        job["completed"] = json!(pct);
                        job["phase"] = json!(phase);
                        job["read_bytes"] = json!(read_b);
                        job["write_bytes"] = json!(write_b);
                    };
                let rec = crate::tiering::relocate_item_with_progress(
                    std::path::Path::new(source_path),
                    &clean_target,
                    direction,
                    &self.job_cancel,
                    &mut on_progress,
                )?;
                lock(&self.store).record_tier_move(&rec)?;
                Ok(rec)
            })();
            match &outcome {
                Ok(rec) => {
                    let mut job = lock(&self.job);
                    job["status"] = json!("completed");
                    job["phase"] = json!(self.t("Tamamlandı", "Completed"));
                    job["progress"] = json!(100);
                    job["completed"] = json!(100);
                    job["cleanup_error"] = rec["cleanup_warning"].clone();
                    job["finished_at"] = json!(Utc::now().to_rfc3339());
                }
                Err(e) => {
                    let cancelled = e == crate::process::CANCELLED;
                    let mut job = lock(&self.job);
                    job["status"] = json!(if cancelled { "cancelled" } else { "failed" });
                    job["phase"] = json!(if cancelled {
                        self.t("İptal edildi", "Cancelled")
                    } else {
                        self.t("Tamamlanamadı", "Failed")
                    });
                    job["error"] = json!(e);
                    job["finished_at"] = json!(Utc::now().to_rfc3339());
                }
            }
            outcome?
        };
        if self.refresh_now().is_err() {
            self.refresh();
        }
        Ok(rec)
    }

    pub fn rollback_tier_move(&self, move_id: &str, confirmation: &str) -> Result<Value, String> {
        if move_id.trim().is_empty() {
            return Err(self
                .t("Taşıma kaydı kimliği eksik.", "Move record ID is missing.")
                .into());
        }
        let expected = format!("tier_rollback:{move_id}");
        if confirmation != expected {
            return Err(self
                .t(
                    "Geri alma işlemi için açık onay gerekli.",
                    "Explicit confirmation is required for rollback.",
                )
                .into());
        }
        {
            let data = lock(&self.data);
            if self.config.snapshot_dir.is_some()
                || data["source"] == "replay"
                || data["stale"] != false
            {
                return Err(
                    self.t("İşlem için güncel canlı disk kimliği gerekli; kayıt modunda kapalıdır.", "A current live drive identity is required for this operation; it is disabled in replay mode.").into(),
                );
            }
        }
        self.require_write_unlocked("tier_rollback")?;
        if !platform::is_admin() {
            return Err(self
                .t(
                    "Taşımayı geri almak için Yönetici yetkisi gereklidir.",
                    "Administrator rights are required to roll back a move.",
                )
                .into());
        }
        let rec = lock(&self.store).get_tier_move(move_id)?.ok_or(self.t(
            "Geri alınacak taşıma kaydı bulunamadı.",
            "The move record to roll back was not found.",
        ))?;
        let job_id = uuid::Uuid::new_v4().simple().to_string();
        let src_letter = rec["source_letter"].as_str().unwrap_or("").to_owned();
        let item_label = std::path::Path::new(
            rec["source_path"]
                .as_str()
                .unwrap_or(self.t("Katmanlama", "Tiering")),
        )
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| self.t("Katmanlama", "Tiering").into());
        let res = {
            let _permit = self.reserve()?;
            self.job_cancel.store(false, Ordering::SeqCst);
            *lock(&self.job) = json!({
                "id": job_id,
                "kind": "tier_rollback",
                "disk_id": "",
                "model": item_label,
                "letter": src_letter,
                "options": { "move_id": move_id },
                "status": "running",
                "phase": self.t("Özgün konuma geri kopyalanıyor (SHA-256 doğrulama)", "Copying back to the original location (SHA-256 verification)"),
                "progress": 0,
                "completed": 0,
                "total": 100,
                "results": [],
                "blocks": [],
                "summary": {},
                "damaged_files": [],
                "read_bytes": 0,
                "write_bytes": 0,
                "prepared_bytes": 0,
                "started_at": Utc::now().to_rfc3339(),
                "finished_at": null,
                "error": null,
                "cleanup_error": null
            });
            let outcome = (|| -> Result<Value, String> {
                let mut on_progress =
                    |done: u64, total: u64, read_b: u64, write_b: u64, phase: &str| {
                        let pct = ((done.saturating_mul(99)) / total.max(1)).min(99);
                        let mut job = lock(&self.job);
                        job["progress"] = json!(pct);
                        job["completed"] = json!(pct);
                        job["phase"] = json!(phase);
                        job["read_bytes"] = json!(read_b);
                        job["write_bytes"] = json!(write_b);
                    };
                let res = crate::tiering::rollback_move_with_progress(
                    &rec,
                    &self.job_cancel,
                    &mut on_progress,
                )?;
                lock(&self.store).delete_tier_move(move_id)?;
                Ok(res)
            })();
            match &outcome {
                Ok(res) => {
                    let mut job = lock(&self.job);
                    job["status"] = json!("completed");
                    job["phase"] = json!(self.t("Tamamlandı", "Completed"));
                    job["progress"] = json!(100);
                    job["completed"] = json!(100);
                    job["cleanup_error"] = res["cleanup_warning"].clone();
                    job["finished_at"] = json!(Utc::now().to_rfc3339());
                }
                Err(e) => {
                    let cancelled = e == crate::process::CANCELLED;
                    let mut job = lock(&self.job);
                    job["status"] = json!(if cancelled { "cancelled" } else { "failed" });
                    job["phase"] = json!(if cancelled {
                        self.t("İptal edildi", "Cancelled")
                    } else {
                        self.t("Tamamlanamadı", "Failed")
                    });
                    job["error"] = json!(e);
                    job["finished_at"] = json!(Utc::now().to_rfc3339());
                }
            }
            outcome?
        };
        if self.refresh_now().is_err() {
            self.refresh();
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_matches_enforces_posix_case_sensitivity_and_windows_letter_case_insensitivity() {
        assert!(Core::volume_matches("c", "C"));
        assert!(Core::volume_matches("D", "d"));
        assert!(!Core::volume_matches("D", "C"));

        assert!(Core::volume_matches("/mnt/Data", "/mnt/Data"));
        assert!(!Core::volume_matches("/mnt/data", "/mnt/Data"));
    }
}
