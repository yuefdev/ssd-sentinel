use super::{lock, Core};
use crate::platform;
use chrono::Utc;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

impl Core {
    pub fn analyze_space_with_options(
        &self,
        path: &str,
        options: crate::space_map::SpaceScanOptions,
    ) -> Result<Value, String> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err("Path cannot be empty.".into());
        }
        let report = crate::space_map::analyze_space(std::path::Path::new(trimmed), options)?;
        serde_json::to_value(report).map_err(|e| e.to_string())
    }

    pub fn analyze_space_breakdown(
        &self,
        path: &str,
        max_depth: usize,
        top_limit: usize,
        same_filesystem: bool,
    ) -> Result<Value, String> {
        self.analyze_space_with_options(
            path,
            crate::space_map::SpaceScanOptions {
                max_depth,
                top_limit,
                same_filesystem,
                ..Default::default()
            },
        )
    }

    pub fn analyze_dev_workspace(
        &self,
        disk_id: &str,
        letter: &str,
        custom_root: Option<&str>,
    ) -> Result<Value, String> {
        let clean_letter = platform::normalize_volume_id(letter);
        let disks = self.disks()?;
        let selected = disks
            .iter()
            .find(|d| d.id == disk_id)
            .ok_or(self.t("Disk bulunamadı.", "Drive not found."))?;
        if self.config.snapshot_dir.is_some() || lock(&self.data)["source"] == "replay" {
            let replay_letter = if platform::is_valid_volume_id(&clean_letter) {
                clean_letter.as_str()
            } else {
                ""
            };
            return Ok(crate::dev_workspace::analyze_dev_workspace_replay(
                &disks,
                selected,
                replay_letter,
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
        crate::dev_workspace::analyze_dev_workspace(&disks, selected, &clean_letter, custom_root)
    }

    pub fn clean_dev_artifact(
        &self,
        disk_id: &str,
        artifact_path: &str,
        confirmation: &str,
    ) -> Result<Value, String> {
        let path_str = artifact_path.trim();
        if path_str.is_empty() {
            return Err(self
                .t(
                    "Temizlenecek klasör yolu eksik.",
                    "The folder path to clean is missing.",
                )
                .into());
        }
        let expected = crate::dev_workspace::clean_token(disk_id, path_str);
        if confirmation != expected {
            return Err(self
                .t(
                    "Geliştirici yük temizliği için açık onay anahtarı eksik veya hatalı.",
                    "The confirmation key for developer cleanup is missing or invalid.",
                )
                .into());
        }
        let disk = self.live_disk(disk_id)?;
        self.require_write_unlocked("dev_clean")?;
        let src_letter = Self::resolve_source_volume(&disk, path_str).ok_or_else(|| {
            self.t(
                "Geçersiz temizlik klasör yolu.",
                "Invalid cleanup folder path.",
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
                    "Temizlenecek klasör seçilen diske ait değil.",
                    "The folder to clean does not belong to the selected drive.",
                )
                .into());
        }
        let path = std::path::Path::new(path_str);
        crate::dev_workspace::validate_cleanable_dev_path(
            path,
            &crate::tiering::is_forbidden_path,
        )?;
        let job_id = uuid::Uuid::new_v4().simple().to_string();
        let res = {
            let _permit = self.reserve()?;
            self.job_cancel.store(false, Ordering::SeqCst);
            *lock(&self.job) = json!({
                "id": job_id,
                "kind": "dev_clean",
                "disk_id": disk.id,
                "model": disk.model,
                "letter": src_letter,
                "options": { "path": path_str },
                "status": "running",
                "phase": self.t("Yeniden üretilebilir derleme / önbellek dosyaları temizleniyor", "Cleaning rebuildable build / cache files"),
                "progress": 10,
                "completed": 10,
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
            let outcome = {
                let mut on_progress = |files: u64, freed: u64| {
                    let mut job = lock(&self.job);
                    job["phase"] = json!(if self.is_en() {
                        format!("{files} files cleaned")
                    } else {
                        format!("{files} dosya temizlendi")
                    });
                    job["write_bytes"] = json!(freed);
                    job["progress"] = json!(55);
                    job["completed"] = json!(55);
                };
                crate::dev_workspace::clean_dev_artifact_checked(
                    path,
                    &self.job_cancel,
                    &mut on_progress,
                )
            };
            match &outcome {
                Ok(res) => {
                    let mut job = lock(&self.job);
                    job["status"] = json!("completed");
                    job["phase"] = json!(self.t("Tamamlandı", "Completed"));
                    job["progress"] = json!(100);
                    job["completed"] = json!(100);
                    job["write_bytes"] = res["freed_bytes"].clone();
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
