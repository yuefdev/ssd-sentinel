use super::{lock, Core};
use serde_json::Value;

impl Core {
    pub fn find_recovery_item(
        &self,
        job_id: &str,
        item_id: &str,
    ) -> Result<(String, Value), String> {
        let current = lock(&self.job).clone();
        if current["id"] == job_id {
            let letter = current["letter"].as_str().unwrap_or("").to_owned();
            if let Some(item) = current["recovery_items"]
                .as_array()
                .and_then(|arr| arr.iter().find(|i| i["id"] == item_id))
            {
                return Ok((letter, item.clone()));
            }
        }
        let saved = lock(&self.store).jobs("recovery", None)?;
        for job in saved.as_array().into_iter().flatten() {
            if job["id"] == job_id {
                let letter = job["letter"].as_str().unwrap_or("").to_owned();
                if let Some(item) = job["recovery_items"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|i| i["id"] == item_id))
                {
                    return Ok((letter, item.clone()));
                }
            }
        }
        Err(self
            .t(
                "Kurtarılacak dosya kaydı bulunamadı; taramayı yenileyin.",
                "Recovery item record not found; run the scan again.",
            )
            .into())
    }

    pub fn find_recovery_job(&self, job_id: &str) -> Result<Value, String> {
        let current = lock(&self.job).clone();
        if current["id"] == job_id && current["kind"] == "recovery" {
            return Ok(current);
        }
        let saved = lock(&self.store).jobs("recovery", None)?;
        for job in saved.as_array().into_iter().flatten() {
            if job["id"] == job_id {
                return Ok(job.clone());
            }
        }
        Err(self
            .t(
                "Kurtarma taraması kaydı bulunamadı; taramayı yenileyin.",
                "Recovery scan record not found; run the scan again.",
            )
            .into())
    }

    pub fn preview_recovered_item(&self, job_id: &str, item_id: &str) -> Result<Value, String> {
        let job = self.find_recovery_job(job_id)?;
        crate::recovery::preview_item(&job, item_id)
    }

    pub fn restore_recovered_batch_to(
        &self,
        job_id: &str,
        item_ids: &[String],
        dest_dir: &std::path::Path,
    ) -> Result<Value, String> {
        if self.config.snapshot_dir.is_some() || lock(&self.data)["source"] == "replay" {
            return Err(self
                .t(
                    "Kayıt modunda toplu dosya kurtarma kapalıdır.",
                    "Batch file recovery is disabled in replay mode.",
                )
                .into());
        }
        if item_ids.is_empty() {
            return Err(self
                .t(
                    "Toplu kurtarma için en az bir dosya seçin.",
                    "Select at least one file for batch recovery.",
                )
                .into());
        }
        let job = self.find_recovery_job(job_id)?;
        crate::recovery::restore_batch(&job, item_ids, dest_dir)
    }
}
