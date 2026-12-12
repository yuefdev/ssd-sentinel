use super::{lock, Core};
use serde_json::Value;

fn recovery_source(job: &Value, item: &Value) -> String {
    item["source_letter"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| job["letter"].as_str())
        .unwrap_or_default()
        .to_owned()
}

impl Core {
    pub fn find_recovery_item(
        &self,
        job_id: &str,
        item_id: &str,
    ) -> Result<(String, Value), String> {
        let current = lock(&self.job).clone();
        if current["id"] == job_id {
            if let Some(item) = current["recovery_items"]
                .as_array()
                .and_then(|arr| arr.iter().find(|i| i["id"] == item_id))
            {
                return Ok((recovery_source(&current, item), item.clone()));
            }
        }
        let saved = lock(&self.store).jobs("recovery", None)?;
        for job in saved.as_array().into_iter().flatten() {
            if job["id"] == job_id {
                if let Some(item) = job["recovery_items"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|i| i["id"] == item_id))
                {
                    return Ok((recovery_source(job, item), item.clone()));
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

#[cfg(test)]
mod tests {
    use super::recovery_source;
    use serde_json::json;

    #[test]
    fn item_source_overrides_the_scan_volume_with_legacy_fallback() {
        let job = json!({"letter":"C"});
        assert_eq!(recovery_source(&job, &json!({"source_letter":"D"})), "D");
        assert_eq!(recovery_source(&job, &json!({"source_letter":" "})), "C");
        assert_eq!(recovery_source(&job, &json!({})), "C");
    }
}
