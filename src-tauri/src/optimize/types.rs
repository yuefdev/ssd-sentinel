use crate::{core::Core, model::Disk, platform};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizeRequest {
    pub action: String,
    pub target: String,
    pub value: String,
    pub confirmation: String,
}

pub(super) fn validate_letter(letter: &str, en: bool) -> Result<(), String> {
    if !platform::is_valid_volume_id(letter) {
        return Err(crate::i18n::pick(
            en,
            "Geçersiz bölüm/bağlama noktası.",
            "Invalid volume identifier.",
        )
        .into());
    }
    Ok(())
}

pub(super) fn split_target(target: &str, en: bool) -> Result<(&str, &str), String> {
    let (disk_id, letter) = target.split_once(':').ok_or(crate::i18n::pick(
        en,
        "Hedef biçimi geçersiz (<disk_id>:<harf> bekleniyor).",
        "Invalid target format (expected <disk_id>:<letter>).",
    ))?;
    if disk_id.is_empty() {
        return Err(
            crate::i18n::pick(en, "Disk kimliği boş olamaz.", "Drive ID cannot be empty.").into(),
        );
    }
    validate_letter(letter, en)?;
    Ok((disk_id, letter))
}

pub(super) fn verify_disk(core: &Core, disk_id: &str) -> Result<Disk, String> {
    let disk = core.live_disk(disk_id)?;
    let inventory = platform::inventory(&core.stop)?;
    platform::verify_disk_mapping(&core.disks()?, &disk, &inventory)
}
