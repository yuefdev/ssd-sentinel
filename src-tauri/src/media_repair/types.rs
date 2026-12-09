use serde::{Deserialize, Serialize};

/// Structural verification and active-repair report for a recovered media buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRepairReport {
    /// `"intact"` | `"repaired"` | `"thumbnail_rescued"` | `"unrecoverable"`
    pub status: String,
    /// `true` ONLY when the inspected/repaired output is structurally valid and openable/playable.
    pub openable: bool,
    /// `true` if bytes must be / were modified or rebuilt to make the media openable.
    pub repaired: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Concise Turkish explanation of what was verified or repaired.
    pub note_tr: String,
}

impl MediaRepairReport {
    pub(super) fn intact(
        width: Option<u32>,
        height: Option<u32>,
        note_tr: impl Into<String>,
    ) -> Self {
        Self {
            status: "intact".to_owned(),
            openable: true,
            repaired: false,
            width,
            height,
            note_tr: note_tr.into(),
        }
    }

    pub(super) fn repaired(
        width: Option<u32>,
        height: Option<u32>,
        note_tr: impl Into<String>,
    ) -> Self {
        Self {
            status: "repaired".to_owned(),
            openable: true,
            repaired: true,
            width,
            height,
            note_tr: note_tr.into(),
        }
    }

    pub(super) fn thumbnail_rescued(
        width: Option<u32>,
        height: Option<u32>,
        note_tr: impl Into<String>,
    ) -> Self {
        Self {
            status: "thumbnail_rescued".to_owned(),
            openable: true,
            repaired: true,
            width,
            height,
            note_tr: note_tr.into(),
        }
    }

    pub(super) fn unrecoverable(
        width: Option<u32>,
        height: Option<u32>,
        note_tr: impl Into<String>,
    ) -> Self {
        Self {
            status: "unrecoverable".to_owned(),
            openable: false,
            repaired: false,
            width,
            height,
            note_tr: note_tr.into(),
        }
    }
}

pub(super) fn normalize_ext(ext: &str) -> String {
    ext.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Returns `true` if the extension is handled by the deep structural verifier & active repairer.
pub fn is_supported_media_ext(ext: &str) -> bool {
    matches!(
        normalize_ext(ext).as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "webp"
            | "mp4"
            | "mov"
            | "m4v"
            | "avi"
            | "mkv"
            | "webm"
            | "wav"
    )
}
