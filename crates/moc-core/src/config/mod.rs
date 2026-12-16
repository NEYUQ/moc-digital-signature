//! Cấu hình và lịch sử, lưu dạng JSON trong %APPDATA%\Moc.

mod history;
mod settings;

pub use history::{HistoryEntry, append_history, clear_history, load_history};
pub use settings::{PfxEntry, Settings, StampImageFiles, StampImageKind, TsaEntry};

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub(crate) fn dir() -> PathBuf {
    let base = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("."));
    base.join("Moc")
}

pub(crate) fn load<T: for<'de> Deserialize<'de> + Default>(file: &str) -> T {
    std::fs::read(dir().join(file)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub(crate) fn save<T: Serialize>(file: &str, value: &T) {
    let d = dir();
    let _ = std::fs::create_dir_all(&d);
    if let Ok(json) = serde_json::to_vec_pretty(value) {
        let _ = std::fs::write(d.join(file), json);
    }
}
