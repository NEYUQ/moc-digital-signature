//! Lịch sử các lần ký.

use super::{load, save};
use crate::x509::Vendor;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub time: DateTime<Local>,
    pub input: PathBuf,
    pub output: PathBuf,
    pub signer: String,
    pub vendor: Vendor,
    pub source: String,
    /// Thời điểm do máy chủ TSA xác nhận, nếu có đóng dấu thời gian.
    #[serde(default)]
    pub timestamp: Option<DateTime<Utc>>,
    /// PAdES B-LT: `Some(true)` đủ dữ liệu thu hồi, `Some(false)` thiếu một phần.
    #[serde(default)]
    pub ltv: Option<bool>,
}

pub fn load_history() -> Vec<HistoryEntry> {
    load("history.json")
}

pub fn append_history(entries: &[HistoryEntry]) {
    let mut h = load_history();
    h.splice(0..0, entries.iter().cloned());
    h.truncate(500);
    save("history.json", &h);
}

pub fn clear_history() {
    save::<Vec<HistoryEntry>>("history.json", &Vec::new());
}
