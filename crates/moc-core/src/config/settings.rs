//! Cài đặt người dùng.

use super::{load, save};
use crate::keystore::{Identity, KeySource, SourceKind};
use crate::pdf::PdfFormat;
use crate::x509::CertInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Tệp PFX đã thêm. Lưu sẵn chứng thư (phần công khai) để hiện trong danh
/// sách mà không cần mật khẩu; mật khẩu chỉ hỏi khi ký và không được lưu.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PfxEntry {
    pub path: PathBuf,
    pub cert_hex: String,
    pub chain_hex: Vec<String>,
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

impl PfxEntry {
    pub fn from_identity(id: &Identity, path: PathBuf) -> Self {
        Self { path, cert_hex: to_hex(&id.cert.der), chain_hex: id.chain.iter().map(|c| to_hex(c)).collect() }
    }

    pub fn identity(&self) -> Option<Identity> {
        let der = from_hex(&self.cert_hex)?;
        Some(Identity::new(
            CertInfo::parse(&der).ok()?,
            self.chain_hex.iter().filter_map(|h| from_hex(h)).collect(),
            KeySource::Pfx { path: self.path.clone() },
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub pkcs11_libraries: Vec<PathBuf>,
    pub auto_detect_pkcs11: bool,
    pub pfx_files: Vec<PfxEntry>,
    pub reason: String,
    pub location: String,
    pub contact: String,
    pub output_suffix: String,
    pub output_dir: Option<PathBuf>,
    pub visible_stamp: bool,
    pub last_identity: Option<String>,
    /// Xin dấu thời gian RFC 3161 khi ký (cần mạng).
    pub timestamp: bool,
    /// Địa chỉ máy chủ dấu thời gian (TSA).
    pub tsa_url: String,
    /// Kiểu chữ ký nhúng trong PDF.
    pub pdf_format: PdfFormat,
    /// Đường ký người dùng chọn cho từng chứng thư (theo thumbprint) khi
    /// cùng một khoá truy cập được bằng nhiều cách.
    pub preferred_source: BTreeMap<String, SourceKind>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            pkcs11_libraries: Vec::new(),
            auto_detect_pkcs11: true,
            pfx_files: Vec::new(),
            reason: "Phê duyệt tài liệu".into(),
            location: String::new(),
            contact: String::new(),
            output_suffix: "_signed".into(),
            output_dir: None,
            visible_stamp: true,
            last_identity: None,
            timestamp: true,
            tsa_url: crate::cms::TSA_PRESETS[0].1.into(),
            pdf_format: PdfFormat::default(),
            preferred_source: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// Máy chủ dấu thời gian sẽ dùng, nếu bật.
    pub fn tsa(&self) -> Option<&str> {
        let url = self.tsa_url.trim();
        (self.timestamp && !url.is_empty()).then_some(url)
    }

    pub fn load() -> Self {
        load("settings.json")
    }
    pub fn save(&self) {
        save("settings.json", self)
    }
}
