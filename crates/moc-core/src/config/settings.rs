//! Cài đặt người dùng.

use super::{load, save};
use crate::keystore::{Identity, KeySource, SourceKind};
use crate::pdf::PdfFormat;
use crate::x509::{CertInfo, Vendor};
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

/// Máy chủ dấu thời gian người dùng tự thêm (ngoài danh sách gợi ý).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsaEntry {
    pub name: String,
    pub url: String,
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
    /// Địa chỉ máy chủ dấu thời gian (TSA) mặc định.
    pub tsa_url: String,
    /// TSA người dùng tự thêm.
    pub custom_tsa: Vec<TsaEntry>,
    /// Tự chọn TSA theo nhà cung cấp chứng thư (VGCA → TSA VGCA…). Tắt thì
    /// luôn dùng `tsa_url`.
    pub tsa_by_vendor: bool,
    /// Quy tắc nhà cung cấp → TSA do người dùng đặt; ghi đè quy tắc có sẵn.
    pub vendor_tsa: BTreeMap<Vendor, String>,
    /// Nhúng dữ liệu kiểm tra thu hồi (OCSP/CRL) vào PDF — PAdES B-LT.
    pub ltv: bool,
    /// Kiểu chữ ký nhúng trong PDF.
    pub pdf_format: PdfFormat,
    /// Đường ký người dùng chọn cho từng chứng thư (theo thumbprint) khi
    /// cùng một khoá truy cập được bằng nhiều cách.
    pub preferred_source: BTreeMap<String, SourceKind>,
    /// Phiên bản app mà Microsoft Store đã báo có bản cập nhật bắt buộc. Nhớ
    /// lại để vẫn chặn ký khi mở app lúc mất mạng; xoá khi Store báo hết bản
    /// bắt buộc (hoặc app đã lên phiên bản khác).
    pub update_required_for: Option<String>,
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
            custom_tsa: Vec::new(),
            tsa_by_vendor: false,
            vendor_tsa: BTreeMap::new(),
            ltv: false,
            pdf_format: PdfFormat::default(),
            preferred_source: BTreeMap::new(),
            update_required_for: None,
        }
    }
}

impl Settings {
    /// Máy chủ dấu thời gian mặc định, nếu bật.
    pub fn tsa(&self) -> Option<&str> {
        let url = self.tsa_url.trim();
        (self.timestamp && !url.is_empty()).then_some(url)
    }

    /// Quy tắc TSA cho một nhà cung cấp: của người dùng trước, có sẵn sau.
    pub fn vendor_rule(&self, vendor: Vendor) -> Option<&str> {
        self.vendor_tsa
            .get(&vendor)
            .map(|u| u.trim())
            .filter(|u| !u.is_empty())
            .or_else(|| crate::cms::tsa_for_vendor(vendor))
    }

    /// Máy chủ dấu thời gian cho chứng thư `cert` (đã tính chế độ tự chọn
    /// theo nhà cung cấp), nếu bật dấu thời gian.
    pub fn tsa_for(&self, cert: &CertInfo) -> Option<String> {
        let default = self.tsa()?;
        let url = if self.tsa_by_vendor { self.vendor_rule(cert.vendor).unwrap_or(default) } else { default };
        Some(url.to_owned())
    }

    /// Mọi TSA đã biết: gợi ý có sẵn rồi tới TSA tự thêm — (tên, địa chỉ).
    pub fn known_tsa(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> =
            crate::cms::TSA_PRESETS.iter().map(|(n, u)| (n.to_string(), u.to_string())).collect();
        for e in &self.custom_tsa {
            if !v.iter().any(|(_, u)| *u == e.url) {
                v.push((e.name.clone(), e.url.clone()));
            }
        }
        v
    }

    /// Tên gọn của một địa chỉ TSA (theo danh sách đã biết, không thì tên máy).
    pub fn tsa_name(&self, url: &str) -> String {
        let url = url.trim();
        self.known_tsa().into_iter().find(|(_, u)| u == url).map(|(n, _)| n).unwrap_or_else(|| {
            url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string()
        })
    }

    pub fn load() -> Self {
        load("settings.json")
    }
    pub fn save(&self) {
        save("settings.json", self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(vendor: Vendor) -> CertInfo {
        let der = include_bytes!("../../tests/fixtures/test-signer.der");
        let mut c = CertInfo::parse(der).unwrap();
        c.vendor = vendor;
        c
    }

    #[test]
    fn tsa_by_vendor_is_opt_in() {
        let mut s = Settings { tsa_url: "http://timestamp.digicert.com".into(), ..Settings::default() };
        assert!(!s.tsa_by_vendor, "mặc định phải tắt");
        assert_eq!(s.tsa_for(&cert(Vendor::Vgca)).as_deref(), Some("http://timestamp.digicert.com"));

        s.tsa_by_vendor = true;
        assert_eq!(s.tsa_for(&cert(Vendor::Vgca)).as_deref(), Some("http://tsa.ca.gov.vn"));
        assert_eq!(s.tsa_for(&cert(Vendor::Vnpt)).as_deref(), Some("http://timestamp.digicert.com"));

        s.vendor_tsa.insert(Vendor::Vnpt, "http://tsa.example.vn".into());
        assert_eq!(s.tsa_for(&cert(Vendor::Vnpt)).as_deref(), Some("http://tsa.example.vn"));

        s.timestamp = false;
        assert_eq!(s.tsa_for(&cert(Vendor::Vgca)), None);
    }

    #[test]
    fn settings_json_roundtrip_with_vendor_map() {
        let mut s = Settings::default();
        s.vendor_tsa.insert(Vendor::Viettel, "http://x".into());
        s.custom_tsa.push(TsaEntry { name: "Nội bộ".into(), url: "http://tsa.local".into() });
        let back: Settings = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        assert_eq!(back.vendor_tsa.get(&Vendor::Viettel).map(String::as_str), Some("http://x"));
        assert_eq!(back.known_tsa().last().unwrap().1, "http://tsa.local");
        // Tệp cài đặt cũ (thiếu trường mới) vẫn đọc được.
        let old: Settings = serde_json::from_str(r#"{"timestamp":true}"#).unwrap();
        assert!(!old.tsa_by_vendor && !old.ltv);
    }
}
