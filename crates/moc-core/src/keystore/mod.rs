//! Trừu tượng hoá "nơi giữ khoá bí mật": kho chứng thư Windows, USB token
//! qua PKCS#11, hoặc tệp PFX. Mọi nguồn đều trả về một chữ ký thô trên
//! giá trị băm SHA-256 — phần CMS/PDF không cần biết khoá nằm ở đâu.

use crate::x509::{CertInfo, KeyAlgorithm};
mod discovery;
#[cfg(windows)]
pub mod pfx;
pub mod pkcs11;
#[cfg(windows)]
pub mod windows;

pub use discovery::{Discovery, discover};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeySource {
    /// Chứng thư trong kho Windows (CurrentUser\My). Hầu hết USB token của
    /// VNPT, Viettel, BKAV, FPT, MISA… cài minidriver/CSP nên xuất hiện ở đây;
    /// Windows sẽ tự bật hộp thoại nhập PIN của hãng.
    WindowsStore { thumbprint: String, provider: String, hardware: bool },
    /// Gọi thẳng thư viện PKCS#11 (.dll) của token.
    Pkcs11 { library: PathBuf, slot: u64, token_label: String, key_id: Vec<u8> },
    /// Tệp .pfx/.p12 (chứng thư mềm).
    Pfx { path: PathBuf },
}

/// Loại nguồn khoá, dùng để ghi nhớ lựa chọn của người dùng.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Store,
    Pkcs11,
    Pfx,
}

impl KeySource {
    pub fn kind(&self) -> SourceKind {
        match self {
            KeySource::WindowsStore { .. } => SourceKind::Store,
            KeySource::Pkcs11 { .. } => SourceKind::Pkcs11,
            KeySource::Pfx { .. } => SourceKind::Pfx,
        }
    }

    /// Tên ngắn của đường ký, phân biệt được cả khi cùng là USB token.
    pub fn route_label(&self) -> &'static str {
        match self {
            KeySource::WindowsStore { hardware: true, .. } => "Driver Windows",
            KeySource::WindowsStore { .. } => "Kho Windows",
            KeySource::Pkcs11 { .. } => "PKCS#11",
            KeySource::Pfx { .. } => "Tệp PFX",
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            KeySource::WindowsStore { hardware: true, .. } => "USB Token",
            KeySource::WindowsStore { .. } => "Kho Windows",
            KeySource::Pkcs11 { .. } => "PKCS#11",
            KeySource::Pfx { .. } => "Tệp PFX",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            KeySource::WindowsStore { provider, .. } => provider.clone(),
            KeySource::Pkcs11 { library, token_label, .. } => format!(
                "{} · {}",
                token_label,
                library.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()
            ),
            KeySource::Pfx { path } => path.display().to_string(),
        }
    }

    /// Nguồn này có cần ứng dụng hỏi mật khẩu/PIN không?
    /// (Kho Windows: hãng token tự hiển thị hộp thoại PIN.)
    pub fn secret_prompt(&self) -> Option<&'static str> {
        match self {
            KeySource::WindowsStore { .. } => None,
            KeySource::Pkcs11 { .. } => Some("Mã PIN của USB Token"),
            KeySource::Pfx { .. } => Some("Mật khẩu tệp PFX"),
        }
    }
}

/// Một danh tính ký: chứng thư + chuỗi chứng thư trung gian + nơi giữ khoá.
#[derive(Clone, Debug)]
pub struct Identity {
    pub cert: CertInfo,
    /// Chứng thư trung gian / gốc (DER), không gồm chứng thư người ký.
    pub chain: Vec<Vec<u8>>,
    /// Nguồn khoá dùng để ký.
    pub source: KeySource,
    /// Các đường khác tới cùng khoá đó — vd. cùng một chứng thư trên token
    /// vừa có trong kho Windows vừa đọc được qua PKCS#11.
    pub alternates: Vec<KeySource>,
}

impl Identity {
    pub fn new(cert: CertInfo, chain: Vec<Vec<u8>>, source: KeySource) -> Self {
        Self { cert, chain, source, alternates: Vec::new() }
    }

    /// Khoá định danh ổn định (không đổi khi chuyển nguồn khoá).
    pub fn id(&self) -> String {
        self.cert.thumbprint.clone()
    }

    /// Mọi đường tới khoá, đường đang dùng đứng đầu.
    pub fn sources(&self) -> impl Iterator<Item = &KeySource> {
        std::iter::once(&self.source).chain(self.alternates.iter())
    }

    /// Chuyển sang ký qua nguồn có `kind` cho trước. Trả về false nếu không có.
    pub fn use_source(&mut self, kind: SourceKind) -> bool {
        if self.source.kind() == kind {
            return true;
        }
        let Some(i) = self.alternates.iter().position(|s| s.kind() == kind) else { return false };
        std::mem::swap(&mut self.source, &mut self.alternates[i]);
        true
    }

    /// Tải chứng thư CA còn thiếu (qua AIA) để nhúng đủ chuỗi vào chữ ký.
    /// Không có mạng thì giữ nguyên chuỗi hiện có.
    pub fn complete_chain(&mut self) -> Result<usize> {
        crate::x509::complete_chain(&self.cert.der, &mut self.chain)
    }
}

/// Phiên ký đã mở (đã đăng nhập token nếu cần). Dùng lại cho cả lô tệp.
pub trait RawSigner: Send {
    fn algorithm(&self) -> KeyAlgorithm;
    /// Ký lên giá trị băm SHA-256. RSA: trả chữ ký PKCS#1 v1.5;
    /// ECDSA: trả chữ ký đã mã hoá DER (SEQUENCE { r, s }).
    fn sign_sha256(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>>;
}

/// Mở phiên ký cho một danh tính.
pub fn open(identity: &Identity, secret: Option<&str>) -> Result<Box<dyn RawSigner>> {
    match &identity.source {
        #[cfg(windows)]
        KeySource::WindowsStore { thumbprint, .. } => {
            Ok(Box::new(windows::StoreSigner::new(thumbprint, identity.cert.key)?))
        }
        #[cfg(windows)]
        KeySource::Pfx { path } => Ok(Box::new(pfx::PfxSigner::open(path, secret.unwrap_or(""), identity.cert.key)?)),
        KeySource::Pkcs11 { library, slot, key_id, .. } => {
            Ok(Box::new(pkcs11::Pkcs11Signer::open(library, *slot, key_id, secret, identity.cert.key)?))
        }
        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("nguồn khoá không được hỗ trợ trên hệ điều hành này"),
    }
}

/// DigestInfo cho SHA-256 (tiền tố ASN.1 dùng khi ký RSA PKCS#1 thủ công).
pub const SHA256_DIGEST_INFO_PREFIX: [u8; 19] =
    [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

/// Chuyển chữ ký ECDSA dạng thô r||s sang DER.
pub fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    crate::asn1::seq(&[&crate::asn1::unsigned_int(r), &crate::asn1::unsigned_int(s)])
}
