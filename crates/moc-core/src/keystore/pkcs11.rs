//! Ký trực tiếp qua thư viện PKCS#11 của USB token.
//!
//! Dùng khi CSP/minidriver của hãng không hỗ trợ SHA-256, hoặc khi muốn
//! nhập PIN ngay trong ứng dụng. Mỗi hãng phát hành một tệp .dll riêng,
//! thường được bộ cài driver đặt trong C:\Windows\System32.

use super::{Identity, KeySource, RawSigner, SHA256_DIGEST_INFO_PREFIX, ecdsa_raw_to_der};
use crate::x509::{CertInfo, KeyAlgorithm, RawCert};
use anyhow::{Context, Result, anyhow, bail};
use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::error::{Error as PError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pkcs11Library {
    pub path: PathBuf,
    /// Tên gợi ý (theo tên tệp); "Tự dò" nếu không nhận ra.
    pub label: String,
}

/// Tên tệp thư viện PKCS#11 thường gặp trên máy dùng chữ ký số tại Việt Nam.
/// Đây là danh sách *gợi ý để dò*; tên thực tế tuỳ phiên bản driver.
const KNOWN: &[(&str, &str)] = &[
    ("vnpt-ca_csp11.dll", "VNPT-CA"),
    ("vnptca_p11_v6.dll", "VNPT-CA"),
    ("viettel-ca_v6.dll", "Viettel-CA"),
    ("viettel-ca_v5.dll", "Viettel-CA"),
    ("viettel-ca.dll", "Viettel-CA"),
    ("bkavcaetoken.dll", "BKAV-CA"),
    ("bkavca.dll", "BKAV-CA"),
    ("fpt-ca.dll", "FPT-CA"),
    ("ca2_v34.dll", "CA2"),
    ("misa-ca.dll", "MISA-CA"),
    ("newca.dll", "NewCA"),
    ("eps2003csp11.dll", "Feitian ePass2003"),
    ("shuttlecsp11_3003.dll", "Feitian ePass3003"),
    ("etpkcs11.dll", "SafeNet eToken"),
    ("gclib.dll", "Gemalto"),
    ("acospkcs11.dll", "ACS ACOS"),
    ("opensc-pkcs11.dll", "OpenSC"),
];

/// Từ khoá tên hãng — dùng cho cả tên tệp DLL lẫn thư mục cài đặt.
const VENDOR_KEYWORDS: &[(&str, &str)] = &[
    ("vgca", "VGCA"),
    ("bcy", "VGCA"),
    ("co yeu", "VGCA"),
    ("vnpt", "VNPT-CA"),
    ("viettel", "Viettel-CA"),
    ("bkav", "BKAV-CA"),
    ("fpt", "FPT-CA"),
    ("misa", "MISA-CA"),
    ("ca2", "CA2"),
    ("newca", "NewCA"),
    ("safeca", "SAFE-CA"),
    ("easyca", "EasyCA"),
    ("epass", "Feitian ePass"),
    ("feitian", "Feitian"),
    ("safenet", "SafeNet"),
];

fn guess_label(file: &str) -> String {
    let f = file.to_lowercase();
    if let Some((_, l)) = KNOWN.iter().find(|(n, _)| *n == f) {
        return l.to_string();
    }
    for (k, l) in VENDOR_KEYWORDS {
        if f.contains(k) {
            return l.to_string();
        }
    }
    "Tự dò".into()
}

fn looks_like_pkcs11(name: &str) -> bool {
    let known = KNOWN.iter().any(|(n, _)| *n == name);
    let pattern = ["pkcs11", "csp11", "_p11", "p11_", "p11.dll"].iter().any(|k| name.contains(k));
    let vendor = VENDOR_KEYWORDS.iter().any(|(k, _)| k.len() > 3 && name.contains(k));
    // Loại các DLL hệ thống trùng mẫu tên.
    let system = name.starts_with("api-ms") || name.starts_with("ext-ms");
    (known || pattern || vendor) && !system
}

fn scan_dir(dir: &Path, label_hint: Option<&str>, out: &mut Vec<Pkcs11Library>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !name.ends_with(".dll") || !looks_like_pkcs11(&name) {
            continue;
        }
        let path = e.path();
        if out.iter().any(|l| l.path == path) || !is_pkcs11_module(&path) {
            continue;
        }
        let mut label = guess_label(&name);
        if let (true, Some(h)) = (label == "Tự dò", label_hint) {
            label = h.to_string();
        }
        out.push(Pkcs11Library { path, label });
    }
}

/// Dò các thư viện PKCS#11 có trên máy: System32 và thư mục cài đặt của
/// các hãng token trong Program Files (VGCA, VNPT, Viettel…).
pub fn discover_libraries() -> Vec<Pkcs11Library> {
    let mut out: Vec<Pkcs11Library> = Vec::new();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    scan_dir(&Path::new(&windir).join("System32"), None, &mut out);

    for root in ["ProgramFiles", "ProgramW6432"].iter().filter_map(|v| std::env::var(v).ok()) {
        let Ok(rd) = std::fs::read_dir(&root) else { continue };
        for vendor_dir in rd.flatten().filter(|e| e.path().is_dir()) {
            let dname = vendor_dir.file_name().to_string_lossy().to_lowercase();
            let Some((_, hint)) = VENDOR_KEYWORDS.iter().find(|(k, _)| dname.contains(k)) else { continue };
            // Thư mục hãng và một cấp con (vd. "VGCA\\Token Manager\\x64").
            scan_dir(&vendor_dir.path(), Some(hint), &mut out);
            for sub in std::fs::read_dir(vendor_dir.path()).into_iter().flatten().flatten() {
                if sub.path().is_dir() {
                    scan_dir(&sub.path(), Some(hint), &mut out);
                }
            }
        }
    }
    out.sort_by(|a, b| (a.label == "Tự dò", &a.label).cmp(&(b.label == "Tự dò", &b.label)));
    out
}

/// Thư viện có xuất hàm C_GetFunctionList (tức là module PKCS#11) không?
pub fn is_pkcs11_module(path: &Path) -> bool {
    // SAFETY: nạp DLL để đọc bảng export; module PKCS#11 hợp lệ không có
    // tác dụng phụ khi nạp.
    unsafe {
        libloading::Library::new(path)
            .map(|lib| lib.get::<unsafe extern "C" fn()>(b"C_GetFunctionList\0").is_ok())
            .unwrap_or(false)
    }
}

fn friendly(e: PError) -> anyhow::Error {
    match &e {
        PError::Pkcs11(RvError::PinIncorrect, _) => anyhow!("Mã PIN không đúng"),
        PError::Pkcs11(RvError::PinLocked, _) => anyhow!("Token đã bị khoá do nhập sai PIN quá số lần"),
        PError::Pkcs11(RvError::PinLenRange, _) => anyhow!("Độ dài mã PIN không hợp lệ"),
        PError::Pkcs11(RvError::TokenNotPresent, _) | PError::Pkcs11(RvError::DeviceRemoved, _) => {
            anyhow!("Không thấy USB Token — hãy cắm lại token")
        }
        PError::LibraryLoading(_) => anyhow!("Không nạp được thư viện PKCS#11 ({e})"),
        _ => anyhow!("Lỗi PKCS#11: {e}"),
    }
}

fn load(library: &Path) -> Result<Pkcs11> {
    if !is_pkcs11_module(library) {
        bail!("{} không phải thư viện PKCS#11", library.display());
    }
    let ctx = Pkcs11::new(library).map_err(friendly)?;
    match ctx.initialize(CInitializeArgs::OsThreads) {
        Ok(()) | Err(PError::AlreadyInitialized) => {}
        Err(PError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(e) => return Err(friendly(e)),
    }
    Ok(ctx)
}

fn read_certs(session: &Session) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let objs = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)]).map_err(friendly)?;
    let mut out = Vec::new();
    for o in objs {
        let attrs = session.get_attributes(o, &[AttributeType::Value, AttributeType::Id]).map_err(friendly)?;
        let mut value = Vec::new();
        let mut id = Vec::new();
        for a in attrs {
            match a {
                Attribute::Value(v) => value = v,
                Attribute::Id(v) => id = v,
                _ => {}
            }
        }
        if !value.is_empty() {
            out.push((value, id));
        }
    }
    Ok(out)
}

/// Dựng chuỗi chứng thư từ các chứng thư khác trên cùng token.
fn build_chain(leaf: &[u8], pool: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut chain = Vec::new();
    let Ok(mut cur) = RawCert::parse(leaf) else { return chain };
    for _ in 0..5 {
        if cur.issuer == cur.subject {
            break;
        }
        let next = pool.iter().find(|c| RawCert::parse(c).map(|r| r.subject == cur.issuer).unwrap_or(false));
        match next {
            Some(c) if !chain.contains(c) => {
                chain.push(c.clone());
                cur = RawCert::parse(c).unwrap();
            }
            _ => break,
        }
    }
    chain
}

/// Liệt kê chứng thư trên mọi token đang cắm, qua một thư viện PKCS#11.
pub fn list_identities(library: &Path) -> Result<Vec<Identity>> {
    let ctx = load(library)?;
    let mut out = Vec::new();
    for slot in ctx.get_slots_with_token().map_err(friendly)? {
        let label = ctx.get_token_info(slot).map(|t| t.label().trim().to_string()).unwrap_or_default();
        let Ok(session) = ctx.open_ro_session(slot) else { continue };
        let certs = read_certs(&session)?;
        let pool: Vec<Vec<u8>> = certs.iter().map(|(v, _)| v.clone()).collect();
        for (der, id) in &certs {
            let Ok(info) = CertInfo::parse(der) else { continue };
            // Bỏ chứng thư CA đi kèm token (không phải chứng thư người dùng).
            if info.self_signed || !info.can_sign || id.is_empty() && certs.len() > 1 {
                continue;
            }
            let source = KeySource::Pkcs11 {
                library: library.to_path_buf(),
                slot: slot.id(),
                token_label: label.clone(),
                key_id: id.clone(),
            };
            out.push(Identity::new(info, build_chain(der, &pool), source));
        }
    }
    Ok(out)
}

pub struct Pkcs11Signer {
    // Thứ tự trường quan trọng: session phải huỷ trước context.
    session: Session,
    key: ObjectHandle,
    alg: KeyAlgorithm,
    _ctx: Pkcs11,
}

impl Pkcs11Signer {
    pub fn open(library: &Path, slot: u64, key_id: &[u8], pin: Option<&str>, alg: KeyAlgorithm) -> Result<Self> {
        let ctx = load(library)?;
        let slot = Slot::try_from(slot).map_err(friendly)?;
        let session = ctx.open_ro_session(slot).map_err(friendly)?;
        let pin = pin.ok_or_else(|| anyhow!("Cần nhập mã PIN"))?;
        match session.login(UserType::User, Some(&AuthPin::from(pin.to_string()))) {
            Ok(()) | Err(PError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(e) => return Err(friendly(e)),
        }
        let mut keys = session
            .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Id(key_id.to_vec())])
            .map_err(friendly)?;
        if keys.is_empty() {
            keys = session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]).map_err(friendly)?;
        }
        let key = *keys.first().context("Không tìm thấy khoá bí mật trên token")?;
        Ok(Self { session, key, alg, _ctx: ctx })
    }
}

impl RawSigner for Pkcs11Signer {
    fn algorithm(&self) -> KeyAlgorithm {
        self.alg
    }

    fn sign_sha256(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        if self.alg.is_rsa() {
            let mut di = SHA256_DIGEST_INFO_PREFIX.to_vec();
            di.extend_from_slice(digest);
            self.session.sign(&Mechanism::RsaPkcs, self.key, &di).map_err(friendly)
        } else {
            let raw = self.session.sign(&Mechanism::Ecdsa, self.key, digest).map_err(friendly)?;
            if raw.len() % 2 != 0 {
                bail!("chữ ký ECDSA từ token không hợp lệ");
            }
            Ok(ecdsa_raw_to_der(&raw))
        }
    }
}

impl Drop for Pkcs11Signer {
    fn drop(&mut self) {
        let _ = self.session.logout();
    }
}
