//! Dựng chuỗi chứng thư tới CA gốc tin cậy, dùng bộ dựng chuỗi của Windows.
//!
//! Windows lo việc tìm đường (chứng thư nhúng trong chữ ký, kho máy, tải
//! qua AIA) và kiểm chữ ký từng mắt xích. Gốc tin cậy là kho Root của
//! Windows cộng với các gốc của hạ tầng ký số Việt Nam mà Windows không có
//! sẵn: Vietnam National Root CA (Bộ TT&TT — NEAC) và RootCA chuyên dùng
//! Chính phủ G2 (Ban Cơ yếu — VGCA). Tệp gốc tải từ rootca.gov.vn và
//! ca.gov.vn; dấu vân tay SHA-1 lần lượt `8EA95975…615F` và `761A8D40…918B`.

use crate::x509::{CertInfo, RawCert};
use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Utc};
use sha1::Digest;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::Security::Cryptography::*;

/// Gốc CA Việt Nam được tin cậy thêm (DER).
pub const VN_ROOTS: [&[u8]; 2] =
    [include_bytes!("../x509/roots/vietnam-national-root-ca.der"), include_bytes!("../x509/roots/vgca-rootca-g2.der")];

/// Chứng thư CA công cộng, TSA… NEAC công bố trên rootca.gov.vn (DER nối tiếp
/// nhau; tạo bằng `scripts/fetch_neac.py`). Chỉ giúp dựng chuỗi — không phải gốc tin cậy.
const NEAC_CA: &[u8] = include_bytes!("../x509/roots/neac-ca.bin");

fn neac_certs<'a>() -> impl Iterator<Item = &'a [u8]> {
    let mut rest = NEAC_CA;
    std::iter::from_fn(move || {
        let n = crate::asn1::parse(rest).ok()?.raw.len();
        let (der, tail) = rest.split_at(n);
        rest = tail;
        Some(der)
    })
}

const TRUST_IS_NOT_TIME_VALID: u32 = 0x1;
const TRUST_IS_NOT_TIME_NESTED: u32 = 0x2;
const TRUST_IS_REVOKED: u32 = 0x4;
const TRUST_IS_NOT_SIGNATURE_VALID: u32 = 0x8;
const TRUST_IS_NOT_VALID_FOR_USAGE: u32 = 0x10;
const TRUST_IS_UNTRUSTED_ROOT: u32 = 0x20;
const TRUST_REVOCATION_STATUS_UNKNOWN: u32 = 0x40;
const TRUST_IS_CYCLIC: u32 = 0x80;
const TRUST_INVALID_EXTENSION: u32 = 0x100;
const TRUST_INVALID_POLICY_CONSTRAINTS: u32 = 0x200;
const TRUST_INVALID_BASIC_CONSTRAINTS: u32 = 0x400;
const TRUST_INVALID_NAME_CONSTRAINTS: u32 = 0x800;
const TRUST_IS_PARTIAL_CHAIN: u32 = 0x1_0000;
const TRUST_IS_OFFLINE_REVOCATION: u32 = 0x100_0000;
/// Các lỗi không quyết định độ tin cậy: thời hạn (Mộc tự kiểm theo thời
/// điểm ký), thu hồi (Mộc tự kiểm, kể cả dữ liệu nhúng), mục đích dùng.
const IGNORED: u32 = TRUST_IS_NOT_TIME_VALID
    | TRUST_IS_NOT_TIME_NESTED
    | TRUST_IS_REVOKED
    | TRUST_REVOCATION_STATUS_UNKNOWN
    | TRUST_IS_OFFLINE_REVOCATION
    | TRUST_IS_NOT_VALID_FOR_USAGE;

#[derive(Clone, Debug)]
pub struct ChainResult {
    /// Chuỗi Windows dựng được, từ chứng thư người ký tới gốc (DER).
    pub chain: Vec<Vec<u8>>,
    /// `Ok(tên gốc)` nếu tới được gốc tin cậy, `Err(lý do)` nếu không.
    pub trusted: std::result::Result<String, String>,
    /// Gốc thuộc danh sách gốc Việt Nam Mộc tin cậy thêm.
    pub vn_root: bool,
}

impl ChainResult {
    /// Chứng thư cấp trên trực tiếp của chứng thư đầu chuỗi.
    pub fn issuer(&self) -> Option<&[u8]> {
        self.chain.get(1).map(Vec::as_slice)
    }
}

struct Store(HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let _ = CertCloseStore(Some(self.0), 0);
        }
    }
}

struct Chain(*mut CERT_CHAIN_CONTEXT);

impl Drop for Chain {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateChain(self.0) }
    }
}

struct Ctx(*const CERT_CONTEXT);

impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe {
            let _ = CertFreeCertificateContext(Some(self.0));
        }
    }
}

fn filetime(t: DateTime<Utc>) -> FILETIME {
    // 100 ns kể từ 1601-01-01.
    let ticks = (t.timestamp() + 11_644_473_600).max(0) as u64 * 10_000_000 + t.timestamp_subsec_nanos() as u64 / 100;
    FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 }
}

fn thumb(der: &[u8]) -> [u8; 20] {
    sha1::Sha1::digest(der).into()
}

pub fn is_vn_root(der: &[u8]) -> bool {
    let t = thumb(der);
    VN_ROOTS.iter().any(|r| thumb(r) == t)
}

fn name_of(der: &[u8]) -> String {
    CertInfo::parse(der).map(|c| c.subject_cn).unwrap_or_else(|_| "(không đọc được)".into())
}

/// Dựng chuỗi cho `leaf` tại thời điểm `at`. `extra`: chứng thư đi kèm
/// chữ ký / trong `/DSS`. `anchors`: gốc người dùng tin cậy thêm (CA nội
/// bộ). `online`: cho Windows tải CA còn thiếu qua AIA.
pub fn build_chain(
    leaf: &[u8],
    extra: &[Vec<u8>],
    anchors: &[Vec<u8>],
    at: DateTime<Utc>,
    online: bool,
) -> Result<ChainResult> {
    let enc = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
    let store = Store(unsafe {
        CertOpenStore(CERT_STORE_PROV_MEMORY, CERT_QUERY_ENCODING_TYPE(0), None, CERT_OPEN_STORE_FLAGS(0), None)
    }?);
    for der in extra.iter().chain(anchors).map(Vec::as_slice).chain(VN_ROOTS).chain(neac_certs()) {
        unsafe {
            let _ = CertAddEncodedCertificateToStore(Some(store.0), enc, der, CERT_STORE_ADD_USE_EXISTING, None);
        }
    }
    let ctx = Ctx(unsafe { CertCreateCertificateContext(enc, leaf) });
    if ctx.0.is_null() {
        bail!("Windows không đọc được chứng thư người ký");
    }
    let para = CERT_CHAIN_PARA {
        cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
        dwUrlRetrievalTimeout: 15_000,
        ..Default::default()
    };
    let flags = if online { 0 } else { CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL };
    let ft = filetime(at);
    let mut raw: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
    unsafe { CertGetCertificateChain(None, ctx.0, Some(&ft), Some(store.0), &para, flags, None, &mut raw) }
        .map_err(|e| anyhow!("Windows không dựng được chuỗi chứng thư: {e}"))?;
    let chain_ctx = Chain(raw);

    let (status, chain) = unsafe {
        let c = &*chain_ctx.0;
        let mut out = Vec::new();
        if c.cChain > 0 {
            let simple = &**c.rgpChain;
            for i in 0..simple.cElement as usize {
                let el = &**simple.rgpElement.add(i);
                let cert = &*el.pCertContext;
                out.push(std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize).to_vec());
            }
        }
        (c.TrustStatus.dwErrorStatus, out)
    };

    let root = chain.last().cloned().unwrap_or_default();
    let vn_root = !root.is_empty() && is_vn_root(&root);
    let own_anchor = !root.is_empty() && anchors.iter().any(|a| thumb(a) == thumb(&root));
    let mut errors = status & !IGNORED;
    if vn_root || own_anchor {
        errors &= !TRUST_IS_UNTRUSTED_ROOT;
    }
    let trusted = if errors == 0 { Ok(name_of(&root)) } else { Err(describe(errors, &chain)) };
    Ok(ChainResult { chain, trusted, vn_root })
}

fn describe(errors: u32, chain: &[Vec<u8>]) -> String {
    if errors & TRUST_IS_NOT_SIGNATURE_VALID != 0 {
        return "chữ ký trên một chứng thư trong chuỗi không hợp lệ".into();
    }
    if errors & TRUST_IS_PARTIAL_CHAIN != 0 {
        let missing = chain
            .last()
            .and_then(|c| RawCert::parse(c).ok())
            .and_then(|r| crate::x509::parse_name(&r.issuer).ok())
            .and_then(|n| n.into_iter().find(|(o, _)| o == crate::x509::OID_CN).map(|(_, v)| v));
        return match missing {
            Some(m) => format!("không tìm được chứng thư CA “{m}” để dựng chuỗi tới gốc"),
            None => "không dựng được chuỗi tới CA gốc".into(),
        };
    }
    if errors & TRUST_IS_UNTRUSTED_ROOT != 0 {
        let root = chain.last().map(|c| name_of(c)).unwrap_or_default();
        return format!("CA gốc “{root}” không nằm trong danh sách tin cậy");
    }
    if errors & TRUST_IS_CYCLIC != 0 {
        return "chuỗi chứng thư lặp vòng".into();
    }
    if errors
        & (TRUST_INVALID_EXTENSION
            | TRUST_INVALID_POLICY_CONSTRAINTS
            | TRUST_INVALID_BASIC_CONSTRAINTS
            | TRUST_INVALID_NAME_CONSTRAINTS)
        != 0
    {
        return "chứng thư trong chuỗi có ràng buộc không hợp lệ".into();
    }
    format!("chuỗi chứng thư không hợp lệ (mã {errors:#x})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vn_roots_are_self_signed_roots() {
        for der in VN_ROOTS {
            let c = CertInfo::parse(der).unwrap();
            assert!(c.self_signed);
            assert!(is_vn_root(der));
        }
        assert_eq!(
            thumb(VN_ROOTS[0]).iter().map(|b| format!("{b:02X}")).collect::<String>(),
            "8EA95975898EFEF73B5CA92BF03F712BFBC7615F"
        );
    }

    #[test]
    fn vn_root_is_trusted_anchor() {
        let at = Utc::now();
        let r = build_chain(VN_ROOTS[1], &[], &[], at, false).unwrap();
        assert!(r.vn_root);
        assert!(r.trusted.is_ok(), "{:?}", r.trusted);
    }

    #[test]
    fn self_signed_test_cert_is_not_trusted() {
        let der = include_bytes!("../../tests/fixtures/test-signer.der");
        let r = build_chain(der, &[], &[], Utc::now(), false).unwrap();
        assert!(r.trusted.is_err());
    }

    #[test]
    fn neac_bundle_is_whole_and_fills_missing_issuer() {
        assert!(neac_certs().count() > 50);
        assert!(neac_certs().all(|d| CertInfo::parse(d).is_ok()));
        // CA trung gian không đi kèm chữ ký: chuỗi vẫn dựng tới gốc nhờ gói NEAC.
        let ca = neac_certs().find(|d| CertInfo::parse(d).is_ok_and(|c| c.subject_cn == "VNPT SmartCA RS")).unwrap();
        let at = DateTime::from_timestamp(1_787_000_000, 0).unwrap(); // 08/2026
        let r = build_chain(ca, &[], &[], at, false).unwrap();
        assert!(r.chain.len() >= 2, "{:?}", r.trusted);
    }

    #[test]
    fn filetime_epoch() {
        let ft = filetime(DateTime::from_timestamp(0, 0).unwrap());
        assert_eq!(((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64, 116_444_736_000_000_000);
    }
}
