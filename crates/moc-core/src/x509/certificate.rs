//! Đọc thông tin chứng thư số X.509.

use super::Vendor;
use crate::asn1::{self, Tlv, tag};
use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha1::Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    Rsa { bits: u32 },
    EcP256,
    EcP384,
    EcOther,
}

impl KeyAlgorithm {
    pub fn label(&self) -> String {
        match self {
            KeyAlgorithm::Rsa { bits } => format!("RSA {bits}"),
            KeyAlgorithm::EcP256 => "ECDSA P-256".into(),
            KeyAlgorithm::EcP384 => "ECDSA P-384".into(),
            KeyAlgorithm::EcOther => "ECDSA".into(),
        }
    }
    pub fn is_rsa(&self) -> bool {
        matches!(self, KeyAlgorithm::Rsa { .. })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertInfo {
    #[serde(skip)]
    pub der: Vec<u8>,
    pub subject_cn: String,
    pub subject_o: Option<String>,
    /// MST / CCCD / CMND nếu CA ghi trong trường UID (thói quen của CA Việt Nam).
    pub subject_id: Option<String>,
    pub subject_email: Option<String>,
    /// Chức vụ (trường Title) nếu CA có ghi.
    #[serde(default)]
    pub subject_title: Option<String>,
    pub issuer_cn: String,
    pub serial_hex: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub key: KeyAlgorithm,
    pub can_sign: bool,
    pub thumbprint: String,
    pub vendor: Vendor,
    pub self_signed: bool,
}

impl CertInfo {
    pub fn parse(der_bytes: &[u8]) -> Result<Self> {
        let raw = RawCert::parse(der_bytes)?;
        let subject = parse_name(&raw.subject)?;
        let issuer = parse_name(&raw.issuer)?;
        let pick = |n: &[(String, String)], oid: &str| n.iter().find(|(o, _)| o == oid).map(|(_, v)| v.clone());

        let subject_cn = pick(&subject, OID_CN).unwrap_or_else(|| "(không tên)".into());
        let issuer_cn = pick(&issuer, OID_CN).or_else(|| pick(&issuer, OID_O)).unwrap_or_default();
        let issuer_all = issuer.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>().join(" ");

        let subject_id = pick(&subject, OID_UID).or_else(|| pick(&subject, OID_SERIAL_NUMBER));

        let serial_hex = raw.serial.iter().skip_while(|b| **b == 0).map(|b| format!("{b:02X}")).collect::<String>();

        let thumbprint = sha1::Sha1::digest(der_bytes).iter().map(|b| format!("{b:02X}")).collect();

        Ok(CertInfo {
            der: der_bytes.to_vec(),
            subject_o: pick(&subject, OID_O),
            subject_email: pick(&subject, OID_EMAIL),
            subject_title: pick(&subject, OID_TITLE),
            subject_id,
            subject_cn,
            vendor: Vendor::detect(&issuer_all),
            issuer_cn,
            serial_hex,
            not_before: raw.not_before,
            not_after: raw.not_after,
            key: raw.key,
            can_sign: raw.digital_signature.unwrap_or(true),
            thumbprint,
            self_signed: raw.issuer == raw.subject,
        })
    }

    pub fn is_valid_now(&self) -> bool {
        let now = Utc::now();
        now >= self.not_before && now <= self.not_after
    }

    pub fn days_left(&self) -> i64 {
        (self.not_after - Utc::now()).num_days()
    }
}

pub const OID_CN: &str = "2.5.4.3";

pub const OID_O: &str = "2.5.4.10";

pub const OID_TITLE: &str = "2.5.4.12";

pub const OID_SERIAL_NUMBER: &str = "2.5.4.5";

pub const OID_UID: &str = "0.9.2342.19200300.100.1.1";

pub const OID_EMAIL: &str = "1.2.840.113549.1.9.1";

/// Các phần thô của chứng thư, giữ nguyên byte để nhúng vào CMS.
pub struct RawCert {
    pub issuer: Vec<u8>,
    pub subject: Vec<u8>,
    /// Giá trị INTEGER số hiệu (không kèm thẻ).
    pub serial: Vec<u8>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub key: KeyAlgorithm,
    pub digital_signature: Option<bool>,
    /// Địa chỉ tải chứng thư cấp trên (AIA caIssuers).
    pub ca_issuers: Vec<String>,
    /// Địa chỉ máy chủ OCSP (AIA ocsp).
    pub ocsp: Vec<String>,
    /// Địa chỉ tải danh sách thu hồi (CRL Distribution Points).
    pub crl_urls: Vec<String>,
    /// Khoá công khai (nội dung BIT STRING, bỏ byte số bit thừa) — để tính
    /// issuerKeyHash trong yêu cầu OCSP.
    pub public_key: Vec<u8>,
    /// Subject Key Identifier (để khớp SignerInfo dạng `[0] SKI`).
    pub ski: Option<Vec<u8>>,
    /// Extended Key Usage (OID); rỗng nếu chứng thư không có phần mở rộng này.
    pub eku: Vec<String>,
    /// Phần được ký (TBSCertificate, nguyên byte), thuật toán và chữ ký của
    /// CA cấp trên — để tự kiểm chứng thư máy chủ OCSP.
    pub tbs: Vec<u8>,
    pub sig_alg: Vec<u8>,
    pub signature: Vec<u8>,
}

impl RawCert {
    pub fn parse(der_bytes: &[u8]) -> Result<Self> {
        let cert = asn1::parse(der_bytes).context("chứng thư không phải DER hợp lệ")?;
        let parts = cert.children()?;
        let tbs = parts.first().ok_or_else(|| anyhow!("thiếu TBSCertificate"))?;
        let outer_sig_alg = parts.get(1).map(|t| t.raw.to_vec()).unwrap_or_default();
        let outer_sig = parts.get(2).and_then(|t| t.value.get(1..)).map(<[u8]>::to_vec).unwrap_or_default();
        let mut ski = None;
        let mut eku = Vec::new();
        let mut f = tbs.children()?.into_iter().peekable();
        if f.peek().is_some_and(|t| t.tag == 0xA0) {
            f.next(); // version
        }
        let serial = f.next().ok_or_else(|| anyhow!("thiếu số hiệu"))?;
        let _sig_alg = f.next();
        let issuer = f.next().ok_or_else(|| anyhow!("thiếu issuer"))?;
        let validity = f.next().ok_or_else(|| anyhow!("thiếu thời hạn"))?;
        let subject = f.next().ok_or_else(|| anyhow!("thiếu subject"))?;
        let spki = f.next().ok_or_else(|| anyhow!("thiếu khoá công khai"))?;

        let v = validity.children()?;
        let not_before = v.first().and_then(asn1::decode_time).ok_or_else(|| anyhow!("ngày sai"))?;
        let not_after = v.get(1).and_then(asn1::decode_time).ok_or_else(|| anyhow!("ngày sai"))?;

        let key = parse_spki(&spki)?;
        let public_key = spki.children()?.get(1).and_then(|b| b.value.get(1..)).map(<[u8]>::to_vec).unwrap_or_default();

        let mut digital_signature = None;
        let mut ca_issuers = Vec::new();
        let mut ocsp = Vec::new();
        let mut crl_urls = Vec::new();
        for t in f {
            if t.tag == 0xA3 {
                // [3] extensions
                let exts = asn1::parse(t.value)?;
                for ext in exts.children()? {
                    let e = ext.children()?;
                    if e.first().map(|o| o.oid_string()).as_deref() == Some("2.5.29.15") {
                        let val = e.last().unwrap();
                        let bits = asn1::parse(val.value)?;
                        // BIT STRING: byte đầu là số bit thừa, bit cao nhất = digitalSignature
                        let ku = bits.value.get(1).copied().unwrap_or(0);
                        // digitalSignature (bit 0) hoặc nonRepudiation (bit 1)
                        digital_signature = Some(ku & 0xC0 != 0);
                    }
                    if e.first().map(|o| o.oid_string()).as_deref() == Some("2.5.29.14") {
                        ski = asn1::parse(e.last().unwrap().value).ok().map(|k| k.value.to_vec());
                    }
                    if e.first().map(|o| o.oid_string()).as_deref() == Some(OID_EKU) {
                        // ExtKeyUsageSyntax ::= SEQUENCE OF OBJECT IDENTIFIER
                        if let Ok(list) = asn1::parse(e.last().unwrap().value).and_then(|s| s.children()) {
                            eku = list.iter().map(|o| o.oid_string()).collect();
                        }
                    }
                    if e.first().map(|o| o.oid_string()).as_deref() == Some(OID_AIA) {
                        let v = e.last().unwrap().value;
                        ca_issuers = parse_aia(v, OID_CA_ISSUERS).unwrap_or_default();
                        ocsp = parse_aia(v, OID_OCSP).unwrap_or_default();
                    }
                    if e.first().map(|o| o.oid_string()).as_deref() == Some(OID_CRL_DP) {
                        let mut found = Vec::new();
                        if let Ok(t) = asn1::parse(e.last().unwrap().value) {
                            collect_uris(&t, &mut found);
                        }
                        crl_urls = found.into_iter().filter(|u| u.starts_with("http")).collect();
                    }
                }
            }
        }

        Ok(RawCert {
            issuer: issuer.raw.to_vec(),
            subject: subject.raw.to_vec(),
            serial: serial.value.to_vec(),
            not_before,
            not_after,
            key,
            digital_signature,
            ca_issuers,
            ocsp,
            crl_urls,
            public_key,
            ski,
            eku,
            tbs: tbs.raw.to_vec(),
            sig_alg: outer_sig_alg,
            signature: outer_sig,
        })
    }
}

const OID_EKU: &str = "2.5.29.37";
/// id-kp-OCSPSigning: chứng thư được phép ký phản hồi OCSP thay CA (RFC 6960 §4.2.2.2).
pub const OID_EKU_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
const OID_AIA: &str = "1.3.6.1.5.5.7.1.1";
const OID_CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
const OID_OCSP: &str = "1.3.6.1.5.5.7.48.1";
const OID_CRL_DP: &str = "2.5.29.31";

/// AuthorityInfoAccess → các URI của một loại truy cập (caIssuers / ocsp).
fn parse_aia(ext_value: &[u8], method: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for ad in asn1::parse(ext_value)?.children()? {
        let f = ad.children()?;
        let matches = f.first().map(|o| o.oid_string()).as_deref() == Some(method);
        if let (true, Some(loc)) = (matches, f.get(1))
            && loc.tag == 0x86
        {
            out.push(String::from_utf8_lossy(loc.value).into_owned());
        }
    }
    Ok(out)
}

/// Gom mọi GeneralName dạng URI ([6]) trong một cấu trúc lồng nhau.
fn collect_uris(t: &Tlv, out: &mut Vec<String>) {
    if t.tag == 0x86 {
        out.push(String::from_utf8_lossy(t.value).into_owned());
    } else if t.tag & 0x20 != 0
        && let Ok(children) = t.children()
    {
        for c in &children {
            collect_uris(c, out);
        }
    }
}

fn parse_spki(spki: &Tlv) -> Result<KeyAlgorithm> {
    let c = spki.children()?;
    let alg = c.first().ok_or_else(|| anyhow!("SPKI rỗng"))?.children()?;
    let alg_oid = alg.first().map(|o| o.oid_string()).unwrap_or_default();
    match alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            let bits = c.get(1).ok_or_else(|| anyhow!("thiếu khoá RSA"))?;
            let rsa = asn1::parse(&bits.value[1..])?;
            let modulus = rsa.children()?.first().map(|m| m.value.to_vec()).unwrap_or_default();
            let n = modulus.iter().skip_while(|b| **b == 0).count();
            Ok(KeyAlgorithm::Rsa { bits: (n * 8) as u32 })
        }
        "1.2.840.10045.2.1" => {
            let curve = alg.get(1).map(|o| o.oid_string()).unwrap_or_default();
            Ok(match curve.as_str() {
                "1.2.840.10045.3.1.7" => KeyAlgorithm::EcP256,
                "1.3.132.0.34" => KeyAlgorithm::EcP384,
                _ => KeyAlgorithm::EcOther,
            })
        }
        other => Err(anyhow!("thuật toán khoá chưa hỗ trợ: {other}")),
    }
}

/// Trả về danh sách (OID, giá trị) theo thứ tự xuất hiện trong Name.
pub fn parse_name(name_der: &[u8]) -> Result<Vec<(String, String)>> {
    let name = asn1::parse(name_der)?;
    let mut out = Vec::new();
    for rdn in name.children()? {
        if rdn.tag != tag::SET {
            continue;
        }
        for atv in rdn.children()? {
            let kv = atv.children()?;
            if let (Some(k), Some(v)) = (kv.first(), kv.get(1)) {
                out.push((k.oid_string(), asn1::decode_string(v)));
            }
        }
    }
    Ok(out)
}
