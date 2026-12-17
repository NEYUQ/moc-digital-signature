//! Đọc và kiểm một CMS SignedData (PKCS#7 / CAdES), kể cả TimeStampToken.

use super::crypto::{HashAlg, Scheme, verify_hash};
use crate::asn1::{self, Tlv, tag};
use crate::x509::RawCert;
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const OID_SIGNING_CERT: &str = "1.2.840.113549.1.9.16.2.12";
const OID_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
const OID_SIGNATURE_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.14";
const OID_ADBE_REVOCATION: &str = "1.2.840.113583.1.1.8";

/// Kết quả kiểm một SignedData.
#[derive(Clone, Debug)]
pub struct CmsCheck {
    /// Chứng thư người ký (DER), nếu tìm thấy trong CMS.
    pub signer: Option<Vec<u8>>,
    /// Mọi chứng thư nhúng trong CMS.
    pub certs: Vec<Vec<u8>>,
    /// `Ok(())` nếu nội dung khớp và chữ ký đúng; `Err(lý do)` nếu không.
    pub integrity: std::result::Result<(), String>,
    pub scheme: Option<Scheme>,
    /// Thuộc tính signingTime (giờ trên máy người ký — không được chứng thực).
    pub signing_time: Option<DateTime<Utc>>,
    /// Giá trị chữ ký (để đối chiếu dấu thời gian).
    pub signature: Vec<u8>,
    /// Token dấu thời gian trong thuộc tính không ký (CAdES-T / PAdES B-T).
    pub timestamp_token: Option<Vec<u8>>,
    /// Kiểu và nội dung đóng gói (eContent), nếu có — TSTInfo với dấu thời gian.
    pub econtent_type: String,
    pub econtent: Option<Vec<u8>>,
    /// OCSP / CRL nhúng theo kiểu Adobe (adbe-revocationInfoArchival).
    pub ocsps: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
}

fn strip_zero(b: &[u8]) -> &[u8] {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

/// Kiểm CMS `der`. Nội dung được ký: `detached` (các đoạn nối tiếp) nếu CMS
/// tách rời, hoặc eContent trong chính CMS.
pub fn verify(der: &[u8], detached: Option<&[&[u8]]>) -> Result<CmsCheck> {
    let ci = asn1::parse(der).context("chữ ký không phải CMS hợp lệ (DER)")?;
    let ci = ci.children()?;
    if ci.first().map(|o| o.oid_string()).as_deref() != Some(OID_SIGNED_DATA) {
        bail!("không phải CMS SignedData");
    }
    let sd = asn1::parse(ci.get(1).ok_or_else(|| anyhow!("CMS rỗng"))?.value)?;
    let f = sd.children()?;
    let encap = f.iter().find(|t| t.tag == tag::SEQUENCE).ok_or_else(|| anyhow!("CMS thiếu encapContentInfo"))?;
    let ec = encap.children()?;
    let econtent_type = ec.first().map(|o| o.oid_string()).unwrap_or_default();
    let econtent = match ec.get(1) {
        Some(e) if e.tag == 0xA0 => Some(asn1::parse(e.value)?.value.to_vec()),
        _ => None,
    };

    let mut certs = Vec::new();
    if let Some(c) = f.iter().find(|t| t.tag == 0xA0) {
        for t in c.children()? {
            if t.tag == tag::SEQUENCE {
                certs.push(t.raw.to_vec());
            }
        }
    }
    let infos = f.iter().rfind(|t| t.tag == tag::SET).ok_or_else(|| anyhow!("CMS thiếu signerInfos"))?;
    let si = infos.children()?.into_iter().next().ok_or_else(|| anyhow!("CMS không có người ký"))?;
    let s = si.children()?;
    // version, sid, digestAlgorithm, [0] signedAttrs?, signatureAlgorithm, signature, [1] unsignedAttrs?
    let sid = s.get(1).ok_or_else(|| anyhow!("SignerInfo thiếu sid"))?;
    let digest_alg = HashAlg::from_alg_id(s.get(2).ok_or_else(|| anyhow!("SignerInfo thiếu digestAlgorithm"))?)?;
    let mut rest = s[3..].iter().peekable();
    let signed_attrs = rest.next_if(|t| t.tag == 0xA0).copied();
    let sig_alg = rest.next().ok_or_else(|| anyhow!("SignerInfo thiếu signatureAlgorithm"))?;
    let signature = rest.next().filter(|t| t.tag == tag::OCTET_STRING).ok_or_else(|| anyhow!("thiếu chữ ký"))?;
    let unsigned = rest.next().filter(|t| t.tag == 0xA1);

    let signer = certs.iter().find(|c| matches_sid(c, sid)).cloned();

    let mut out = CmsCheck {
        signer: signer.clone(),
        certs: certs.clone(),
        integrity: Ok(()),
        scheme: None,
        signing_time: None,
        signature: signature.value.to_vec(),
        timestamp_token: None,
        econtent_type,
        econtent: econtent.clone(),
        ocsps: Vec::new(),
        crls: Vec::new(),
    };

    if let Some(u) = unsigned {
        for (oid, values) in attributes(u)? {
            if oid == OID_SIGNATURE_TIMESTAMP {
                out.timestamp_token = values.first().map(|v| v.raw.to_vec());
            }
        }
    }

    let content: Vec<&[u8]> = match (&econtent, detached) {
        (Some(e), _) => vec![e.as_slice()],
        (None, Some(parts)) => parts.to_vec(),
        (None, None) => bail!("chữ ký tách rời nhưng không có tệp gốc để đối chiếu"),
    };
    let scheme = Scheme::from_alg_id(sig_alg, Some(digest_alg));
    out.scheme = scheme.as_ref().ok().copied();

    out.integrity = (|| -> std::result::Result<(), String> {
        let scheme = scheme.map_err(|e| format!("{e:#}"))?;
        let signer = signer.as_deref().ok_or("không tìm thấy chứng thư người ký trong chữ ký")?;
        let tbs_hash = match signed_attrs {
            Some(attrs) => {
                let mut md = None;
                for (oid, values) in attributes(&attrs).map_err(|e| e.to_string())? {
                    match oid.as_str() {
                        OID_MESSAGE_DIGEST => md = values.first().map(|v| v.value.to_vec()),
                        OID_SIGNING_TIME => out.signing_time = values.first().and_then(asn1::decode_time),
                        OID_SIGNING_CERT_V2 | OID_SIGNING_CERT => {
                            check_ess(&oid, values.first(), signer)?;
                        }
                        OID_ADBE_REVOCATION => {
                            if let Some(v) = values.first() {
                                adbe_revocation(v, &mut out.ocsps, &mut out.crls);
                            }
                        }
                        _ => {}
                    }
                }
                let md = md.ok_or("chữ ký thiếu thuộc tính messageDigest")?;
                if md != digest_alg.digest(&content) {
                    return Err("nội dung đã bị thay đổi sau khi ký (giá trị băm không khớp)".into());
                }
                // Chữ ký tính trên SET OF (thẻ 0x31), không phải [0] IMPLICIT.
                let mut set = attrs.raw.to_vec();
                set[0] = tag::SET;
                scheme.hash().digest(&[&set])
            }
            None => scheme.hash().digest(&content),
        };
        match verify_hash(signer, scheme, &tbs_hash, signature.value) {
            Ok(true) => Ok(()),
            Ok(false) => Err("chữ ký số không khớp với chứng thư người ký".into()),
            Err(e) => Err(format!("{e:#}")),
        }
    })();
    Ok(out)
}

/// SignerIdentifier: issuerAndSerialNumber hoặc [0] subjectKeyIdentifier.
fn matches_sid(cert: &[u8], sid: &Tlv) -> bool {
    let Ok(c) = RawCert::parse(cert) else { return false };
    match sid.tag {
        tag::SEQUENCE => sid.children().is_ok_and(|p| {
            p.len() == 2 && p[0].raw == c.issuer.as_slice() && strip_zero(p[1].value) == strip_zero(&c.serial)
        }),
        0x80 => c.ski.as_deref() == Some(sid.value),
        _ => false,
    }
}

/// Các Attribute trong `[0]`/`[1]` hoặc SET: (OID, giá trị).
fn attributes<'a>(set: &Tlv<'a>) -> Result<Vec<(String, Vec<Tlv<'a>>)>> {
    let mut out = Vec::new();
    for a in set.children()? {
        let c = a.children()?;
        let oid = c.first().map(|o| o.oid_string()).unwrap_or_default();
        let values = c.get(1).map(|v| v.children()).transpose()?.unwrap_or_default();
        out.push((oid, values));
    }
    Ok(out)
}

/// ESS signingCertificate(V2): giá trị băm chứng thư ký phải khớp — chống
/// tráo chứng thư khác cùng khoá.
fn check_ess(oid: &str, value: Option<&Tlv>, signer: &[u8]) -> std::result::Result<(), String> {
    let Some(v) = value else { return Ok(()) };
    let parse = || -> Result<Option<(HashAlg, Vec<u8>)>> {
        let certs = v.children()?;
        let Some(first) = certs.first().map(|c| c.children()).transpose()?.and_then(|l| l.into_iter().next()) else {
            return Ok(None);
        };
        let id = first.children()?;
        if oid == OID_SIGNING_CERT {
            return Ok(id.first().map(|h| (HashAlg::Sha1, h.value.to_vec())));
        }
        // ESSCertIDv2: hashAlgorithm mặc định SHA-256, có thể bỏ qua.
        Ok(match id.first() {
            Some(t) if t.tag == tag::SEQUENCE => {
                Some((HashAlg::from_alg_id(t)?, id.get(1).map(|h| h.value.to_vec()).unwrap_or_default()))
            }
            Some(h) => Some((HashAlg::Sha256, h.value.to_vec())),
            None => None,
        })
    };
    match parse() {
        Ok(Some((alg, hash))) if alg.digest(&[signer]) != hash => {
            Err("thuộc tính signingCertificate không khớp chứng thư người ký".into())
        }
        _ => Ok(()),
    }
}

/// RevocationInfoArchival ::= SEQUENCE { [0] crl SEQUENCE OF CRL, [1] ocsp SEQUENCE OF OCSPResponse, … }
fn adbe_revocation(v: &Tlv, ocsps: &mut Vec<Vec<u8>>, crls: &mut Vec<Vec<u8>>) {
    let Ok(parts) = v.children() else { return };
    for p in parts {
        let Ok(inner) = asn1::parse(p.value).and_then(|s| s.children()) else { continue };
        let target = match p.tag {
            0xA0 => &mut *crls,
            0xA1 => &mut *ocsps,
            _ => continue,
        };
        target.extend(inner.iter().map(|t| t.raw.to_vec()));
    }
}

/// Thông tin đọc từ TSTInfo của một dấu thời gian.
#[derive(Clone, Debug)]
pub struct TstInfo {
    pub hash: HashAlg,
    pub imprint: Vec<u8>,
    pub time: DateTime<Utc>,
}

pub fn tst_info(econtent: &[u8]) -> Result<TstInfo> {
    let tst = asn1::parse(econtent)?;
    let f = tst.children()?;
    // version, policy, messageImprint, serialNumber, genTime, …
    let mi = f.get(2).ok_or_else(|| anyhow!("TSTInfo thiếu messageImprint"))?.children()?;
    let hash = HashAlg::from_alg_id(mi.first().ok_or_else(|| anyhow!("TSTInfo thiếu thuật toán băm"))?)?;
    let imprint = mi.get(1).map(|h| h.value.to_vec()).unwrap_or_default();
    let time = f.get(4).and_then(|t| {
        asn1::decode_time(t).or_else(|| {
            let s = std::str::from_utf8(t.value).ok()?;
            chrono::NaiveDateTime::parse_from_str(s.get(0..14)?, "%Y%m%d%H%M%S").ok().map(|n| n.and_utc())
        })
    });
    Ok(TstInfo { hash, imprint, time: time.ok_or_else(|| anyhow!("TSTInfo thiếu thời gian"))? })
}

/// Kiểm một TimeStampToken đóng trên `data` (các đoạn nối tiếp).
/// Trả về CMS của token, TSTInfo, và lỗi (nếu token không khớp/không đúng chữ ký).
pub fn verify_timestamp(token: &[u8], data: &[&[u8]]) -> Result<(CmsCheck, TstInfo, std::result::Result<(), String>)> {
    let cms = verify(token, None)?;
    if cms.econtent_type != OID_TST_INFO {
        bail!("token dấu thời gian không chứa TSTInfo");
    }
    let info = tst_info(cms.econtent.as_deref().unwrap_or_default())?;
    let ok = match &cms.integrity {
        Err(e) => Err(format!("chữ ký của máy chủ dấu thời gian: {e}")),
        Ok(()) if info.hash.digest(data) != info.imprint => {
            Err("dấu thời gian không khớp với dữ liệu được đóng dấu".into())
        }
        Ok(()) => Ok(()),
    };
    Ok((cms, info, ok))
}
