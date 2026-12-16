//! Dựng CMS SignedData tách rời (detached) theo CAdES / PAdES.
//!
//! Thuộc tính ký: contentType, messageDigest, signingCertificateV2 (bắt
//! buộc với CAdES) và tuỳ chọn signingTime. Thuộc tính không ký: dấu thời
//! gian RFC 3161 khi có cấu hình TSA.

use super::timestamp::{self, TimeStamp};
use crate::asn1::{self, explicit, octet_string, oid, seq, set_of, small_int, tlv};
use crate::keystore::{Identity, RawSigner};
use crate::x509::{KeyAlgorithm, RawCert};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const OID_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";
const OID_SIGNATURE_TIMESTAMP: &str = "1.2.840.113549.1.9.16.2.14";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

/// Kích thước chừa thêm cho token dấu thời gian (gồm chứng thư của TSA).
pub const TIMESTAMP_RESERVE: usize = 12 * 1024;

fn attribute(type_oid: &str, value: Vec<u8>) -> Vec<u8> {
    seq(&[&oid(type_oid), &set_of(vec![value])])
}

fn sha256_alg() -> Vec<u8> {
    seq(&[&oid(OID_SHA256)])
}

fn signature_alg(alg: KeyAlgorithm) -> Vec<u8> {
    match alg {
        KeyAlgorithm::Rsa { .. } => seq(&[&oid(OID_SHA256_RSA), &asn1::null()]),
        _ => seq(&[&oid(OID_ECDSA_SHA256)]),
    }
}

pub struct CmsParams<'a> {
    /// SHA-256 của nội dung được ký (với PDF: hai đoạn ByteRange).
    pub content_digest: [u8; 32],
    /// Ghi thuộc tính signingTime (CAdES .p7s, PDF kiểu adbe.pkcs7.detached).
    pub signing_time: Option<DateTime<Utc>>,
    /// Địa chỉ máy chủ dấu thời gian, nếu có.
    pub tsa_url: Option<&'a str>,
}

/// Dựng ContentInfo(SignedData) dạng DER. Trả kèm dấu thời gian (nếu có).
pub fn build_detached(
    identity: &Identity,
    signer: &mut dyn RawSigner,
    p: &CmsParams,
) -> Result<(Vec<u8>, Option<TimeStamp>)> {
    let leaf = &identity.cert.der;
    let raw = RawCert::parse(leaf)?;
    let cert_hash = Sha256::digest(leaf);

    // ESSCertIDv2 { certHash } — thuật toán mặc định SHA-256 nên bỏ qua.
    let ess = seq(&[&seq(&[&seq(&[&octet_string(&cert_hash)])])]);

    let mut attrs = vec![
        attribute(OID_CONTENT_TYPE, oid(OID_DATA)),
        attribute(OID_MESSAGE_DIGEST, octet_string(&p.content_digest)),
        attribute(OID_SIGNING_CERT_V2, ess),
    ];
    if let Some(t) = p.signing_time {
        attrs.push(attribute(OID_SIGNING_TIME, asn1::utc_time(t)));
    }

    // Chữ ký được tính trên SET OF (thẻ 0x31), nhưng nhúng vào SignerInfo
    // với thẻ [0] IMPLICIT (0xA0).
    let signed_attrs = set_of(attrs);
    let digest: [u8; 32] = Sha256::digest(&signed_attrs).into();
    let signature = signer.sign_sha256(&digest)?;
    let mut signed_attrs_implicit = signed_attrs;
    signed_attrs_implicit[0] = 0xA0;

    let ts = match p.tsa_url {
        Some(url) => Some(timestamp::request(url, &signature).context("xin dấu thời gian thất bại")?),
        None => None,
    };

    let issuer_and_serial = seq(&[&raw.issuer, &tlv(asn1::tag::INTEGER, &raw.serial)]);
    let mut si = vec![
        small_int(1),
        issuer_and_serial,
        sha256_alg(),
        signed_attrs_implicit,
        signature_alg(signer.algorithm()),
        octet_string(&signature),
    ];
    if let Some(ts) = &ts {
        // [1] IMPLICIT SET OF Attribute
        let attr = attribute(OID_SIGNATURE_TIMESTAMP, ts.token.clone());
        si.push(tlv(0xA1, &attr));
    }
    let signer_info = tlv(asn1::tag::SEQUENCE, &si.concat());

    let mut certs = leaf.clone();
    for c in &identity.chain {
        certs.extend_from_slice(c);
    }

    let signed_data = seq(&[
        &small_int(1),
        &set_of(vec![sha256_alg()]),
        &seq(&[&oid(OID_DATA)]),
        &tlv(0xA0, &certs),
        &set_of(vec![signer_info]),
    ]);

    Ok((seq(&[&oid(OID_SIGNED_DATA), &explicit(0, &signed_data)]), ts))
}

/// Kích thước ước lượng của CMS để chừa chỗ trong PDF.
pub fn estimate_size(identity: &Identity, with_timestamp: bool) -> usize {
    let certs: usize = identity.cert.der.len() + identity.chain.iter().map(|c| c.len()).sum::<usize>();
    certs + 2048 + 512 + if with_timestamp { TIMESTAMP_RESERVE } else { 0 }
}
