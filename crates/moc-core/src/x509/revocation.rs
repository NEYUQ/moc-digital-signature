//! Thu thập dữ liệu kiểm tra thu hồi (OCSP, CRL) để nhúng vào PDF — PAdES B-LT.
//!
//! Với mỗi chứng thư không phải gốc: tìm chứng thư cấp trên, hỏi máy chủ
//! OCSP ghi trong AIA; không được thì tải CRL theo CRL Distribution Points.
//! Phản hồi được nhúng nguyên văn (DER) vào từ điển `/DSS` của PDF, nhờ vậy
//! phần mềm kiểm tra về sau không cần mạng và không phụ thuộc việc CA còn
//! duy trì máy chủ hay không.
//!
//! Mộc không tự kiểm chữ ký của phản hồi OCSP/CRL (việc của phần mềm kiểm
//! tra), nhưng có đọc trạng thái: chứng thư đã bị thu hồi thì dừng ký.

use super::RawCert;
use super::chain::base64;
use crate::asn1::{self, Tlv, octet_string, oid, seq, tag, tlv};
use anyhow::{Context, Result, anyhow, bail};
use sha1::{Digest, Sha1};
use std::io::Read;
use std::time::Duration;

const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
/// CRL lớn nhất chịu tải (VGCA, VNPT có CRL vài MB).
const MAX_CRL: u64 = 32 << 20;

/// Dữ liệu kiểm tra thu được cho một tập chứng thư.
#[derive(Clone, Debug, Default)]
pub struct ValidationData {
    /// Chứng thư (DER) — chuỗi người ký, chuỗi TSA, chứng thư máy chủ OCSP.
    pub certs: Vec<Vec<u8>>,
    /// OCSPResponse (DER, đầy đủ cả responseStatus).
    pub ocsps: Vec<Vec<u8>>,
    /// CertificateList (DER).
    pub crls: Vec<Vec<u8>>,
    /// Chứng thư không lấy được dữ liệu thu hồi (tên + lý do).
    pub missing: Vec<String>,
}

impl ValidationData {
    fn push_unique(list: &mut Vec<Vec<u8>>, item: Vec<u8>) {
        if !list.contains(&item) {
            list.push(item);
        }
    }

    pub fn merge(&mut self, other: ValidationData) {
        for c in other.certs {
            Self::push_unique(&mut self.certs, c);
        }
        for o in other.ocsps {
            Self::push_unique(&mut self.ocsps, o);
        }
        for c in other.crls {
            Self::push_unique(&mut self.crls, c);
        }
        for m in other.missing {
            if !self.missing.contains(&m) {
                self.missing.push(m);
            }
        }
    }
}

/// Chứng thư đã bị thu hồi — lỗi riêng để giao diện báo rõ.
#[derive(Debug, thiserror::Error)]
#[error("chứng thư “{0}” đã bị nhà cung cấp thu hồi — không thể ký")]
pub struct Revoked(pub String);

fn agent(timeout: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(8))
        .timeout(Duration::from_secs(timeout))
        .user_agent(concat!("Moc/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn display_name(der: &[u8]) -> String {
    super::CertInfo::parse(der).map(|c| c.subject_cn).unwrap_or_else(|_| "(không đọc được)".into())
}

/// Thu dữ liệu thu hồi cho mọi chứng thư không phải gốc trong `targets`.
/// `pool` là các chứng thư có thể làm cấp trên (gồm cả `targets`).
/// Lỗi mạng chỉ ghi vào `missing`; chứng thư bị thu hồi thì trả lỗi [`Revoked`].
pub fn collect(targets: &[Vec<u8>], pool: &[Vec<u8>]) -> Result<ValidationData> {
    let mut vd = ValidationData::default();
    for der in pool.iter().chain(targets) {
        ValidationData::push_unique(&mut vd.certs, der.clone());
    }
    for der in targets {
        let cert = RawCert::parse(der)?;
        if cert.issuer == cert.subject {
            continue; // gốc: không có ai thu hồi
        }
        let name = display_name(der);
        let Some(issuer_der) = pool.iter().find(|c| RawCert::parse(c).is_ok_and(|p| p.subject == cert.issuer)) else {
            vd.missing.push(format!("{name}: thiếu chứng thư cấp trên"));
            continue;
        };
        let issuer = RawCert::parse(issuer_der)?;

        let mut errors = Vec::new();
        match ocsp(&cert, &issuer) {
            Ok((resp, responder_certs)) => {
                ValidationData::push_unique(&mut vd.ocsps, resp);
                for c in responder_certs {
                    ValidationData::push_unique(&mut vd.certs, c);
                }
                continue;
            }
            Err(e) if e.is::<Revoked>() => return Err(anyhow!(Revoked(name))),
            Err(e) => errors.push(format!("OCSP: {e:#}")),
        }
        match crl(&cert) {
            Ok(list) => {
                ValidationData::push_unique(&mut vd.crls, list);
                continue;
            }
            Err(e) if e.is::<Revoked>() => return Err(anyhow!(Revoked(name))),
            Err(e) => errors.push(format!("CRL: {e:#}")),
        }
        vd.missing.push(format!("{name}: {}", errors.join("; ")));
    }
    Ok(vd)
}

/// Lỗi mạng gọn cho người đọc (ureq in cả chuỗi lỗi hệ điều hành).
fn net_error(url: &str, e: ureq::Error) -> anyhow::Error {
    let host = url.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or(url);
    match e {
        ureq::Error::Status(code, _) => anyhow!("{host} trả mã lỗi {code}"),
        ureq::Error::Transport(t) => match t.kind() {
            ureq::ErrorKind::Dns => anyhow!("không tìm thấy máy chủ {host}"),
            ureq::ErrorKind::Io if t.to_string().contains("timed out") => anyhow!("{host} không trả lời (hết giờ)"),
            _ => anyhow!("không kết nối được {host}"),
        },
    }
}

// ------------------------------------------------------------------ OCSP

/// CertID (SHA-1 — thuật toán mọi máy chủ OCSP đều nhận).
fn cert_id(cert: &RawCert, issuer: &RawCert) -> Vec<u8> {
    seq(&[
        &seq(&[&oid(OID_SHA1), &asn1::null()]),
        &octet_string(&Sha1::digest(&cert.issuer)),
        &octet_string(&Sha1::digest(&issuer.public_key)),
        &tlv(tag::INTEGER, &cert.serial),
    ])
}

/// OCSPRequest tối giản: một Request, không nonce (để máy chủ được phép trả
/// phản hồi dựng sẵn — nhiều CA chỉ hỗ trợ kiểu này).
pub fn build_ocsp_request(cert: &RawCert, issuer: &RawCert) -> Vec<u8> {
    let request = seq(&[&cert_id(cert, issuer)]);
    let tbs = seq(&[&seq(&[&request])]);
    seq(&[&tbs])
}

/// Hỏi lần lượt các máy chủ OCSP của chứng thư; `accept` kiểm phản hồi,
/// trả `Ok` để dừng. Lỗi [`Revoked`] từ `accept` được trả ngay.
pub(crate) fn fetch_ocsp<T>(
    cert: &RawCert,
    issuer: &RawCert,
    mut accept: impl FnMut(&[u8]) -> Result<T>,
) -> Result<(Vec<u8>, T)> {
    if cert.ocsp.is_empty() {
        bail!("chứng thư không ghi máy chủ OCSP");
    }
    let req = build_ocsp_request(cert, issuer);
    let mut last = anyhow!("không có phản hồi");
    for url in &cert.ocsp {
        let resp = agent(15).post(url).set("Content-Type", "application/ocsp-request").send_bytes(&req);
        let body = match resp {
            Ok(r) => {
                let mut b = Vec::new();
                r.into_reader().take(1 << 20).read_to_end(&mut b)?;
                b
            }
            Err(e) => {
                last = net_error(url, e);
                continue;
            }
        };
        match accept(&body) {
            Ok(v) => return Ok((body, v)),
            Err(e) if e.is::<Revoked>() => return Err(e),
            Err(e) => last = e.context(url.clone()),
        }
    }
    Err(last)
}

fn ocsp(cert: &RawCert, issuer: &RawCert) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    fetch_ocsp(cert, issuer, |body| check_ocsp(body, &cert.serial))
}

/// Kiểm phản hồi OCSP: thành công, đúng số hiệu, trạng thái tốt. Trả về các
/// chứng thư của máy chủ OCSP đi kèm.
pub fn check_ocsp(body: &[u8], serial: &[u8]) -> Result<Vec<Vec<u8>>> {
    let resp = asn1::parse(body).context("phản hồi OCSP không phải DER")?;
    let parts = resp.children()?;
    let status = parts.first().and_then(|s| s.value.first().copied()).unwrap_or(0xFF);
    if status != 0 {
        bail!("máy chủ OCSP trả trạng thái {status}");
    }
    let rb = parts.get(1).ok_or_else(|| anyhow!("phản hồi OCSP thiếu responseBytes"))?; // [0] EXPLICIT
    let rb = asn1::parse(rb.value)?.children()?;
    if rb.first().map(|o| o.oid_string()).as_deref() != Some(OID_OCSP_BASIC) {
        bail!("kiểu phản hồi OCSP chưa hỗ trợ");
    }
    let basic = asn1::parse(rb.get(1).ok_or_else(|| anyhow!("OCSP rỗng"))?.value)?;
    let b = basic.children()?;
    let tbs = b.first().ok_or_else(|| anyhow!("OCSP thiếu tbsResponseData"))?.children()?;
    // tbsResponseData: [0] version?, responderID, producedAt, responses, …
    let responses = tbs
        .iter()
        .filter(|t| t.tag == tag::SEQUENCE)
        .find(|t| t.children().is_ok_and(|c| c.first().is_some_and(|f| f.tag == tag::SEQUENCE)))
        .ok_or_else(|| anyhow!("OCSP thiếu responses"))?;
    let want = strip_zero(serial);
    let mut found = false;
    for single in responses.children()? {
        let f = single.children()?;
        let Some(id) = f.first().and_then(|c| c.children().ok()) else { continue };
        if id.get(3).map(|s| strip_zero(s.value)) != Some(want) {
            continue;
        }
        found = true;
        match f.get(1).map(|s| s.tag) {
            Some(0x80) => {}
            Some(0xA1) => return Err(anyhow!(Revoked(String::new()))),
            _ => bail!("máy chủ OCSP không biết chứng thư này"),
        }
    }
    if !found {
        bail!("phản hồi OCSP không nói về chứng thư này");
    }
    // certs [0] EXPLICIT SEQUENCE OF Certificate
    let mut certs = Vec::new();
    if let Some(c) = b.iter().find(|t| t.tag == 0xA0) {
        for cert in asn1::parse(c.value)?.children()? {
            certs.push(cert.raw.to_vec());
        }
    }
    Ok(certs)
}

fn strip_zero(b: &[u8]) -> &[u8] {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

// ------------------------------------------------------------------- CRL

fn crl(cert: &RawCert) -> Result<Vec<u8>> {
    fetch_crl(cert, |der| check_crl(der, cert)).map(|(der, ())| der)
}

/// Tải CRL theo CRL Distribution Points; `accept` kiểm, trả `Ok` để dừng.
pub(crate) fn fetch_crl<T>(cert: &RawCert, mut accept: impl FnMut(&[u8]) -> Result<T>) -> Result<(Vec<u8>, T)> {
    if cert.crl_urls.is_empty() {
        bail!("chứng thư không ghi địa chỉ CRL");
    }
    let mut last = anyhow!("không tải được CRL");
    for url in &cert.crl_urls {
        let body = match agent(60).get(url).call() {
            Ok(r) => {
                let mut b = Vec::new();
                r.into_reader().take(MAX_CRL).read_to_end(&mut b)?;
                b
            }
            Err(e) => {
                last = net_error(url, e);
                continue;
            }
        };
        let der = if body.starts_with(b"-----BEGIN") { pem_crl(&body).unwrap_or_default() } else { body };
        match accept(&der) {
            Ok(v) => return Ok((der, v)),
            Err(e) if e.is::<Revoked>() => return Err(e),
            Err(e) => last = e.context(url.clone()),
        }
    }
    Err(last)
}

fn pem_crl(body: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(body);
    let inner = text.split("-----BEGIN X509 CRL-----").nth(1)?.split("-----END X509 CRL-----").next()?;
    base64(inner)
}

/// Kiểm CRL đúng của CA cấp trên và số hiệu không nằm trong danh sách thu hồi.
pub fn check_crl(der: &[u8], cert: &RawCert) -> Result<()> {
    let list = asn1::parse(der).context("CRL không phải DER")?;
    let tbs = list.children()?.into_iter().next().ok_or_else(|| anyhow!("CRL rỗng"))?;
    let f = tbs.children()?;
    // version?, signature, issuer, thisUpdate, nextUpdate?, revokedCertificates?, [0] ext?
    let mut it = f.iter().peekable();
    if it.peek().is_some_and(|t| t.tag == tag::INTEGER) {
        it.next();
    }
    it.next(); // signature
    let issuer: &Tlv = it.next().ok_or_else(|| anyhow!("CRL thiếu issuer"))?;
    if issuer.raw != cert.issuer.as_slice() {
        bail!("CRL không phải của CA cấp trên");
    }
    let want = strip_zero(&cert.serial);
    for t in it.filter(|t| t.tag == tag::SEQUENCE) {
        for entry in t.children()? {
            if entry.children()?.first().map(|s| strip_zero(s.value)) == Some(want) {
                return Err(anyhow!(Revoked(String::new())));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_detects_revoked_serial() {
        // CRL do OpenSSL tạo: số hiệu 0x22 bị thu hồi, 0x11 thì không.
        let crl = include_bytes!("../../tests/fixtures/crl.der");
        let good = RawCert::parse(include_bytes!("../../tests/fixtures/crl-good.der")).unwrap();
        let revoked = RawCert::parse(include_bytes!("../../tests/fixtures/crl-revoked.der")).unwrap();
        assert!(check_crl(crl, &good).is_ok());
        assert!(check_crl(crl, &revoked).unwrap_err().is::<Revoked>());
        // CRL của CA khác thì không nhận.
        let other = RawCert::parse(include_bytes!("../../tests/fixtures/test-signer.der")).unwrap();
        assert!(check_crl(crl, &other).is_err_and(|e| !e.is::<Revoked>()));
    }

    #[test]
    fn ocsp_status_parsing() {
        // OCSPResponse{ status = 1 (malformedRequest) }
        let bad = seq(&[&[0x0A, 1, 1]]);
        assert!(check_ocsp(&bad, &[1]).is_err());

        // Phản hồi thành công, chứng thư số hiệu 7: good / revoked.
        let make = |status: Vec<u8>| {
            let id = seq(&[&seq(&[&oid(OID_SHA1)]), &octet_string(&[0; 20]), &octet_string(&[0; 20]), &tlv(2, &[7])]);
            let single = seq(&[&id, &status, &tlv(0x18, b"20260101000000Z")]);
            let tbs = seq(&[&tlv(0xA2, &octet_string(&[1; 20])), &tlv(0x18, b"20260101000000Z"), &seq(&[&single])]);
            let basic = seq(&[&tbs, &seq(&[&oid("1.2.840.113549.1.1.11")]), &tlv(3, &[0, 1])]);
            let rb = seq(&[&oid(OID_OCSP_BASIC), &octet_string(&basic)]);
            seq(&[&[0x0A, 1, 0], &tlv(0xA0, &rb)])
        };
        assert!(check_ocsp(&make(vec![0x80, 0]), &[7]).is_ok());
        assert!(check_ocsp(&make(vec![0x80, 0]), &[8]).is_err());
        let revoked = check_ocsp(&make(tlv(0xA1, &tlv(0x18, b"20250101000000Z"))), &[0, 7]).unwrap_err();
        assert!(revoked.is::<Revoked>());
    }
}
