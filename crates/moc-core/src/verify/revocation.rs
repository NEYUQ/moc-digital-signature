//! Trạng thái thu hồi của chứng thư người ký: dùng dữ liệu nhúng trong tài
//! liệu trước (`/DSS`, thuộc tính adbe-revocationInfoArchival — chữ ký
//! B-LT kiểm được không cần mạng), thiếu thì hỏi OCSP rồi CRL trực tuyến.
//! Mọi phản hồi OCSP và CRL đều được kiểm chữ ký của CA trước khi tin.

use super::crypto::{HashAlg, issued_by, verify_signed};
use crate::asn1::{self, Tlv, tag};
use crate::x509::revocation::{fetch_crl, fetch_ocsp};
use crate::x509::{OID_EKU_OCSP_SIGNING, RawCert};
use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Utc};

#[derive(Clone, Debug, PartialEq)]
pub enum RevStatus {
    /// Chưa bị thu hồi; `at` là thời điểm dữ liệu xác nhận.
    Good { source: String, at: Option<DateTime<Utc>> },
    /// Đã bị thu hồi lúc `at` (nếu nguồn ghi).
    Revoked { source: String, at: Option<DateTime<Utc>> },
    /// Không kiểm được (lý do).
    Unknown(String),
}

enum CertStatus {
    Good,
    Revoked(Option<DateTime<Utc>>),
    Unknown,
}

fn strip_zero(b: &[u8]) -> &[u8] {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

fn time(t: Option<&Tlv>) -> Option<DateTime<Utc>> {
    let t = t?;
    asn1::decode_time(t).or_else(|| {
        let s = std::str::from_utf8(t.value).ok()?;
        chrono::NaiveDateTime::parse_from_str(s.get(0..14)?, "%Y%m%d%H%M%S").ok().map(|n| n.and_utc())
    })
}

/// Kiểm trạng thái thu hồi của `cert_der`. `issuer_der`: CA cấp trên (đã
/// dựng chuỗi). `pool`: chứng thư khác có thể là máy chủ OCSP.
pub fn check(
    cert_der: &[u8],
    issuer_der: Option<&[u8]>,
    ocsps: &[Vec<u8>],
    crls: &[Vec<u8>],
    pool: &[Vec<u8>],
    online: bool,
) -> RevStatus {
    let Ok(cert) = RawCert::parse(cert_der) else {
        return RevStatus::Unknown("không đọc được chứng thư".into());
    };
    let Some(issuer_der) = issuer_der else {
        return RevStatus::Unknown("không có chứng thư CA cấp trên để kiểm thu hồi".into());
    };
    let Ok(issuer) = RawCert::parse(issuer_der) else {
        return RevStatus::Unknown("không đọc được chứng thư CA cấp trên".into());
    };

    let mut notes = Vec::new();
    for body in ocsps {
        match ocsp_status(body, &cert, &issuer, issuer_der, pool) {
            Ok((st, at)) => return to_status(st, "OCSP nhúng trong tài liệu", at),
            Err(e) => notes.push(format!("{e:#}")),
        }
    }
    for der in crls {
        match crl_status(der, &cert, issuer_der) {
            Ok((st, at)) => return to_status(st, "CRL nhúng trong tài liệu", at),
            Err(e) => notes.push(format!("{e:#}")),
        }
    }
    if !online {
        return RevStatus::Unknown("tài liệu không kèm dữ liệu thu hồi và đang tắt kiểm tra trực tuyến".into());
    }
    match fetch_ocsp(&cert, &issuer, |body| ocsp_status(body, &cert, &issuer, issuer_der, pool)) {
        Ok((_, (st, at))) => return to_status(st, "OCSP trực tuyến", at),
        Err(e) => notes.push(format!("OCSP: {e:#}")),
    }
    match fetch_crl(&cert, |der| crl_status(der, &cert, issuer_der)) {
        Ok((_, (st, at))) => return to_status(st, "CRL trực tuyến", at),
        Err(e) => notes.push(format!("CRL: {e:#}")),
    }
    let last = notes.into_iter().rev().take(2).collect::<Vec<_>>().join("; ");
    RevStatus::Unknown(if last.is_empty() { "không lấy được dữ liệu thu hồi".into() } else { last })
}

fn to_status(st: CertStatus, source: &str, at: Option<DateTime<Utc>>) -> RevStatus {
    match st {
        CertStatus::Good => RevStatus::Good { source: source.into(), at },
        CertStatus::Revoked(t) => RevStatus::Revoked { source: source.into(), at: t },
        CertStatus::Unknown => RevStatus::Unknown(format!("{source}: máy chủ không biết chứng thư này")),
    }
}

/// Đọc một OCSPResponse: trạng thái của `cert` và thời điểm `producedAt`.
/// Lỗi nếu phản hồi không nói về chứng thư này hoặc chữ ký không đúng.
fn ocsp_status(
    body: &[u8],
    cert: &RawCert,
    issuer: &RawCert,
    issuer_der: &[u8],
    pool: &[Vec<u8>],
) -> Result<(CertStatus, Option<DateTime<Utc>>)> {
    let parts = asn1::parse(body)?.children()?;
    if parts.first().and_then(|s| s.value.first().copied()) != Some(0) {
        bail!("máy chủ OCSP báo lỗi");
    }
    let rb = asn1::parse(parts.get(1).ok_or_else(|| anyhow!("OCSP rỗng"))?.value)?.children()?;
    let basic = asn1::parse(rb.get(1).ok_or_else(|| anyhow!("OCSP rỗng"))?.value)?;
    let b = basic.children()?;
    let (tbs, alg, sig) = match (b.first(), b.get(1), b.get(2)) {
        (Some(t), Some(a), Some(s)) if s.tag == tag::BIT_STRING => (t, a, s.value.get(1..).unwrap_or_default()),
        _ => bail!("phản hồi OCSP thiếu phần ký"),
    };
    let fields = tbs.children()?;
    let produced = fields.iter().find(|t| t.tag == tag::GENERALIZED_TIME);
    let responses = fields
        .iter()
        .filter(|t| t.tag == tag::SEQUENCE)
        .find(|t| t.children().is_ok_and(|c| c.first().is_some_and(|f| f.tag == tag::SEQUENCE)))
        .ok_or_else(|| anyhow!("OCSP thiếu responses"))?;

    let mut found = None;
    for single in responses.children()? {
        let f = single.children()?;
        let Some(id) = f.first().and_then(|c| c.children().ok()) else { continue };
        if id.get(3).map(|s| strip_zero(s.value)) != Some(strip_zero(&cert.serial)) {
            continue;
        }
        // issuerKeyHash phải là của CA cấp trên (cùng số hiệu, khác CA thì bỏ).
        if let (Some(alg), Some(key_hash)) = (id.first(), id.get(2))
            && let Ok(h) = HashAlg::from_alg_id(alg)
            && h.digest(&[&issuer.public_key]) != key_hash.value
        {
            continue;
        }
        found = Some(match f.get(1).map(|s| s.tag) {
            Some(0x80) => CertStatus::Good,
            Some(0xA1) => {
                let info = f[1].children().unwrap_or_default();
                CertStatus::Revoked(time(info.first()))
            }
            _ => CertStatus::Unknown,
        });
        break;
    }
    let status = found.ok_or_else(|| anyhow!("phản hồi OCSP không nói về chứng thư này"))?;

    // Người ký phản hồi: chính CA, hoặc máy chủ OCSP được CA cấp chứng thư
    // *riêng cho việc đó* (EKU OCSPSigning). Chứng thư thường do cùng CA cấp
    // (kể cả của người ký đang được kiểm) không có quyền này — nếu không, người
    // ký tự ký phản hồi "chưa thu hồi" cho chính mình.
    let mut candidates: Vec<Vec<u8>> = vec![issuer_der.to_vec()];
    if let Some(c) = b.iter().find(|t| t.tag == 0xA0)
        && let Ok(seq) = asn1::parse(c.value)
    {
        candidates.extend(seq.children()?.iter().map(|t| t.raw.to_vec()));
    }
    candidates.extend(pool.iter().cloned());
    let signed = candidates.iter().any(|c| {
        let from_ca = c.as_slice() == issuer_der
            || RawCert::parse(c)
                .is_ok_and(|r| r.eku.iter().any(|o| o == OID_EKU_OCSP_SIGNING) && issued_by(&r, issuer_der));
        from_ca && verify_signed(tbs.raw, alg.raw, sig, c).unwrap_or(false)
    });
    if !signed {
        bail!("chữ ký của phản hồi OCSP không hợp lệ");
    }
    Ok((status, time(produced)))
}

/// Đọc một CRL của CA cấp trên: trạng thái của `cert` và `thisUpdate`.
fn crl_status(der: &[u8], cert: &RawCert, issuer_der: &[u8]) -> Result<(CertStatus, Option<DateTime<Utc>>)> {
    let list = asn1::parse(der)?;
    let parts = list.children()?;
    let (tbs, alg, sig) = match (parts.first(), parts.get(1), parts.get(2)) {
        (Some(t), Some(a), Some(s)) if s.tag == tag::BIT_STRING => (t, a, s.value.get(1..).unwrap_or_default()),
        _ => bail!("CRL thiếu phần ký"),
    };
    let f = tbs.children()?;
    let mut it = f.iter().peekable();
    if it.peek().is_some_and(|t| t.tag == tag::INTEGER) {
        it.next();
    }
    it.next(); // signature
    let issuer = it.next().ok_or_else(|| anyhow!("CRL thiếu issuer"))?;
    if issuer.raw != cert.issuer.as_slice() {
        bail!("CRL không phải của CA cấp trên");
    }
    if !verify_signed(tbs.raw, alg.raw, sig, issuer_der)? {
        bail!("chữ ký của CRL không hợp lệ");
    }
    let this_update = it.next();
    let want = strip_zero(&cert.serial);
    for t in it.filter(|t| t.tag == tag::SEQUENCE) {
        for entry in t.children()? {
            let e = entry.children()?;
            if e.first().map(|s| strip_zero(s.value)) == Some(want) {
                return Ok((CertStatus::Revoked(time(e.get(1))), time(this_update)));
            }
        }
    }
    Ok((CertStatus::Good, time(this_update)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_signature_and_revocation_date() {
        // CRL do OpenSSL tạo (CA thử tự ký): 0x2002 bị thu hồi, 0x1001 thì không.
        let crl = include_bytes!("../../tests/fixtures/verify/crl.der").to_vec();
        let ca = include_bytes!("../../tests/fixtures/verify/ca.der");
        let good = include_bytes!("../../tests/fixtures/verify/good.der");
        let revoked = include_bytes!("../../tests/fixtures/verify/revoked.der");
        let st = check(good, Some(ca), &[], std::slice::from_ref(&crl), &[], false);
        assert!(matches!(st, RevStatus::Good { .. }), "{st:?}");
        let st = check(revoked, Some(ca), &[], std::slice::from_ref(&crl), &[], false);
        assert!(matches!(st, RevStatus::Revoked { at: Some(_), .. }), "{st:?}");
        // Sửa một byte trong CRL: chữ ký hỏng → không tin, không có mạng → chưa rõ.
        let mut bad = crl.clone();
        let n = bad.len();
        bad[n - 5] ^= 1;
        assert!(matches!(check(revoked, Some(ca), &[], &[bad], &[], false), RevStatus::Unknown(_)));
    }

    #[test]
    fn ocsp_signed_by_the_signer_itself_is_rejected() {
        // Người ký tự ký phản hồi "good" cho chứng thư của mình: cùng CA cấp,
        // nhưng không có EKU OCSPSigning nên không được phép ký phản hồi.
        let ca = include_bytes!("../../tests/fixtures/verify/ocsp-ca.der");
        let signer = include_bytes!("../../tests/fixtures/verify/ocsp-signer.der");
        let forged = include_bytes!("../../tests/fixtures/verify/ocsp-forged.der").to_vec();
        // Chứng thư người ký cũng nằm trong `pool` như khi kiểm một PDF thật.
        let pool = vec![signer.to_vec()];
        let st = check(signer, Some(ca), &[forged], &[], &pool, false);
        assert!(matches!(st, RevStatus::Unknown(_)), "{st:?}");
    }

    #[test]
    fn ocsp_from_delegated_responder_is_accepted() {
        // Máy chủ OCSP do CA cấp chứng thư có EKU OCSPSigning: phản hồi hợp lệ.
        let ca = include_bytes!("../../tests/fixtures/verify/ocsp-ca.der");
        let signer = include_bytes!("../../tests/fixtures/verify/ocsp-signer.der");
        let delegated = include_bytes!("../../tests/fixtures/verify/ocsp-delegated.der").to_vec();
        let st = check(signer, Some(ca), &[delegated], &[], &[], false);
        assert!(matches!(st, RevStatus::Good { .. }), "{st:?}");
    }
}
