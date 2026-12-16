//! Dấu thời gian RFC 3161 (Time-Stamp Protocol).
//!
//! Gửi giá trị băm của chữ ký tới máy chủ TSA, nhận về TimeStampToken và
//! gắn vào SignerInfo như thuộc tính không ký `id-aa-signatureTimeStampToken`.
//! Chữ ký khi đó đạt mức PAdES B-T / CAdES-T: chứng minh chữ ký tồn tại
//! trước thời điểm TSA xác nhận, kể cả khi chứng thư hết hạn về sau.

use crate::asn1::{self, Tlv, octet_string, oid, seq, tag, tlv};
use crate::x509::Vendor;
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::time::Duration;

const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

/// Máy chủ TSA gợi ý. Người dùng có thể nhập địa chỉ khác trong Cài đặt.
pub const TSA_PRESETS: &[(&str, &str)] = &[
    ("VGCA — Ban Cơ yếu Chính phủ", "http://tsa.ca.gov.vn"),
    ("DigiCert", "http://timestamp.digicert.com"),
    ("Sectigo", "http://timestamp.sectigo.com"),
    ("GlobalSign", "http://timestamp.globalsign.com/tsa/r6advanced1"),
];

/// TSA nên dùng cho chứng thư của từng nhà cung cấp (chỉ ghi những máy
/// chủ đã thử chạy được). Người dùng bổ sung/ghi đè trong Cài đặt.
pub const VENDOR_TSA: &[(Vendor, &str)] = &[(Vendor::Vgca, "http://tsa.ca.gov.vn")];

/// TSA mặc định cho chứng thư của nhà cung cấp `v`, nếu Mộc biết.
pub fn tsa_for_vendor(v: Vendor) -> Option<&'static str> {
    VENDOR_TSA.iter().find(|(x, _)| *x == v).map(|(_, u)| *u)
}

/// Kết quả xin dấu thời gian.
#[derive(Clone, Debug)]
pub struct TimeStamp {
    /// TimeStampToken (ContentInfo DER) để nhúng vào chữ ký.
    pub token: Vec<u8>,
    /// Thời điểm TSA xác nhận.
    pub time: DateTime<Utc>,
}

fn nonce() -> [u8; 8] {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos());
    let mut n = h.finish().to_be_bytes();
    n[0] &= 0x7f; // INTEGER dương
    n[0] |= 0x01;
    n
}

/// Dựng TimeStampReq cho một giá trị băm SHA-256.
pub fn build_request(imprint: &[u8; 32], nonce: &[u8]) -> Vec<u8> {
    seq(&[
        &asn1::small_int(1),
        &seq(&[&seq(&[&oid(OID_SHA256)]), &octet_string(imprint)]),
        &tlv(tag::INTEGER, nonce),
        &[tag::BOOLEAN, 1, 0xFF], // certReq: kèm chứng thư của TSA
    ])
}

/// Xin dấu thời gian cho dữ liệu `data` (thường là giá trị chữ ký).
pub fn request(url: &str, data: &[u8]) -> Result<TimeStamp> {
    let imprint: [u8; 32] = Sha256::digest(data).into();
    let nonce = nonce();
    let req = build_request(&imprint, &nonce);

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("Moc/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = agent
        .post(url)
        .set("Content-Type", "application/timestamp-query")
        .send_bytes(&req)
        .map_err(|e| anyhow!("không kết nối được máy chủ dấu thời gian {url}: {e}"))?;
    let mut body = Vec::new();
    resp.into_reader().take(1 << 20).read_to_end(&mut body)?;
    parse_response(&body, &imprint, &nonce)
}

/// Phân tích TimeStampResp và kiểm tra token khớp với yêu cầu.
pub fn parse_response(body: &[u8], imprint: &[u8; 32], nonce: &[u8]) -> Result<TimeStamp> {
    let resp = asn1::parse(body).context("phản hồi TSA không phải DER")?;
    let parts = resp.children()?;
    let status_info = parts.first().ok_or_else(|| anyhow!("phản hồi TSA rỗng"))?;
    let status = status_info.children()?.first().and_then(|s| s.value.last().copied()).unwrap_or(2);
    if status > 1 {
        bail!("máy chủ dấu thời gian từ chối yêu cầu (mã {status})");
    }
    let token = parts.get(1).ok_or_else(|| anyhow!("phản hồi TSA không có token"))?;

    let tst = tst_info(token)?;
    let f = tst.children()?;
    // TSTInfo: version, policy, messageImprint, serialNumber, genTime, …
    let mi = f.get(2).ok_or_else(|| anyhow!("TSTInfo thiếu messageImprint"))?.children()?;
    if mi.get(1).map(|h| h.value) != Some(&imprint[..]) {
        bail!("dấu thời gian không khớp với chữ ký");
    }
    let time = f
        .get(4)
        .and_then(asn1::decode_time)
        .or_else(|| f.get(4).and_then(generalized_with_fraction))
        .ok_or_else(|| anyhow!("TSTInfo thiếu thời gian"))?;
    let returned_nonce = f.iter().skip(5).find(|t| t.tag == tag::INTEGER).map(|t| t.value);
    if let Some(n) = returned_nonce
        && strip_zero(n) != strip_zero(nonce)
    {
        bail!("nonce của dấu thời gian không khớp");
    }
    Ok(TimeStamp { token: token.raw.to_vec(), time })
}

fn strip_zero(b: &[u8]) -> &[u8] {
    let mut b = b;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    b
}

/// GeneralizedTime có phần lẻ giây (YYYYMMDDHHMMSS.fffZ).
fn generalized_with_fraction(t: &Tlv) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(t.value).ok()?;
    let head = s.get(0..14)?;
    chrono::NaiveDateTime::parse_from_str(head, "%Y%m%d%H%M%S").ok().map(|n| n.and_utc())
}

/// Lấy TSTInfo từ TimeStampToken (ContentInfo → SignedData → eContent).
fn tst_info<'a>(token: &Tlv<'a>) -> Result<Tlv<'a>> {
    let ci = token.children()?;
    let sd = ci.get(1).ok_or_else(|| anyhow!("token thiếu SignedData"))?; // [0] EXPLICIT
    let sd = asn1::parse(sd.value)?;
    let encap = sd
        .children()?
        .into_iter()
        .find(|t| {
            t.tag == tag::SEQUENCE
                && t.children().ok().and_then(|c| c.first().map(|o| o.oid_string())).as_deref() == Some(OID_TST_INFO)
        })
        .ok_or_else(|| anyhow!("token không chứa TSTInfo"))?;
    let econtent = encap.children()?.get(1).copied().ok_or_else(|| anyhow!("TSTInfo rỗng"))?; // [0] EXPLICIT
    let octets = asn1::parse(econtent.value)?;
    asn1::parse(octets.value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_shape() {
        let req = build_request(&[7u8; 32], &[1, 2, 3]);
        let t = asn1::parse(&req).unwrap();
        let c = t.children().unwrap();
        assert_eq!(c.len(), 4);
        assert_eq!(c[1].children().unwrap()[1].value, &[7u8; 32]);
    }
}
