//! Hoàn thiện chuỗi chứng thư bằng AIA (Authority Information Access).
//!
//! Nhiều máy chỉ có sẵn chứng thư người ký: chứng thư trung gian và gốc
//! của CA (đặc biệt là gốc chuyên dùng của Ban Cơ yếu Chính phủ — VGCA)
//! không nằm trong kho Windows. Chữ ký thiếu chuỗi khiến phần mềm kiểm tra
//! không dựng được đường tin cậy, nên ta tải phần còn thiếu theo địa chỉ
//! caIssuers ghi trong chính chứng thư và nhúng vào CMS.

use super::RawCert;
use crate::asn1::{self, tag};
use anyhow::{Result, anyhow, bail};
use std::io::Read;
use std::time::Duration;

const MAX_DEPTH: usize = 5;

/// Bổ sung chứng thư cấp trên còn thiếu vào `chain`. Trả về số chứng thư
/// đã thêm. Lỗi mạng không làm hỏng chuỗi hiện có.
pub fn complete_chain(leaf: &[u8], chain: &mut Vec<Vec<u8>>) -> Result<usize> {
    let mut added = 0;
    let mut current = RawCert::parse(leaf)?;
    for _ in 0..MAX_DEPTH {
        if current.issuer == current.subject {
            break; // tới gốc
        }
        if let Some(parent) = chain.iter().find_map(|c| RawCert::parse(c).ok().filter(|p| p.subject == current.issuer))
        {
            current = parent;
            continue;
        }
        let parent_der = fetch_issuer(&current)?;
        let parent = RawCert::parse(&parent_der)?;
        chain.push(parent_der);
        added += 1;
        current = parent;
    }
    Ok(added)
}

fn fetch_issuer(cert: &RawCert) -> Result<Vec<u8>> {
    if cert.ca_issuers.is_empty() {
        bail!("chứng thư không ghi địa chỉ tải CA cấp trên");
    }
    let agent =
        ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(5)).timeout(Duration::from_secs(15)).build();
    let mut last_err = anyhow!("không tải được CA cấp trên");
    for url in &cert.ca_issuers {
        let body = match agent.get(url).call() {
            Ok(r) => {
                let mut b = Vec::new();
                r.into_reader().take(1 << 20).read_to_end(&mut b)?;
                b
            }
            Err(e) => {
                last_err = anyhow!("{url}: {e}");
                continue;
            }
        };
        for der in certificates_in(&body) {
            if RawCert::parse(&der).is_ok_and(|p| p.subject == cert.issuer) {
                return Ok(der);
            }
        }
        last_err = anyhow!("{url}: không có chứng thư khớp");
    }
    Err(last_err)
}

/// Lấy chứng thư từ DER, PEM hoặc PKCS#7 "certs-only" (.p7c).
fn certificates_in(body: &[u8]) -> Vec<Vec<u8>> {
    if body.starts_with(b"-----BEGIN") {
        return pem_blocks(body);
    }
    if RawCert::parse(body).is_ok() {
        return vec![body.to_vec()];
    }
    pkcs7_certs(body).unwrap_or_default()
}

/// Chứng thư trong một ContentInfo(SignedData) — PKCS#7 .p7c, TimeStampToken.
pub(crate) fn pkcs7_certs(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let ci = asn1::parse(body)?.children()?;
    let sd = asn1::parse(ci.get(1).ok_or_else(|| anyhow!("không phải PKCS#7"))?.value)?;
    let certs = sd.children()?.into_iter().find(|t| t.tag == 0xA0).ok_or_else(|| anyhow!("không có chứng thư"))?;
    let mut out = Vec::new();
    let mut rest = certs.value;
    while !rest.is_empty() {
        let t = asn1::parse(rest)?;
        if t.tag == tag::SEQUENCE {
            out.push(t.raw.to_vec());
        }
        rest = &rest[t.raw.len()..];
    }
    Ok(out)
}

fn pem_blocks(body: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(body);
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|b| b.split("-----END CERTIFICATE-----").next())
        .filter_map(base64)
        .collect()
}

/// Base64 bỏ qua khoảng trắng (thân khối PEM).
pub(crate) fn base64(s: &str) -> Option<Vec<u8>> {
    base64_decode(&s.chars().filter(|c| !c.is_whitespace()).collect::<String>())
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.trim_end_matches('=').as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        assert_eq!(base64_decode("TcO0Yw==").unwrap(), "Môc".as_bytes());
        assert_eq!(base64_decode("YWJj").unwrap(), b"abc");
    }
}
