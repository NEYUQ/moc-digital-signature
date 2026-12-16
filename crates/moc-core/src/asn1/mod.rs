//! Bộ mã hoá / giải mã DER tối giản, đủ dùng cho X.509 và CMS.
//!
//! Tự viết thay vì dùng crate ngoài để kiểm soát chính xác từng byte
//! (chữ ký số rất nhạy với cách mã hoá: chỉ lệch một byte là hỏng).

use anyhow::{Result, bail};

pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0C;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const T61_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const BMP_STRING: u8 = 0x1E;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

// ---------------------------------------------------------------- ghi

pub fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(tag::SEQUENCE, &parts.concat())
}

/// SET OF theo DER: các phần tử phải được sắp theo thứ tự byte.
pub fn set_of(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    tlv(tag::SET, &parts.concat())
}

pub fn octet_string(v: &[u8]) -> Vec<u8> {
    tlv(tag::OCTET_STRING, v)
}

pub fn null() -> Vec<u8> {
    vec![tag::NULL, 0]
}

pub fn small_int(v: u8) -> Vec<u8> {
    vec![tag::INTEGER, 1, v]
}

/// INTEGER không dấu từ chuỗi byte big-endian (dùng cho r, s của ECDSA).
pub fn unsigned_int(bytes: &[u8]) -> Vec<u8> {
    let mut b: &[u8] = bytes;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    let mut v = Vec::with_capacity(b.len() + 1);
    if b.first().is_some_and(|x| x & 0x80 != 0) {
        v.push(0);
    }
    v.extend_from_slice(b);
    tlv(tag::INTEGER, &v)
}

/// Bọc tường minh: [n] EXPLICIT (constructed, context-specific).
pub fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xA0 | n, inner)
}

pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|s| s.parse().unwrap()).collect();
    let mut body = Vec::new();
    push_base128(arcs[0] * 40 + arcs[1], &mut body);
    for a in &arcs[2..] {
        push_base128(*a, &mut body);
    }
    tlv(tag::OID, &body)
}

fn push_base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = vec![(v & 0x7f) as u8];
    v >>= 7;
    while v > 0 {
        tmp.push(0x80 | (v & 0x7f) as u8);
        v >>= 7;
    }
    tmp.reverse();
    out.extend(tmp);
}

pub fn utc_time(t: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    tlv(tag::UTC_TIME, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
}

// ---------------------------------------------------------------- đọc

/// Một phần tử DER đã tách: thẻ, toàn bộ byte gốc, và phần giá trị.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub raw: &'a [u8],
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn children(&self) -> Result<Vec<Tlv<'a>>> {
        let mut r = Reader::new(self.value);
        let mut out = Vec::new();
        while !r.is_empty() {
            out.push(r.read()?);
        }
        Ok(out)
    }

    pub fn oid_string(&self) -> String {
        decode_oid(self.value)
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn read(&mut self) -> Result<Tlv<'a>> {
        let start = self.pos;
        let d = self.data;
        if start + 2 > d.len() {
            bail!("DER: hết dữ liệu");
        }
        let tag = d[start];
        if tag & 0x1f == 0x1f {
            bail!("DER: không hỗ trợ thẻ nhiều byte");
        }
        let mut p = start + 1;
        let first = d[p] as usize;
        p += 1;
        let len = if first < 0x80 {
            first
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 4 || p + n > d.len() {
                bail!("DER: độ dài không hợp lệ");
            }
            let mut l = 0usize;
            for &b in &d[p..p + n] {
                l = (l << 8) | b as usize;
            }
            p += n;
            l
        };
        if p + len > d.len() {
            bail!("DER: phần tử vượt quá dữ liệu");
        }
        self.pos = p + len;
        Ok(Tlv { tag, raw: &d[start..p + len], value: &d[p..p + len] })
    }
}

pub fn parse(data: &[u8]) -> Result<Tlv<'_>> {
    Reader::new(data).read()
}

pub fn decode_oid(v: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut acc = 0u64;
    for &b in v {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (acc / 40).min(2);
                arcs.push(first);
                arcs.push(acc - first * 40);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    arcs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")
}

/// Giải mã các kiểu chuỗi thường gặp trong tên X.509.
pub fn decode_string(t: &Tlv) -> String {
    match t.tag {
        tag::BMP_STRING => {
            let u: Vec<u16> = t.value.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&u)
        }
        tag::T61_STRING => t.value.iter().map(|&b| b as char).collect(),
        _ => String::from_utf8_lossy(t.value).into_owned(),
    }
}

pub fn decode_time(t: &Tlv) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::NaiveDateTime;
    let s = std::str::from_utf8(t.value).ok()?;
    let s = s.trim_end_matches('Z');
    let naive = match t.tag {
        tag::UTC_TIME => {
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            let full = format!("{}{}", if yy >= 50 { 19 } else { 20 }, s);
            NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").ok()?
        }
        tag::GENERALIZED_TIME => NaiveDateTime::parse_from_str(s.get(0..14)?, "%Y%m%d%H%M%S").ok()?,
        _ => return None,
    };
    Some(naive.and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip() {
        for o in ["1.2.840.113549.1.7.2", "2.5.4.3", "1.2.840.10045.4.3.2"] {
            let enc = oid(o);
            assert_eq!(decode_oid(parse(&enc).unwrap().value), o);
        }
    }

    #[test]
    fn long_length() {
        let v = vec![7u8; 300];
        let enc = octet_string(&v);
        assert_eq!(&enc[..4], &[0x04, 0x82, 0x01, 0x2C]);
        assert_eq!(parse(&enc).unwrap().value.len(), 300);
    }

    #[test]
    fn unsigned_int_padding() {
        assert_eq!(unsigned_int(&[0x00, 0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(unsigned_int(&[0x00, 0x00, 0x7f]), vec![2, 1, 0x7f]);
    }
}
