//! Ghi đối tượng PDF và phần đuôi cập nhật tăng dần (xref, trailer).

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Local};
use lopdf::{Dictionary, Object};

pub(crate) fn write_obj(o: &Object, out: &mut Vec<u8>) {
    match o {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Object::Real(r) => out.extend_from_slice(fmt_num(*r).as_bytes()),
        Object::Name(n) => write_name(n, out),
        Object::String(s, _) => {
            out.push(b'<');
            for b in s {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            out.push(b'>');
        }
        Object::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_obj(x, out);
            }
            out.push(b']');
        }
        Object::Dictionary(d) => write_dict(d, out),
        Object::Stream(s) => {
            let mut d = s.dict.clone();
            d.set("Length", Object::Integer(s.content.len() as i64));
            write_dict(&d, out);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&s.content);
            out.extend_from_slice(b"\nendstream");
        }
        Object::Reference((id, g)) => out.extend_from_slice(format!("{id} {g} R").as_bytes()),
    }
}

pub(crate) fn write_name(n: &[u8], out: &mut Vec<u8>) {
    out.push(b'/');
    for &b in n {
        if b <= b' ' || b >= 0x7f || b"#()<>[]{}/%".contains(&b) {
            out.extend_from_slice(format!("#{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
}

pub(crate) fn write_dict(d: &Dictionary, out: &mut Vec<u8>) {
    out.extend_from_slice(b"<<");
    for (k, v) in d.iter() {
        write_name(k, out);
        out.push(b' ');
        write_obj(v, out);
    }
    out.extend_from_slice(b">>");
}

pub(crate) fn fmt_num(v: f32) -> String {
    let s = format!("{v:.3}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-0" { "0".into() } else { s.to_string() }
}

/// Chuỗi văn bản PDF dạng UTF-16BE có BOM, viết hex.
pub(crate) fn text_string(s: &str) -> String {
    let mut out = String::from("<FEFF");
    for u in s.encode_utf16() {
        out.push_str(&format!("{u:04X}"));
    }
    out.push('>');
    out
}

pub(crate) fn pdf_date(t: &DateTime<Local>) -> String {
    let off = t.offset().local_minus_utc();
    let sign = if off >= 0 { '+' } else { '-' };
    let off = off.abs();
    format!("D:{}{}{:02}'{:02}'", t.format("%Y%m%d%H%M%S"), sign, off / 3600, (off % 3600) / 60)
}

pub(crate) struct Writer {
    pub(crate) out: Vec<u8>,
    pub(crate) xref: Vec<(u32, usize)>,
    pub(crate) next_id: u32,
    /// Vị trí của `%PDF-` trong tệp. Vị trí ghi trong xref tính từ đây.
    pub(crate) base: usize,
}

impl Writer {
    pub(crate) fn alloc(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
    pub(crate) fn begin(&mut self, id: u32) {
        self.xref.push((id, self.offset()));
        self.out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
    }
    /// Vị trí hiện tại theo cách tính của tệp (tương đối với `%PDF-`).
    pub(crate) fn offset(&self) -> usize {
        self.out.len() - self.base
    }

    pub(crate) fn end(&mut self) {
        self.out.extend_from_slice(b"\nendobj\n");
    }
    pub(crate) fn obj_bytes(&mut self, id: u32, body: &[u8]) {
        self.begin(id);
        self.out.extend_from_slice(body);
        self.end();
    }
    pub(crate) fn obj(&mut self, id: u32, o: &Object) {
        self.begin(id);
        write_obj(o, &mut self.out);
        self.end();
    }
}

pub(crate) fn find_startxref(bytes: &[u8]) -> Result<usize> {
    let tail_start = bytes.len().saturating_sub(2048);
    let tail = &bytes[tail_start..];
    let pos = tail.windows(9).rposition(|w| w == b"startxref").ok_or_else(|| anyhow!("PDF thiếu startxref"))?;
    let rest = &tail[pos + 9..];
    let digits: String = rest
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .take_while(|b| b.is_ascii_digit())
        .map(|&b| b as char)
        .collect();
    digits.parse().context("startxref không hợp lệ")
}

pub(crate) fn group_runs(sorted: &[(u32, usize)]) -> Vec<&[(u32, usize)]> {
    let mut groups = Vec::new();
    let mut start = 0;
    for i in 1..=sorted.len() {
        if i == sorted.len() || sorted[i].0 != sorted[i - 1].0 + 1 {
            groups.push(&sorted[start..i]);
            start = i;
        }
    }
    groups
}

/// Vị trí của tiêu đề `%PDF-`. Thường là 0, nhưng một số công cụ xuất tệp có
/// vài byte thừa phía trước; khi đó mọi vị trí trong tệp được tính từ tiêu đề.
pub(crate) fn header_offset(bytes: &[u8]) -> usize {
    bytes.iter().take(1024).collect::<Vec<_>>().windows(5).position(|w| w.iter().copied().eq(b"%PDF-")).unwrap_or(0)
}
