//! Ghi đối tượng PDF và phần đuôi cập nhật tăng dần (xref, trailer).

use super::crypt;
use super::inspect::{Loaded, load};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Local};
use lopdf::encryption::EncryptionState;
use lopdf::{Dictionary, Object, ObjectId};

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
    /// Tệp có mật khẩu: chuỗi và stream của đối tượng mới phải được mã hoá.
    pub(crate) enc: Option<EncryptionState>,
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
    /// Ghi thân đối tượng do Mộc sinh (mã hoá nếu tệp có mật khẩu).
    pub(crate) fn obj_bytes(&mut self, id: u32, body: &[u8]) -> Result<()> {
        let body = match &self.enc {
            Some(st) => crypt::encrypt_body(st, id, body)?,
            None => body.to_vec(),
        };
        self.begin(id);
        self.out.extend_from_slice(&body);
        self.end();
        Ok(())
    }
    pub(crate) fn obj(&mut self, id: u32, o: &Object) -> Result<()> {
        let o = match &self.enc {
            Some(st) => crypt::encrypt_obj(st, id, o)?,
            None => o.clone(),
        };
        self.begin(id);
        write_obj(&o, &mut self.out);
        self.end();
        Ok(())
    }
    /// Một đoạn từ điển viết tay (không có stream) của đối tượng `id`.
    pub(crate) fn seal(&self, id: u32, frag: &[u8]) -> Result<Vec<u8>> {
        match &self.enc {
            Some(st) => crypt::encrypt_strings(st, id, frag),
            None => Ok(frag.to_vec()),
        }
    }
}

/// Một lần cập nhật tăng dần: ghi đối tượng vào `w`, rồi [`Update::finish`]
/// nối bảng xref (cùng kiểu với tệp gốc) và trailer có `/Prev`.
pub(crate) struct Update {
    pub(crate) w: Writer,
    pub(crate) prev: usize,
    pub(crate) root_id: ObjectId,
    prev_is_table: bool,
    trailer_extra: String,
}

impl Update {
    /// `bytes` là tệp sẽ nối thêm; `base` là vị trí `%PDF-` trong đó.
    pub(crate) fn new(bytes: &[u8], base: usize, loaded: &Loaded) -> Result<Self> {
        let doc = &loaded.doc;
        let prev = find_startxref(bytes)?;
        let prev_is_table = bytes
            .get(prev + base..)
            .map(|s| {
                let s: Vec<u8> = s.iter().copied().skip_while(|b| b.is_ascii_whitespace()).take(4).collect();
                s == b"xref"
            })
            .unwrap_or(true);
        let root_id = doc.trailer.get(b"Root")?.as_reference().context("trailer thiếu /Root")?;
        let size = doc.trailer.get(b"Size").and_then(|o| o.as_i64()).unwrap_or(0).max(doc.max_id as i64 + 1) as u32;

        let mut trailer_extra = format!("/Root {} {} R", root_id.0, root_id.1);
        if let Ok(info) = doc.trailer.get(b"Info") {
            let mut b = Vec::new();
            write_obj(info, &mut b);
            trailer_extra.push_str(&format!(" /Info {}", String::from_utf8_lossy(&b)));
        }
        if let Ok(idarr) = doc.trailer.get(b"ID") {
            let mut b = Vec::new();
            write_obj(idarr, &mut b);
            trailer_extra.push_str(&format!(" /ID {}", String::from_utf8_lossy(&b)));
        }
        if let Some(e) = &loaded.enc {
            if !doc.trailer.has(b"ID") {
                bail!("PDF mã hoá nhưng thiếu /ID — tệp hỏng");
            }
            trailer_extra.push_str(&format!(" /Encrypt {} {} R", e.encrypt_ref.0, e.encrypt_ref.1));
        }

        let mut out = bytes.to_vec();
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        let w =
            Writer { out, xref: Vec::new(), next_id: size, base, enc: loaded.enc.as_ref().map(|e| e.state.clone()) };
        Ok(Self { w, prev, root_id, prev_is_table, trailer_extra })
    }

    /// Nối bảng xref + trailer.
    pub(crate) fn finish(&mut self) {
        let (w, prev, trailer_extra) = (&mut self.w, self.prev, &self.trailer_extra);
        if self.prev_is_table {
            let xref_pos = w.offset();
            let mut entries = w.xref.clone();
            entries.sort();
            let mut s = String::from("xref\n");
            for group in group_runs(&entries) {
                s.push_str(&format!("{} {}\n", group[0].0, group.len()));
                for (_, off) in group {
                    s.push_str(&format!("{off:010} 00000 n\r\n"));
                }
            }
            s.push_str(&format!(
                "trailer\n<< /Size {} {trailer_extra} /Prev {prev} >>\nstartxref\n{xref_pos}\n%%EOF\n",
                w.next_id
            ));
            w.out.extend_from_slice(s.as_bytes());
        } else {
            // Tệp gốc dùng xref stream → bản cập nhật cũng dùng xref stream
            // (không mã hoá, kể cả khi tệp có mật khẩu).
            let xid = w.alloc();
            let xref_pos = w.offset();
            let mut entries = w.xref.clone();
            entries.push((xid, xref_pos));
            entries.sort();
            let mut index = String::new();
            let mut data = Vec::new();
            for group in group_runs(&entries) {
                index.push_str(&format!("{} {} ", group[0].0, group.len()));
                for (_, off) in group {
                    data.push(1u8);
                    data.extend_from_slice(&(*off as u32).to_be_bytes());
                    data.extend_from_slice(&[0, 0]);
                }
            }
            w.xref.push((xid, xref_pos));
            let head = format!(
                "{xid} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2] /Index [{}] {trailer_extra} /Prev {prev} /Length {} >>\nstream\n",
                w.next_id,
                index.trim_end(),
                data.len()
            );
            w.out.extend_from_slice(head.as_bytes());
            w.out.extend_from_slice(&data);
            w.out.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes());
        }
    }

    /// Kiểm phần vừa nối thêm: mọi mục xref mới phải trỏ đúng tới `N 0 obj`,
    /// và tệp phải đọc lại được với cùng số trang.
    pub(crate) fn check(&self, page_count: usize, password: Option<&str>) -> Result<()> {
        let w = &self.w;
        // Bảng xref cũ phải nằm đúng vị trí /Prev theo cùng cách tính vị trí.
        match w.out.get(w.base + self.prev) {
            Some(b'x') | Some(b'0'..=b'9') => {}
            _ => bail!("PDF gốc ghi sai vị trí bảng xref — Mộc chưa xử lý được dạng tệp này"),
        }
        for &(id, off) in &w.xref {
            let at = w.base + off;
            let head = format!("{id} 0 obj");
            if w.out.get(at..at + head.len()) != Some(head.as_bytes()) {
                bail!("lỗi nội bộ khi ghi PDF: đối tượng {id} không nằm ở vị trí đã ghi trong xref");
            }
        }
        let reread = load(&w.out, password).context("lỗi nội bộ: không đọc lại được PDF vừa ghi")?;
        if reread.doc.get_pages().len() != page_count {
            bail!("lỗi nội bộ: PDF vừa ghi có số trang khác tệp gốc");
        }
        Ok(())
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
