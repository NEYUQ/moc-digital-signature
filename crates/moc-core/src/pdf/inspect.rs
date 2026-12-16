//! Đọc cấu trúc PDF: hình học trang, số chữ ký đã có.

use anyhow::{Context, Result, anyhow};
use lopdf::encryption::EncryptionState;
use lopdf::{Dictionary, Document, Object, ObjectId, Permissions};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageGeom {
    /// Hộp hiển thị (CropBox, nếu không có thì MediaBox): llx, lly, urx, ury.
    pub bbox: [f32; 4],
    pub rotate: i32,
}

impl PageGeom {
    pub fn width(&self) -> f32 {
        self.bbox[2] - self.bbox[0]
    }
    pub fn height(&self) -> f32 {
        self.bbox[3] - self.bbox[1]
    }
}

#[derive(Clone, Debug)]
pub struct PdfInfo {
    pub pages: Vec<PageGeom>,
    pub signature_count: usize,
    /// Tệp được mã hoá (có mật khẩu người dùng hoặc chỉ mật khẩu chủ sở hữu).
    pub encrypted: bool,
    /// Mở được nhưng chủ sở hữu cấm thêm chữ ký — cần mật khẩu chủ sở hữu.
    pub restricted: bool,
}

/// Lỗi về mật khẩu PDF — giao diện bắt riêng để hỏi người dùng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    #[error("tệp PDF có mật khẩu — hãy nhập mật khẩu để mở")]
    Required,
    #[error("mật khẩu PDF không đúng")]
    Incorrect,
    #[error("tệp PDF bị chủ sở hữu cấm thêm chữ ký — hãy nhập mật khẩu chủ sở hữu (owner)")]
    Restricted,
}

/// Trạng thái mã hoá của tệp đã mở bằng mật khẩu.
pub(crate) struct Encryption {
    pub state: EncryptionState,
    /// Đối tượng từ điển `/Encrypt` — ghi lại vào trailer của bản cập nhật.
    pub encrypt_ref: ObjectId,
    /// Mở bằng mật khẩu chủ sở hữu (không bị giới hạn quyền).
    pub owner: bool,
}

impl Encryption {
    /// Quyền ký: chủ sở hữu, hoặc tệp cho phép chú thích / điền biểu mẫu.
    pub fn may_sign(&self) -> bool {
        self.owner || self.state.permissions().intersects(Permissions::ANNOTABLE | Permissions::FILLABLE)
    }
}

pub(crate) struct Loaded {
    pub doc: Document,
    pub enc: Option<Encryption>,
}

/// Đổi `/Encrypt` (khoá trailer) thành `/EncrypX` — cùng độ dài nên không
/// lệch vị trí nào. lopdf 0.38 chỉ tự giải mã khi mật khẩu người dùng rỗng;
/// giấu khoá đi để nó đọc mọi đối tượng như tệp thường, rồi ta tự giải mã
/// với mật khẩu thật. Trả về `false` nếu tệp không có `/Encrypt`.
fn hide_encrypt(buf: &mut [u8]) -> bool {
    const KEY: &[u8] = b"/Encrypt";
    let mut found = false;
    let mut i = 0;
    while let Some(p) = buf[i..].windows(KEY.len()).position(|w| w == KEY) {
        let at = i + p;
        let next = buf.get(at + KEY.len()).copied().unwrap_or(b' ');
        // `/EncryptMetadata` là khoá khác — chỉ đổi khi sau tên là ký tự phân cách.
        if !next.is_ascii_alphanumeric() && next != b'_' {
            buf[at + KEY.len() - 1] = b'X';
            found = true;
        }
        i = at + KEY.len();
    }
    found
}

const PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00,
    0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

/// PDF 32000 Thuật toán 7: từ mật khẩu chủ sở hữu lấy lại mật khẩu người dùng
/// (đã đệm đủ 32 byte) — chỉ cho bộ bảo mật chuẩn R2–R4.
fn user_password_from_owner(doc: &Document, encrypt_ref: ObjectId, owner: &str) -> Result<Vec<u8>> {
    use md5::{Digest, Md5};
    let dict = doc.get_dictionary(encrypt_ref)?;
    let r = dict.get(b"R")?.as_i64()?;
    let o = dict.get(b"O")?.as_str()?.to_vec();
    let n = if r >= 3 { (dict.get(b"Length").and_then(|l| l.as_i64()).unwrap_or(40) / 8) as usize } else { 5 };
    let pw = owner.as_bytes();
    let len = pw.len().min(32);
    let mut h = Md5::new();
    h.update(&pw[..len]);
    h.update(&PAD[..32 - len]);
    let mut hash = h.finalize();
    if r >= 3 {
        for _ in 0..50 {
            hash = Md5::digest(hash);
        }
    }
    let key = &hash[..n.min(16)];
    let mut user = o;
    if r == 2 {
        user = rc4(key, &user);
    } else {
        for i in (0..=19u8).rev() {
            let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
            user = rc4(&k, &user);
        }
    }
    Ok(user)
}

/// Đọc PDF; tệp mã hoá thì giải mã bằng `password` (None = thử mật khẩu rỗng).
pub(crate) fn load(bytes: &[u8], password: Option<&str>) -> Result<Loaded> {
    let mut patched = bytes.to_vec();
    if !hide_encrypt(&mut patched) {
        let doc = Document::load_mem(bytes).context("không đọc được tệp PDF (tệp hỏng?)")?;
        return Ok(Loaded { doc, enc: None });
    }
    let mut doc = Document::load_mem(&patched).context("không đọc được tệp PDF (tệp hỏng?)")?;
    let Some(enc_obj) = doc.trailer.remove(b"EncrypX") else {
        // Chỉ thấy chữ "/Encrypt" ở chỗ khác (vd. trong một chuỗi) — tệp thường.
        let doc = Document::load_mem(bytes).context("không đọc được tệp PDF (tệp hỏng?)")?;
        return Ok(Loaded { doc, enc: None });
    };
    let encrypt_ref = enc_obj
        .as_reference()
        .map_err(|_| anyhow!("PDF ghi từ điển mã hoá trực tiếp trong trailer — Mộc chưa hỗ trợ dạng này"))?;
    doc.trailer.set("Encrypt", Object::Reference(encrypt_ref));
    let filter = doc.get_dictionary(encrypt_ref).ok().and_then(|d| d.get(b"Filter").ok()?.as_name().ok());
    if filter != Some(b"Standard".as_slice()) {
        anyhow::bail!("PDF được bảo vệ bằng chứng thư/DRM (không phải mật khẩu) — Mộc chưa hỗ trợ");
    }

    let pw = password.unwrap_or("");
    if doc.authenticate_password(pw).is_err() {
        return Err(anyhow!(if pw.is_empty() { PasswordError::Required } else { PasswordError::Incorrect }));
    }
    let owner = doc.authenticate_owner_password(pw).is_ok();
    // /Contents của từ điển chữ ký không được mã hoá (PDF 32000 §7.6.1) nhưng
    // lopdf vẫn giải mã nó — với AES thì báo lỗi đệm. Mộc không cần đọc giá
    // trị này nên bỏ đi trước khi giải mã.
    for obj in doc.objects.values_mut() {
        if let Object::Dictionary(d) = obj
            && d.has(b"ByteRange")
        {
            d.remove(b"Contents");
        }
    }
    let revision = doc.get_dictionary(encrypt_ref).ok().and_then(|d| d.get(b"R").ok()?.as_i64().ok()).unwrap_or(0);
    let res = if owner && revision <= 4 {
        // lopdf (R2–R4) tính khoá tệp như thể đây là mật khẩu người dùng —
        // sai với mật khẩu chủ sở hữu. Khôi phục mật khẩu người dùng trước.
        let user = user_password_from_owner(&doc, encrypt_ref, pw)?;
        doc.decrypt_raw(user)
    } else {
        doc.decrypt(pw)
    };
    res.map_err(|e| anyhow!("không giải mã được PDF: {e}"))?;
    let state = doc.encryption_state.clone().ok_or_else(|| anyhow!("không giải mã được PDF"))?;
    Ok(Loaded { doc, enc: Some(Encryption { state, encrypt_ref, owner }) })
}

pub(crate) fn inherited<'a>(doc: &'a Document, mut dict: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    for _ in 0..32 {
        if let Ok(v) = dict.get(key) {
            return Some(v);
        }
        let parent = dict.get(b"Parent").ok()?.as_reference().ok()?;
        dict = doc.get_object(parent).ok()?.as_dict().ok()?;
    }
    None
}

pub(crate) fn resolve<'a>(doc: &'a Document, o: &'a Object) -> &'a Object {
    doc.dereference(o).map(|(_, o)| o).unwrap_or(o)
}

pub(crate) fn num(o: &Object) -> f32 {
    match o {
        Object::Integer(i) => *i as f32,
        Object::Real(r) => *r,
        _ => 0.0,
    }
}

pub(crate) fn page_geom(doc: &Document, page: &Dictionary) -> PageGeom {
    let rect = |key: &[u8]| -> Option<[f32; 4]> {
        let o = resolve(doc, inherited(doc, page, key)?);
        let a = o.as_array().ok()?;
        if a.len() != 4 {
            return None;
        }
        let v: Vec<f32> = a.iter().map(|x| num(resolve(doc, x))).collect();
        Some([v[0].min(v[2]), v[1].min(v[3]), v[0].max(v[2]), v[1].max(v[3])])
    };
    let bbox = rect(b"CropBox").or_else(|| rect(b"MediaBox")).unwrap_or([0.0, 0.0, 595.0, 842.0]);
    let rotate = inherited(doc, page, b"Rotate").map(|o| num(resolve(doc, o)) as i32).unwrap_or(0).rem_euclid(360);
    PageGeom { bbox, rotate }
}

pub(crate) fn count_signatures(doc: &Document) -> usize {
    let Ok(cat) = doc.catalog() else { return 0 };
    let Some(form) = cat.get(b"AcroForm").ok().map(|o| resolve(doc, o)) else { return 0 };
    let Ok(form) = form.as_dict() else { return 0 };
    let Some(fields) = form.get(b"Fields").ok().map(|o| resolve(doc, o)) else { return 0 };
    let Ok(fields) = fields.as_array() else { return 0 };
    fields
        .iter()
        .filter_map(|f| resolve(doc, f).as_dict().ok())
        .filter(|d| d.get(b"FT").and_then(|o| o.as_name()).map(|n| n == b"Sig").unwrap_or(false))
        .filter(|d| d.has(b"V"))
        .count()
}

pub fn inspect(bytes: &[u8]) -> Result<PdfInfo> {
    inspect_with_password(bytes, None)
}

/// Như [`inspect`], với mật khẩu cho tệp mã hoá.
pub fn inspect_with_password(bytes: &[u8], password: Option<&str>) -> Result<PdfInfo> {
    let Loaded { doc, enc } = load(bytes, password)?;
    let pages = doc
        .get_pages()
        .values()
        .filter_map(|id| doc.get_object(*id).ok()?.as_dict().ok().map(|d| page_geom(&doc, d)))
        .collect();
    Ok(PdfInfo {
        pages,
        signature_count: count_signatures(&doc),
        encrypted: enc.is_some(),
        restricted: enc.as_ref().is_some_and(|e| !e.may_sign()),
    })
}
