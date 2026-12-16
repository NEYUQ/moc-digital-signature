//! Đọc cấu trúc PDF: hình học trang, số chữ ký đã có.

use anyhow::{Context, Result, bail};
use lopdf::{Dictionary, Document, Object};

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
}

pub(crate) fn load(bytes: &[u8]) -> Result<Document> {
    let doc = Document::load_mem(bytes).context("không đọc được tệp PDF (tệp hỏng?)")?;
    if doc.trailer.has(b"Encrypt") || doc.is_encrypted() {
        bail!("tệp PDF đang được đặt mật khẩu/mã hoá — hãy gỡ mật khẩu trước khi ký");
    }
    Ok(doc)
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
    let doc = load(bytes)?;
    let pages = doc
        .get_pages()
        .values()
        .filter_map(|id| doc.get_object(*id).ok()?.as_dict().ok().map(|d| page_geom(&doc, d)))
        .collect();
    Ok(PdfInfo { pages, signature_count: count_signatures(&doc) })
}
