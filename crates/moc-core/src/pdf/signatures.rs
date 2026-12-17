//! Tìm các chữ ký đã có trong PDF để kiểm tra: từ điển chữ ký, đoạn
//! ByteRange, giá trị `/Contents` (đọc thẳng từ byte của tệp), các lần cập
//! nhật sau chữ ký, và dữ liệu xác thực dài hạn trong `/DSS`.

use super::inspect::{load, resolve};
use super::serialize::header_offset;
use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use lopdf::{Dictionary, Document, Object, ObjectId};
use std::collections::{HashMap, HashSet};

/// Một chữ ký (hoặc dấu thời gian tài liệu) trong PDF.
#[derive(Clone, Debug)]
pub struct PdfSignature {
    /// Tên trường chữ ký (`/T`), nếu thuộc một trường.
    pub field: Option<String>,
    /// Trang đặt con dấu (đếm từ 1), nếu có hình hiển thị.
    pub page: Option<usize>,
    pub sub_filter: String,
    /// `/Type /DocTimeStamp` hoặc SubFilter `ETSI.RFC3161`.
    pub doc_timestamp: bool,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    /// `/M` — giờ ký người ký khai (không được chứng thực).
    pub time: Option<DateTime<Utc>>,
    /// ByteRange theo vị trí tuyệt đối trong tệp: (đầu, độ dài) × 2.
    pub ranges: [(usize, usize); 2],
    /// CMS (DER) đọc từ chỗ trống giữa hai đoạn.
    pub contents: Vec<u8>,
    /// Lỗi cấu trúc ByteRange (đoạn không hợp lệ, có khe hở lạ…).
    pub structure_error: Option<String>,
    /// Chữ ký phủ tới cuối tệp (không có cập nhật nào sau nó).
    pub covers_whole_file: bool,
    /// Các lần cập nhật sau chữ ký.
    pub later: Vec<LaterUpdate>,
}

impl PdfSignature {
    /// Hai đoạn byte được ký.
    pub fn signed_parts<'a>(&self, bytes: &'a [u8]) -> [&'a [u8]; 2] {
        let [(a, b), (c, d)] = self.ranges;
        [&bytes[a..a + b], &bytes[c..c + d]]
    }
}

/// Một lần cập nhật tăng dần nằm sau chữ ký.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaterUpdate {
    /// Thêm chữ ký hoặc dấu thời gian tài liệu khác.
    Signature,
    /// Chỉ bổ sung dữ liệu kiểm tra (`/DSS`: chứng thư, OCSP, CRL).
    Validation,
    /// Thay đổi khác (nội dung, chú thích, biểu mẫu…).
    Other,
}

/// Dữ liệu xác thực dài hạn trong `/DSS`.
#[derive(Clone, Debug, Default)]
pub struct Dss {
    pub certs: Vec<Vec<u8>>,
    pub ocsps: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
}

/// Đọc mọi chữ ký trong `bytes`. Tệp mã hoá cần `password` để đọc các
/// trường chữ (lý do, nơi ký); giá trị chữ ký thì không bị mã hoá.
pub fn find(bytes: &[u8], password: Option<&str>) -> Result<(Vec<PdfSignature>, Dss)> {
    let loaded = load(bytes, password)?;
    let doc = &loaded.doc;
    let base = header_offset(bytes);
    let pages: HashMap<ObjectId, usize> = doc.get_pages().into_iter().map(|(n, id)| (id, n as usize)).collect();

    // Trường chữ ký trong AcroForm: tên, trang.
    let mut fields: HashMap<ObjectId, (String, Option<usize>)> = HashMap::new();
    if let Ok(cat) = doc.catalog()
        && let Some(form) = cat.get(b"AcroForm").ok().map(|o| resolve(doc, o)).and_then(|o| o.as_dict().ok())
        && let Some(list) = form.get(b"Fields").ok().map(|o| resolve(doc, o)).and_then(|o| o.as_array().ok())
    {
        for f in list {
            walk_field(doc, f, "", None, &pages, &mut fields, 0);
        }
    }

    let eofs = eof_positions(bytes);
    let mut sigs = Vec::new();
    let mut ids: Vec<ObjectId> =
        doc.objects.iter().filter(|(_, o)| o.as_dict().is_ok_and(|d| d.has(b"ByteRange"))).map(|(id, _)| *id).collect();
    ids.sort();
    for id in ids {
        let Ok(d) = doc.get_dictionary(id) else { continue };
        let (field, page) = fields.get(&id).cloned().map(|(n, p)| (Some(n), p)).unwrap_or((None, None));
        sigs.push(read_sig(doc, d, bytes, base, field, page));
    }
    // Theo thứ tự ký (đoạn sau kết thúc muộn hơn).
    sigs.sort_by_key(|s| s.ranges[1].0 + s.ranges[1].1);

    let ends: Vec<usize> = sigs.iter().filter(|s| s.structure_error.is_none()).map(end_of).collect();
    let mut revs = Revisions { bytes, password, docs: HashMap::new() };
    for s in sigs.iter_mut().filter(|s| s.structure_error.is_none()) {
        let end = end_of(s);
        let (covers, later) = later_updates(bytes, &eofs, end, &ends, &mut revs);
        s.covers_whole_file = covers;
        s.later = later;
    }
    Ok((sigs, read_dss(doc)))
}

fn end_of(s: &PdfSignature) -> usize {
    s.ranges[1].0 + s.ranges[1].1
}

#[allow(clippy::too_many_arguments)]
fn walk_field(
    doc: &Document,
    obj: &Object,
    parent_name: &str,
    parent_ft: Option<Vec<u8>>,
    pages: &HashMap<ObjectId, usize>,
    out: &mut HashMap<ObjectId, (String, Option<usize>)>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    let Ok(d) = resolve(doc, obj).as_dict() else { return };
    let part = d.get(b"T").ok().and_then(|t| text(resolve(doc, t)));
    let name = match (&part, parent_name.is_empty()) {
        (Some(p), true) => p.clone(),
        (Some(p), false) => format!("{parent_name}.{p}"),
        (None, _) => parent_name.to_string(),
    };
    let ft = d.get(b"FT").ok().and_then(|o| o.as_name().ok()).map(<[u8]>::to_vec).or(parent_ft);
    if ft.as_deref() == Some(b"Sig")
        && let Ok(Object::Reference(v)) = d.get(b"V")
    {
        let mut page = d.get(b"P").ok().and_then(|p| p.as_reference().ok()).and_then(|p| pages.get(&p).copied());
        if page.is_none()
            && let Object::Reference(widget) = obj
        {
            page = page_with_annot(doc, *widget, pages);
        }
        // Trường có widget con: lấy trang của widget đầu tiên.
        if page.is_none()
            && let Some(kids) = d.get(b"Kids").ok().map(|k| resolve(doc, k)).and_then(|k| k.as_array().ok())
        {
            page = kids.iter().find_map(|k| {
                let kd = resolve(doc, k).as_dict().ok()?;
                let by_p = kd.get(b"P").ok().and_then(|p| p.as_reference().ok()).and_then(|p| pages.get(&p).copied());
                by_p.or_else(|| page_with_annot(doc, k.as_reference().ok()?, pages))
            });
        }
        out.insert(*v, (name.clone(), page));
    }
    if let Some(kids) = d.get(b"Kids").ok().map(|k| resolve(doc, k)).and_then(|k| k.as_array().ok()) {
        for k in kids {
            walk_field(doc, k, &name, ft.clone(), pages, out, depth + 1);
        }
    }
}

fn page_with_annot(doc: &Document, widget: ObjectId, pages: &HashMap<ObjectId, usize>) -> Option<usize> {
    pages.iter().find_map(|(pid, n)| {
        let pd = doc.get_dictionary(*pid).ok()?;
        let annots = resolve(doc, pd.get(b"Annots").ok()?).as_array().ok()?;
        annots.iter().any(|a| a.as_reference().ok() == Some(widget)).then_some(*n)
    })
}

fn read_sig(
    doc: &Document,
    d: &Dictionary,
    bytes: &[u8],
    base: usize,
    field: Option<String>,
    page: Option<usize>,
) -> PdfSignature {
    let get_text = |k: &[u8]| d.get(k).ok().and_then(|o| text(resolve(doc, o))).filter(|s| !s.is_empty());
    let name_of = |k: &[u8]| {
        d.get(k).ok().and_then(|o| resolve(doc, o).as_name().ok()).map(|n| String::from_utf8_lossy(n).into_owned())
    };
    let sub_filter = name_of(b"SubFilter").unwrap_or_default();
    let doc_timestamp = name_of(b"Type").as_deref() == Some("DocTimeStamp") || sub_filter == "ETSI.RFC3161";
    let mut sig = PdfSignature {
        field,
        page,
        sub_filter,
        doc_timestamp,
        name: get_text(b"Name"),
        reason: get_text(b"Reason"),
        location: get_text(b"Location"),
        contact: get_text(b"ContactInfo"),
        time: get_text(b"M").and_then(|m| pdf_date(&m)),
        ranges: [(0, 0); 2],
        contents: Vec::new(),
        structure_error: None,
        covers_whole_file: false,
        later: Vec::new(),
    };
    match byte_range(doc, d, bytes, base) {
        Ok((ranges, contents)) => {
            sig.ranges = ranges;
            sig.contents = contents;
        }
        Err(e) => sig.structure_error = Some(format!("{e:#}")),
    }
    sig
}

/// Hai đoạn được ký `(vị trí, độ dài)` và giá trị `/Contents`.
type Ranges = ([(usize, usize); 2], Vec<u8>);

/// Kiểm ByteRange và đọc `/Contents` trong khe giữa hai đoạn.
fn byte_range(doc: &Document, d: &Dictionary, bytes: &[u8], base: usize) -> Result<Ranges> {
    let arr = resolve(doc, d.get(b"ByteRange")?).as_array()?;
    let v: Vec<i64> = arr.iter().filter_map(|o| resolve(doc, o).as_i64().ok()).collect();
    let [a, b, c, e] = v[..] else { bail!("ByteRange phải có đúng 4 số") };
    if v.iter().any(|x| *x < 0) || a != 0 || c < a + b {
        bail!("ByteRange không hợp lệ");
    }
    let (a, b, c, e) = (a as usize + base, b as usize, c as usize + base, e as usize);
    if c + e > bytes.len() {
        bail!("ByteRange vượt quá độ dài tệp (tệp bị cắt?)");
    }
    // Khe giữa hai đoạn phải đúng là chuỗi hex `<…>` của /Contents.
    let hole = &bytes[a + b..c];
    if hole.len() < 2 || hole[0] != b'<' || hole[hole.len() - 1] != b'>' {
        bail!("phần không được ký không phải giá trị /Contents — cấu trúc chữ ký bất thường");
    }
    let hex: Vec<u8> = hole[1..hole.len() - 1].iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    if !hex.len().is_multiple_of(2) || !hex.iter().all(u8::is_ascii_hexdigit) {
        bail!("/Contents không phải chuỗi hex");
    }
    let raw: Vec<u8> =
        hex.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or("00"), 16).unwrap_or(0)).collect();
    // Bỏ các byte 0 đệm sau CMS.
    let len = crate::asn1::parse(&raw).map(|t| t.raw.len()).map_err(|_| anyhow!("/Contents không chứa CMS hợp lệ"))?;
    Ok(([(a, b), (c, e)], raw[..len].to_vec()))
}

/// Vị trí kết thúc (sau dấu xuống dòng) của mọi `%%EOF` — ranh giới các lần cập nhật.
fn eof_positions(bytes: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = bytes[i..].windows(5).position(|w| w == b"%%EOF") {
        let mut end = i + p + 5;
        while end < bytes.len() && (bytes[end] == b'\r' || bytes[end] == b'\n') && end < i + p + 7 {
            end += 1;
        }
        out.push(end);
        i = i + p + 5;
    }
    out
}

/// Các bản của tài liệu cắt tại từng mốc (cuối chữ ký, cuối mỗi `%%EOF`), đọc một lần.
struct Revisions<'a> {
    bytes: &'a [u8],
    password: Option<&'a str>,
    docs: HashMap<usize, Option<Document>>,
}

impl Revisions<'_> {
    fn doc(&mut self, upto: usize) -> Option<&Document> {
        let (bytes, pw) = (self.bytes, self.password);
        self.docs.entry(upto).or_insert_with(|| load(&bytes[..upto.min(bytes.len())], pw).ok().map(|l| l.doc)).as_ref()
    }

    /// Loại của lần cập nhật `from..to`. Không đọc được bản nào thì coi là sửa nội dung.
    fn classify(&mut self, from: usize, to: usize, has_sig: bool) -> LaterUpdate {
        let _ = self.doc(from);
        let _ = self.doc(to);
        match (self.docs.get(&from), self.docs.get(&to)) {
            (Some(Some(old)), Some(Some(new))) if benign(old, new, has_sig) => {
                if has_sig {
                    LaterUpdate::Signature
                } else {
                    LaterUpdate::Validation
                }
            }
            _ => LaterUpdate::Other,
        }
    }
}

/// Bản `new` so với `old` chỉ đổi những thứ một lần thêm chữ ký / dữ liệu kiểm tra được phép đổi?
/// Đối tượng mới thì tuỳ ý; đối tượng cũ chỉ được đổi từ điển ở các khoá dưới đây (không phải
/// luồng, mảng), trừ Info/Metadata. Đổi nội dung trang (ghi đè luồng nội dung, `/Contents`…) là sửa.
// shortcut: chưa xét đối tượng bị xoá và chú thích mới thêm (có chữ ký đi kèm); nâng khi cần.
fn benign(old: &Document, new: &Document, has_sig: bool) -> bool {
    let mut free = HashSet::new();
    if let Ok(Object::Reference(i)) = new.trailer.get(b"Info") {
        free.insert(*i);
    }
    if let Ok(cat) = new.catalog()
        && let Ok(Object::Reference(m)) = cat.get(b"Metadata")
    {
        free.insert(*m);
    }
    let mut keys: Vec<&[u8]> = vec![b"DSS", b"Extensions", b"Certs", b"OCSPs", b"CRLs", b"VRI"];
    if has_sig {
        keys.extend([b"AcroForm".as_slice(), b"Fields", b"SigFlags", b"Annots", b"V", b"AP"]);
    }
    new.objects.iter().all(|(id, n)| match old.objects.get(id) {
        None => true,
        Some(o) if o == n || free.contains(id) => true,
        Some(Object::Dictionary(o)) => match n {
            Object::Dictionary(n) => o
                .iter()
                .chain(n.iter())
                .filter(|(k, _)| o.get(k.as_slice()).ok() != n.get(k.as_slice()).ok())
                .all(|(k, _)| keys.contains(&k.as_slice())),
            _ => false,
        },
        Some(_) => false,
    })
}

/// Chữ ký kết thúc ở `end` có phủ tới cuối tệp không, và các cập nhật sau nó.
fn later_updates(
    bytes: &[u8],
    eofs: &[usize],
    end: usize,
    sig_ends: &[usize],
    revs: &mut Revisions,
) -> (bool, Vec<LaterUpdate>) {
    let rest = &bytes[end.min(bytes.len())..];
    if rest.iter().all(|c| c.is_ascii_whitespace() || *c == 0) {
        return (true, Vec::new());
    }
    let mut out = Vec::new();
    let mut start = end;
    for &e in eofs.iter().filter(|e| **e > end) {
        let has_sig = sig_ends.iter().any(|s| *s > start && *s <= e);
        out.push(revs.classify(start, e, has_sig));
        start = e;
    }
    if start < bytes.len() && !bytes[start..].iter().all(|c| c.is_ascii_whitespace() || *c == 0) {
        out.push(LaterUpdate::Other); // phần đuôi không kết thúc bằng %%EOF
    }
    (false, out)
}

fn read_dss(doc: &Document) -> Dss {
    let mut dss = Dss::default();
    let Some(d) =
        doc.catalog().ok().and_then(|c| c.get(b"DSS").ok()).map(|o| resolve(doc, o)).and_then(|o| o.as_dict().ok())
    else {
        return dss;
    };
    for (key, out) in [(b"Certs".as_slice(), &mut dss.certs), (b"OCSPs", &mut dss.ocsps), (b"CRLs", &mut dss.crls)] {
        let Some(arr) = d.get(key).ok().map(|o| resolve(doc, o)).and_then(|o| o.as_array().ok()) else { continue };
        for item in arr {
            if let Ok(st) = resolve(doc, item).as_stream() {
                let data = st.decompressed_content().unwrap_or_else(|_| st.content.clone());
                out.push(data);
            }
        }
    }
    dss
}

/// Chuỗi văn bản PDF: UTF-16BE (có BOM), UTF-8 (có BOM hoặc hợp lệ), còn lại Latin-1.
fn text(o: &Object) -> Option<String> {
    let b = match o {
        Object::String(b, _) => b,
        _ => return None,
    };
    Some(if let Some(rest) = b.strip_prefix(&[0xFE, 0xFF]) {
        let u: Vec<u16> = rest.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        match std::str::from_utf8(b) {
            Ok(s) => s.to_string(),
            Err(_) => b.iter().map(|&c| c as char).collect(),
        }
    })
}

/// Ngày PDF: `D:YYYYMMDDHHmmSS+07'00'` (các phần sau năm có thể thiếu).
pub fn pdf_date(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim().strip_prefix("D:").unwrap_or(s.trim());
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() < 4 {
        return None;
    }
    let pad = |from: usize, len: usize, def: &str| digits.get(from..from + len).unwrap_or(def).to_string();
    let full = format!(
        "{}{}{}{}{}{}",
        &digits[..4],
        pad(4, 2, "01"),
        pad(6, 2, "01"),
        pad(8, 2, "00"),
        pad(10, 2, "00"),
        pad(12, 2, "00")
    );
    let naive = NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").ok()?;
    let tz = &s[digits.len()..];
    let offset = match tz.chars().next() {
        Some(sign @ ('+' | '-')) => {
            let n: String = tz[1..].chars().filter(char::is_ascii_digit).collect();
            let h: i32 = n.get(0..2).and_then(|x| x.parse().ok()).unwrap_or(0);
            let m: i32 = n.get(2..4).and_then(|x| x.parse().ok()).unwrap_or(0);
            let secs = (h * 3600 + m * 60) * if sign == '-' { -1 } else { 1 };
            FixedOffset::east_opt(secs)?
        }
        _ => FixedOffset::east_opt(0)?,
    };
    offset.from_local_datetime(&naive).single().map(|t| t.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdf_dates() {
        let t = pdf_date("D:20261217083000+07'00'").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-12-17T01:30:00+00:00");
        assert_eq!(pdf_date("D:2026").unwrap().to_rfc3339(), "2026-01-01T00:00:00+00:00");
        assert!(pdf_date("hôm qua").is_none());
    }

    #[test]
    fn classifies_updates_by_objects_not_by_text() {
        use lopdf::{Stream, dictionary};
        let mut old = Document::with_version("1.7");
        let pages = old.new_object_id();
        let content = old.add_object(Stream::new(dictionary! {}, b"BT ET".to_vec()));
        let page = old.add_object(dictionary! { "Type" => "Page", "Parent" => pages, "Contents" => content });
        old.objects.insert(pages, dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 }.into());
        let cat = old.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        old.trailer.set("Root", cat);
        let edit = |f: &dyn Fn(&mut Document)| {
            let mut d = old.clone();
            f(&mut d);
            d
        };
        let dss = edit(&|d| {
            let dss = d.add_object(dictionary! { "Type" => "DSS" });
            d.objects.get_mut(&cat).unwrap().as_dict_mut().unwrap().set("DSS", dss);
        });
        assert!(benign(&old, &dss, false));
        // Ghi đè luồng nội dung trang (kèm chữ "/DSS" ở đâu đó trong tệp) là sửa nội dung.
        let shadow = edit(&|d| {
            d.objects.insert(content, Stream::new(dictionary! {}, b"/DSS 1 0 0 rg 0 0 9 9 re f".to_vec()).into());
        });
        assert!(!benign(&old, &shadow, false) && !benign(&old, &shadow, true));
        // Thêm chú thích vào trang chỉ được khi đi kèm chữ ký.
        let annot = edit(&|d| {
            d.objects.get_mut(&page).unwrap().as_dict_mut().unwrap().set("Annots", Vec::<Object>::new());
        });
        assert!(benign(&old, &annot, true) && !benign(&old, &annot, false));
        let eofs = eof_positions(b"a%%EOF\nb%%EOF\n");
        assert_eq!(eofs, [7, 14]);
    }

    #[test]
    fn decodes_text_strings() {
        assert_eq!(
            text(&Object::String(vec![0xFE, 0xFF, 0, b'M', 0x1E, 0xD9], lopdf::StringFormat::Literal)).unwrap(),
            "Mộ"
        );
        assert_eq!(
            text(&Object::String("Hà Nội".as_bytes().to_vec(), lopdf::StringFormat::Literal)).unwrap(),
            "Hà Nội"
        );
    }
}
