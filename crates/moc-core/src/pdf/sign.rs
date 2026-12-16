//! Ký PDF theo PAdES bằng cập nhật tăng dần (incremental update): nội dung
//! gốc giữ nguyên từng byte, chữ ký và đối tượng mới được nối vào cuối tệp.
//! Nhờ vậy các chữ ký có sẵn vẫn hợp lệ — ký nối tiếp nhiều người được.

use super::appearance::{StampText, placement_rect, stamp_content};
use super::font::{FontFace, FontUse};
use super::inspect::{count_signatures, load, page_geom};
use super::serialize::{Writer, find_startxref, fmt_num, group_runs, header_offset, pdf_date, text_string, write_obj};
use super::{PdfFormat, PdfSignOptions};
use crate::cms::{self, CmsParams};
use crate::keystore::{Identity, RawSigner};
use anyhow::{Context, Result, bail};
use lopdf::{Dictionary, Object, ObjectId};
use sha2::{Digest, Sha256};

/// Số byte (nhị phân) chừa cho chữ ký trong /Contents.
pub(crate) fn reserve_for(identity: &Identity, with_timestamp: bool) -> usize {
    cms::estimate_size(identity, with_timestamp).div_ceil(1024) * 1024
}

/// Kết quả ký PDF.
pub struct SignedPdf {
    pub bytes: Vec<u8>,
    pub timestamp: Option<cms::TimeStamp>,
}

pub fn sign_pdf(
    bytes: &[u8],
    identity: &Identity,
    signer: &mut dyn RawSigner,
    opts: &PdfSignOptions,
) -> Result<SignedPdf> {
    let doc = load(bytes)?;
    // Byte thừa trước `%PDF-`: tệp chưa có chữ ký thì bỏ đi để vị trí trong
    // tệp khớp với vị trí thật; đã có chữ ký thì giữ nguyên (cắt sẽ làm hỏng
    // chữ ký cũ) và ghi vị trí mới theo cùng cách tính với tệp gốc.
    let header = header_offset(bytes);
    let (bytes, base) = if header > 0 && count_signatures(&doc) == 0 { (&bytes[header..], 0) } else { (bytes, header) };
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

    let pages = doc.get_pages();
    if pages.is_empty() {
        bail!("PDF không có trang nào");
    }
    let page_index = opts.stamp.map(|s| s.page).unwrap_or(0).min(pages.len() - 1);
    let page_id: ObjectId = *pages.values().nth(page_index).unwrap();
    let mut page = doc.get_object(page_id)?.as_dict()?.clone();
    let geom = page_geom(&doc, &page);

    let mut w = Writer { out: bytes.to_vec(), xref: Vec::new(), next_id: size, base };
    if !w.out.ends_with(b"\n") {
        w.out.push(b'\n');
    }

    let sig_id = w.alloc();
    let field_id = w.alloc();

    // ---- con dấu hiển thị
    let mut rect = [0.0f32; 4];
    let mut ap_id = None;
    if let Some(p) = opts.stamp {
        let (r, rot) = placement_rect(&geom, &p);
        rect = r;
        let (rw, rh) = (r[2] - r[0], r[3] - r[1]);
        // Kích thước theo hướng nhìn của người dùng.
        let (vw, vh) = if rot % 180 == 90 { (rh, rw) } else { (rw, rh) };
        let regular = FontFace::system(false)?;
        let boldf = FontFace::system(true).or_else(|_| FontFace::system(false))?;
        regular.validate()?;
        boldf.validate()?;
        let mut f1 = FontUse::new(&regular);
        let mut f2 = FontUse::new(&boldf);
        let text = StampText {
            name: identity.cert.subject_cn.clone(),
            org: identity.cert.subject_o.clone().filter(|o| *o != identity.cert.subject_cn),
            time: opts.time.format("%d/%m/%Y %H:%M:%S").to_string(),
            reason: Some(opts.reason.clone()).filter(|r| !r.trim().is_empty()),
        };
        let mut content = stamp_content(&text, vw, vh, &mut f1, &mut f2);
        // Matrix đưa hình vẽ (vw × vh) về khung chưa xoay (rw × rh).
        let matrix = match rot {
            90 => format!("0 1 -1 0 {} 0", fmt_num(rw)),
            180 => format!("-1 0 0 -1 {} {}", fmt_num(rw), fmt_num(rh)),
            270 => format!("0 -1 1 0 0 {}", fmt_num(rh)),
            _ => "1 0 0 1 0 0".into(),
        };
        content = format!("q\n{content}Q\n");

        let mut objs: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut next = w.next_id;
        let f1_id = f1.write(
            &mut || {
                let i = next;
                next += 1;
                i
            },
            &mut |id, b| objs.push((id, b)),
        )?;
        let f2_id = f2.write(
            &mut || {
                let i = next;
                next += 1;
                i
            },
            &mut |id, b| objs.push((id, b)),
        )?;
        w.next_id = next;
        for (id, b) in objs {
            w.obj_bytes(id, &b);
        }
        let id = w.alloc();
        let body = format!(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 {} {}] /Matrix [{matrix}] \
             /Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> >> /Length {} >>\nstream\n{content}\nendstream",
            fmt_num(rw),
            fmt_num(rh),
            content.len()
        );
        w.obj_bytes(id, body.as_bytes());
        ap_id = Some(id);
    }

    // ---- trường chữ ký + widget (gộp chung một đối tượng)
    let field_name = format!("Mộc ký {}", opts.time.format("%Y%m%d%H%M%S"));
    let mut field = format!(
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T {} /V {sig_id} 0 R /F 132 \
         /Rect [{} {} {} {}] /P {} {} R",
        text_string(&field_name),
        fmt_num(rect[0]),
        fmt_num(rect[1]),
        fmt_num(rect[2]),
        fmt_num(rect[3]),
        page_id.0,
        page_id.1
    );
    if let Some(ap) = ap_id {
        field.push_str(&format!(" /AP << /N {ap} 0 R >>"));
    }
    field.push_str(" >>");
    w.obj_bytes(field_id, field.as_bytes());

    // ---- trang: thêm widget vào /Annots
    let field_ref = Object::Reference((field_id, 0));
    let mut annots = match page.get(b"Annots") {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => doc.get_object(*r)?.as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    };
    annots.push(field_ref.clone());
    page.set("Annots", Object::Array(annots));
    w.obj(page_id.0, &Object::Dictionary(page));

    // ---- AcroForm: thêm trường vào /Fields, bật SigFlags
    let catalog = doc.get_object(root_id)?.as_dict()?.clone();
    let update_form = |form: &mut Dictionary| -> Result<()> {
        let mut fields = match form.get(b"Fields") {
            Ok(Object::Array(a)) => a.clone(),
            Ok(Object::Reference(r)) => doc.get_object(*r)?.as_array().cloned().unwrap_or_default(),
            _ => Vec::new(),
        };
        fields.push(field_ref.clone());
        form.set("Fields", Object::Array(fields));
        form.set("SigFlags", Object::Integer(3));
        Ok(())
    };
    match catalog.get(b"AcroForm") {
        Ok(Object::Reference(r)) => {
            let mut form = doc.get_object(*r)?.as_dict()?.clone();
            update_form(&mut form)?;
            w.obj(r.0, &Object::Dictionary(form));
        }
        other => {
            let mut form = match other {
                Ok(Object::Dictionary(d)) => d.clone(),
                _ => Dictionary::new(),
            };
            update_form(&mut form)?;
            let mut cat = catalog.clone();
            cat.set("AcroForm", Object::Dictionary(form));
            w.obj(root_id.0, &Object::Dictionary(cat));
        }
    }

    // ---- từ điển chữ ký với chỗ trống cho ByteRange và Contents
    let reserve = reserve_for(identity, opts.tsa_url.is_some());
    w.begin(sig_id);
    w.out.extend_from_slice(
        format!("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /{} /ByteRange ", opts.format.sub_filter()).as_bytes(),
    );
    let br_pos = w.out.len();
    let br_placeholder = format!("[0 {:>10} {:>10} {:>10}]", 0, 0, 0);
    w.out.extend_from_slice(br_placeholder.as_bytes());
    w.out.extend_from_slice(b" /Contents ");
    let contents_start = w.out.len();
    w.out.push(b'<');
    w.out.extend(std::iter::repeat_n(b'0', reserve * 2));
    w.out.push(b'>');
    let contents_end = w.out.len();
    let mut tail = format!(" /M ({})", pdf_date(&opts.time));
    tail.push_str(&format!(" /Name {}", text_string(&identity.cert.subject_cn)));
    if !opts.reason.trim().is_empty() {
        tail.push_str(&format!(" /Reason {}", text_string(opts.reason.trim())));
    }
    if !opts.location.trim().is_empty() {
        tail.push_str(&format!(" /Location {}", text_string(opts.location.trim())));
    }
    if !opts.contact.trim().is_empty() {
        tail.push_str(&format!(" /ContactInfo {}", text_string(opts.contact.trim())));
    }
    tail.push_str(" /Prop_Build << /App << /Name /Moc >> >> >>");
    w.out.extend_from_slice(tail.as_bytes());
    w.end();

    // ---- bảng xref + trailer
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

    if prev_is_table {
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
        // Tệp gốc dùng xref stream → bản cập nhật cũng dùng xref stream.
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

    // ---- điền ByteRange
    let total = w.out.len();
    let br = format!("[0 {} {} {}]", contents_start, contents_end, total - contents_end);
    let br = format!("{br:<width$}", width = br_placeholder.len());
    w.out[br_pos..br_pos + br.len()].copy_from_slice(br.as_bytes());

    // ---- tự kiểm trước khi ký: tệp hỏng thì dừng, không tốn lượt nhập PIN
    check_structure(&w, prev, pages.len())?;

    // ---- băm & ký
    let mut h = Sha256::new();
    h.update(&w.out[..contents_start]);
    h.update(&w.out[contents_end..]);
    let digest: [u8; 32] = h.finalize().into();
    // PAdES cấm thuộc tính signingTime (thời điểm nằm ở /M); kiểu PKCS#7
    // cũ thì cần nó để phần mềm kiểm tra hiển thị giờ ký.
    let signing_time = (opts.format == PdfFormat::Pkcs7).then(|| opts.time.with_timezone(&chrono::Utc));
    let (cms, timestamp) = cms::build_detached(
        identity,
        signer,
        &CmsParams { content_digest: digest, signing_time, tsa_url: opts.tsa_url.as_deref() },
    )?;
    if cms.len() > reserve {
        bail!("chữ ký lớn hơn vùng chừa sẵn ({} > {reserve})", cms.len());
    }
    let hex: String = cms.iter().map(|b| format!("{b:02X}")).collect();
    w.out[contents_start + 1..contents_start + 1 + hex.len()].copy_from_slice(hex.as_bytes());

    Ok(SignedPdf { bytes: w.out, timestamp })
}

/// Kiểm phần vừa nối thêm: mọi mục xref mới phải trỏ đúng tới `N 0 obj`, và
/// tệp phải đọc lại được với cùng số trang.
fn check_structure(w: &Writer, prev: usize, page_count: usize) -> Result<()> {
    // Bảng xref cũ phải nằm đúng vị trí /Prev theo cùng cách tính vị trí.
    match w.out.get(w.base + prev) {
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
    let reread = lopdf::Document::load_mem(&w.out).context("lỗi nội bộ: không đọc lại được PDF vừa ghi")?;
    if reread.get_pages().len() != page_count {
        bail!("lỗi nội bộ: PDF vừa ghi có số trang khác tệp gốc");
    }
    Ok(())
}
