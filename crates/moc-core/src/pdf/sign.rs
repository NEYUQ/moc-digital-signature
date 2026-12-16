//! Ký PDF theo PAdES bằng cập nhật tăng dần (incremental update): nội dung
//! gốc giữ nguyên từng byte, chữ ký và đối tượng mới được nối vào cuối tệp.
//! Nhờ vậy các chữ ký có sẵn vẫn hợp lệ — ký nối tiếp nhiều người được.

use super::appearance::{placement_rect, stamp_content};
use super::font::{FontFace, FontUse};
use super::inspect::{PasswordError, count_signatures, load, page_geom};
use super::ltv::{self, LtvReport};
use super::serialize::{Update, fmt_num, header_offset, pdf_date, text_string};
use super::stamp::{StampInfo, stamp_lines};
use super::{PdfFormat, PdfSignOptions};
use crate::cms::{self, CmsParams};
use crate::keystore::{Identity, RawSigner};
use anyhow::{Result, anyhow, bail};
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
    /// Kết quả nhúng dữ liệu thu hồi (khi bật PAdES B-LT).
    pub ltv: Option<LtvReport>,
}

pub fn sign_pdf(
    bytes: &[u8],
    identity: &Identity,
    signer: &mut dyn RawSigner,
    opts: &PdfSignOptions,
) -> Result<SignedPdf> {
    let password = opts.password.as_deref();
    let loaded = load(bytes, password)?;
    if let Some(e) = &loaded.enc
        && !e.may_sign()
    {
        return Err(anyhow!(PasswordError::Restricted));
    }
    let doc = &loaded.doc;
    // Byte thừa trước `%PDF-`: tệp chưa có chữ ký thì bỏ đi để vị trí trong
    // tệp khớp với vị trí thật; đã có chữ ký thì giữ nguyên (cắt sẽ làm hỏng
    // chữ ký cũ) và ghi vị trí mới theo cùng cách tính với tệp gốc.
    let header = header_offset(bytes);
    let (bytes, base) = if header > 0 && count_signatures(doc) == 0 { (&bytes[header..], 0) } else { (bytes, header) };

    // B-LT: hỏi OCSP/CRL cho chuỗi người ký trước khi ký — chứng thư đã bị
    // thu hồi thì dừng ở đây.
    let signer_vd = if opts.ltv { Some(ltv::signer_data(identity)?) } else { None };

    let mut up = Update::new(bytes, base, &loaded)?;
    let root_id = up.root_id;
    let w = &mut up.w;

    let pages = doc.get_pages();
    if pages.is_empty() {
        bail!("PDF không có trang nào");
    }
    let page_index = opts.stamp.map(|s| s.page).unwrap_or(0).min(pages.len() - 1);
    let page_id: ObjectId = *pages.values().nth(page_index).unwrap();
    let mut page = doc.get_object(page_id)?.as_dict()?.clone();
    let geom = page_geom(doc, &page);

    let sig_id = w.alloc();
    let field_id = w.alloc();

    // ---- con dấu hiển thị
    let mut rect = [0.0f32; 4];
    let mut ap_id = None;
    if let Some(mut p) = opts.stamp {
        if p.w <= 0. || p.h <= 0. {
            // Chưa có kích thước: dùng kích thước của mẫu, đặt ở góc dưới-phải.
            let (pw, ph) =
                if geom.rotate % 180 == 90 { (geom.height(), geom.width()) } else { (geom.width(), geom.height()) };
            let (sw, sh) = opts.appearance.style.size();
            p.w = (sw / pw).min(0.9);
            p.h = (sh / ph).min(0.5);
            p.x = 1. - p.w - 0.06;
            p.y = 1. - p.h - 0.05;
        }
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
        let ap = &opts.appearance;
        let info = StampInfo::new(&identity.cert, opts.time, &opts.reason, &opts.location);
        let lines = stamp_lines(&ap.style, &info);
        let boxes = ap.boxes(lines.len(), vw, vh);
        let mut content = stamp_content(&lines, &boxes, vw, vh, &mut f1, &mut f2);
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
            w.obj_bytes(id, &b)?;
        }
        // Ảnh chữ ký tay / con dấu (chỉ những ảnh bố cục thực sự dùng).
        let mut xobjects = String::new();
        for (img, used, name) in
            [(&ap.signature, boxes.signature.is_some(), "ImS"), (&ap.seal, boxes.seal.is_some(), "ImC")]
        {
            let Some(img) = img.as_ref().filter(|_| used) else { continue };
            let img_id = w.alloc();
            let mask_id = img.has_alpha().then(|| w.alloc());
            let (body, mask) = img.pdf_objects(mask_id);
            w.obj_bytes(img_id, &body)?;
            if let (Some(id), Some(m)) = (mask_id, mask) {
                w.obj_bytes(id, &m)?;
            }
            xobjects.push_str(&format!(" /{name} {img_id} 0 R"));
        }
        let xobjects = if xobjects.is_empty() { String::new() } else { format!(" /XObject <<{xobjects} >>") };
        let id = w.alloc();
        let body = format!(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 {} {}] /Matrix [{matrix}] \
             /Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >>{xobjects} >> /Length {} >>\nstream\n{content}\nendstream",
            fmt_num(rw),
            fmt_num(rh),
            content.len()
        );
        w.obj_bytes(id, body.as_bytes())?;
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
    w.obj_bytes(field_id, field.as_bytes())?;

    // ---- trang: thêm widget vào /Annots
    let field_ref = Object::Reference((field_id, 0));
    let mut annots = match page.get(b"Annots") {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => doc.get_object(*r)?.as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    };
    annots.push(field_ref.clone());
    page.set("Annots", Object::Array(annots));
    w.obj(page_id.0, &Object::Dictionary(page))?;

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
            w.obj(r.0, &Object::Dictionary(form))?;
        }
        other => {
            let mut form = match other {
                Ok(Object::Dictionary(d)) => d.clone(),
                _ => Dictionary::new(),
            };
            update_form(&mut form)?;
            let mut cat = catalog.clone();
            cat.set("AcroForm", Object::Dictionary(form));
            w.obj(root_id.0, &Object::Dictionary(cat))?;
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
    // Tệp có mật khẩu: các chuỗi ở đây được mã hoá, riêng /Contents thì không.
    let tail = w.seal(sig_id, tail.as_bytes())?;
    w.out.extend_from_slice(&tail);
    w.end();

    up.finish();
    let w = &mut up.w;

    // ---- điền ByteRange
    let total = w.out.len();
    let br = format!("[0 {} {} {}]", contents_start, contents_end, total - contents_end);
    let br = format!("{br:<width$}", width = br_placeholder.len());
    w.out[br_pos..br_pos + br.len()].copy_from_slice(br.as_bytes());

    // ---- tự kiểm trước khi ký: tệp hỏng thì dừng, không tốn lượt nhập PIN
    up.check(pages.len(), password)?;
    let w = &mut up.w;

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
    let mut out = std::mem::take(&mut w.out);

    // ---- B-LT: nhúng chứng thư + OCSP/CRL (cả của TSA) vào /DSS, một lần
    // cập nhật tăng dần nữa sau chữ ký — không đụng tới phần đã ký.
    let ltv = match signer_vd {
        Some(mut vd) => {
            if let Some(ts) = &timestamp {
                vd.merge(ltv::timestamp_data(&ts.token));
            }
            out = ltv::append_dss(&out, password, &vd, pages.len())?;
            Some(LtvReport::from(&vd))
        }
        None => None,
    };

    Ok(SignedPdf { bytes: out, timestamp, ltv })
}
