//! PAdES B-LT: nhúng dữ liệu kiểm tra dài hạn vào từ điển `/DSS` (Document
//! Security Store, ETSI EN 319 142-1 §5.4) bằng một lần cập nhật tăng dần
//! sau chữ ký.
//!
//! `/DSS` gồm ba mảng stream: `/Certs` (chứng thư), `/OCSPs` (OCSPResponse)
//! và `/CRLs`. Không ghi `/VRI` — tuỳ chọn theo ETSI, và phần mềm kiểm tra
//! (Adobe, EU DSS) đều tự khớp dữ liệu theo chứng thư.

use super::inspect::load;
use super::serialize::{Update, Writer, header_offset};
use crate::keystore::Identity;
use crate::x509::revocation::{self, ValidationData};
use crate::x509::{complete_chain, pkcs7_certs};
use anyhow::Result;
use lopdf::{Dictionary, Document, Object, Stream};

/// Tóm tắt dữ liệu đã nhúng.
#[derive(Clone, Debug, Default)]
pub struct LtvReport {
    pub certs: usize,
    pub ocsps: usize,
    pub crls: usize,
    /// Chứng thư không lấy được dữ liệu thu hồi (tên: lý do).
    pub missing: Vec<String>,
}

impl LtvReport {
    /// Đủ dữ liệu cho mọi chứng thư (không thiếu gì).
    pub fn complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Một dòng tóm tắt bằng tiếng Việt.
    pub fn summary(&self) -> String {
        let mut s = format!("B-LT: {} OCSP, {} CRL, {} chứng thư", self.ocsps, self.crls, self.certs);
        if !self.missing.is_empty() {
            s.push_str(&format!(" — thiếu dữ liệu cho {} chứng thư", self.missing.len()));
        }
        s
    }
}

impl From<&ValidationData> for LtvReport {
    fn from(v: &ValidationData) -> Self {
        Self { certs: v.certs.len(), ocsps: v.ocsps.len(), crls: v.crls.len(), missing: v.missing.clone() }
    }
}

/// Dữ liệu thu hồi cho chuỗi người ký. Lỗi nếu chứng thư đã bị thu hồi.
pub(crate) fn signer_data(identity: &Identity) -> Result<ValidationData> {
    let mut certs = vec![identity.cert.der.clone()];
    certs.extend(identity.chain.iter().cloned());
    revocation::collect(&certs, &certs)
}

/// Dữ liệu thu hồi cho chứng thư của máy chủ dấu thời gian (lấy trong token,
/// bổ sung CA cấp trên qua AIA). Không bao giờ lỗi — thiếu gì ghi vào `missing`.
pub(crate) fn timestamp_data(token: &[u8]) -> ValidationData {
    let certs = pkcs7_certs(token).unwrap_or_default();
    let mut pool = certs.clone();
    for c in &certs {
        let _ = complete_chain(c, &mut pool);
    }
    match revocation::collect(&pool, &pool) {
        Ok(v) => v,
        Err(e) => {
            ValidationData {
                certs: pool, missing: vec![format!("máy chủ dấu thời gian: {e:#}")], ..Default::default()
            }
        }
    }
}

fn existing_array(doc: &Document, dss: &Dictionary, key: &[u8]) -> Vec<Object> {
    match dss.get(key) {
        Ok(Object::Array(a)) => a.clone(),
        Ok(Object::Reference(r)) => {
            doc.get_object(*r).ok().and_then(|o| o.as_array().ok().cloned()).unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

fn add_streams(w: &mut Writer, arr: &mut Vec<Object>, items: &[Vec<u8>]) -> Result<()> {
    for item in items {
        let id = w.alloc();
        let mut st = Stream::new(Dictionary::new(), item.clone());
        let _ = st.compress();
        w.obj(id, &Object::Stream(st))?;
        arr.push(Object::Reference((id, 0)));
    }
    Ok(())
}

/// Nối `/DSS` (gộp với `/DSS` có sẵn từ chữ ký trước) vào PDF đã ký.
pub(crate) fn append_dss(
    bytes: &[u8],
    password: Option<&str>,
    vd: &ValidationData,
    page_count: usize,
) -> Result<Vec<u8>> {
    let loaded = load(bytes, password)?;
    let mut up = Update::new(bytes, header_offset(bytes), &loaded)?;
    let doc = &loaded.doc;
    let root_id = up.root_id;
    let mut catalog = doc.get_object(root_id)?.as_dict()?.clone();
    let mut dss = match catalog.get(b"DSS") {
        Ok(Object::Reference(r)) => doc.get_dictionary(*r).cloned().unwrap_or_default(),
        Ok(Object::Dictionary(d)) => d.clone(),
        _ => Dictionary::new(),
    };

    for (key, items) in [(b"Certs".as_slice(), &vd.certs), (b"OCSPs", &vd.ocsps), (b"CRLs", &vd.crls)] {
        let mut arr = existing_array(doc, &dss, key);
        add_streams(&mut up.w, &mut arr, items)?;
        if !arr.is_empty() {
            dss.set(key, Object::Array(arr));
        }
    }
    dss.set("Type", Object::Name(b"DSS".to_vec()));
    let dss_id = up.w.alloc();
    up.w.obj(dss_id, &Object::Dictionary(dss))?;
    catalog.set("DSS", Object::Reference((dss_id, 0)));
    up.w.obj(root_id.0, &Object::Dictionary(catalog))?;

    up.finish();
    up.check(page_count, password)?;
    Ok(up.w.out)
}
