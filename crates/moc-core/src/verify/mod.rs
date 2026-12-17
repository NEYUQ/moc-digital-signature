//! Kiểm tra chữ ký số: PDF (PAdES / PKCS#7), chữ ký rời `.p7s` (CAdES) và
//! dấu thời gian tài liệu.
//!
//! Với mỗi chữ ký, Mộc kiểm:
//! 1. **Toàn vẹn** — giá trị băm nội dung khớp, chữ ký đúng với khoá công
//!    khai của chứng thư; với PDF, ByteRange phủ đúng tệp (chỉ chừa `/Contents`).
//! 2. **Phạm vi** — sau khi ký tài liệu có bị sửa thêm không (ngoài chữ ký
//!    khác và dữ liệu kiểm tra `/DSS`).
//! 3. **Chứng thư tin cậy** — chuỗi tới CA gốc trong kho Windows hoặc gốc
//!    của hạ tầng ký số Việt Nam (xem [`trust`]).
//! 4. **Thời hạn** — chứng thư còn hiệu lực tại thời điểm ký.
//! 5. **Thu hồi** — OCSP/CRL nhúng trong tài liệu, thiếu thì hỏi trực tuyến.
//! 6. **Dấu thời gian** — đúng chữ ký TSA, khớp chữ ký, TSA tin cậy; khi đó
//!    thời điểm ký được chứng thực, thay cho giờ trên máy người ký.
//!
//! Kết luận theo ba mức như ETSI EN 319 102-1: hợp lệ, không hợp lệ, chưa
//! xác định (thiếu căn cứ — vd. không dựng được chuỗi, không kiểm được thu hồi).

pub mod cms;
pub mod crypto;
pub mod revocation;
pub mod trust;

use crate::pdf::signatures::{self, LaterUpdate, PdfSignature};
use crate::x509::CertInfo;
use anyhow::{Result, bail};
use chrono::{DateTime, Local, Utc};
use revocation::RevStatus;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct VerifyOptions {
    /// Cho phép dùng mạng: tải CA thiếu (AIA), hỏi OCSP / tải CRL.
    pub online: bool,
    /// Gốc CA tin cậy thêm (DER) — CA nội bộ của tổ chức.
    pub extra_roots: Vec<Vec<u8>>,
    /// Mật khẩu mở PDF (nếu tệp có mật khẩu).
    pub password: Option<String>,
}

/// Kết luận, xếp theo mức nghiêm trọng tăng dần.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Valid,
    Indeterminate,
    Invalid,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Valid => "Hợp lệ",
            Verdict::Indeterminate => "Chưa xác định",
            Verdict::Invalid => "Không hợp lệ",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Pass,
    /// Thông tin, không ảnh hưởng kết luận.
    Info,
    Warn,
    Fail,
}

#[derive(Clone, Debug)]
pub struct Check {
    pub state: CheckState,
    /// Tên mục kiểm: "Toàn vẹn", "Chứng thư"…
    pub label: &'static str,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureKind {
    /// Chữ ký số nhúng trong PDF.
    Pdf,
    /// Dấu thời gian tài liệu (PAdES B-LTA, `/DocTimeStamp`).
    DocTimestamp,
    /// Chữ ký CMS (.p7s) — rời hoặc gói kèm nội dung.
    Cms,
}

#[derive(Clone, Debug)]
pub struct TimestampInfo {
    pub time: DateTime<Utc>,
    /// Tên máy chủ dấu thời gian (theo chứng thư TSA).
    pub tsa: String,
    /// Dấu thời gian đúng và TSA thuộc gốc tin cậy.
    pub trusted: bool,
    pub problem: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SignatureReport {
    pub kind: SignatureKind,
    pub signer: Option<CertInfo>,
    /// Chuỗi chứng thư đã dựng, từ người ký tới gốc.
    pub chain: Vec<CertInfo>,
    pub field: Option<String>,
    pub page: Option<usize>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    /// Kiểu chữ ký: "PAdES B-LT", "PKCS#7", "CAdES-T"…
    pub format: String,
    /// Thuật toán: "RSA SHA-256"…
    pub algorithm: Option<String>,
    /// Giờ ký do người ký khai (`/M`, signingTime).
    pub claimed_time: Option<DateTime<Utc>>,
    pub timestamp: Option<TimestampInfo>,
    pub checks: Vec<Check>,
    pub verdict: Verdict,
    /// Một câu kết luận tiếng Việt.
    pub summary: String,
}

impl SignatureReport {
    /// Thời điểm ký dùng để kiểm: dấu thời gian tin cậy, nếu không thì giờ khai.
    pub fn signing_time(&self) -> Option<DateTime<Utc>> {
        self.timestamp.as_ref().filter(|t| t.trusted).map(|t| t.time).or(self.claimed_time)
    }

    /// Tên hiển thị của người ký.
    pub fn signer_name(&self) -> String {
        match (&self.signer, self.kind) {
            (Some(c), _) => c.subject_cn.clone(),
            (None, SignatureKind::DocTimestamp) => "Dấu thời gian tài liệu".into(),
            (None, _) => "(không rõ người ký)".into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub signatures: Vec<SignatureReport>,
    /// Ghi chú chung cho cả tệp (vd. tệp có mật khẩu).
    pub notes: Vec<String>,
}

impl Report {
    /// Kết luận chung: mức nặng nhất trong các chữ ký; None nếu không có chữ ký.
    pub fn verdict(&self) -> Option<Verdict> {
        self.signatures.iter().map(|s| s.verdict).max()
    }
}

/// Kiểm chữ ký của một tệp: PDF → chữ ký nhúng; `.p7s`/`.p7m` → chữ ký
/// CMS (tệp gốc là cùng tên bỏ đuôi `.p7s`, nếu có).
pub fn verify_path(path: &Path, opts: &VerifyOptions) -> Result<Report> {
    let bytes = std::fs::read(path)?;
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    if bytes.starts_with(b"%PDF") || crate::is_pdf(path) && bytes.get(..1024).is_some_and(|h| find(h, b"%PDF-")) {
        return verify_pdf(&bytes, opts);
    }
    if matches!(ext.as_str(), "p7s" | "p7m" | "p7b" | "sig") {
        let original = detached_content_path(path);
        let content = original.as_ref().map(std::fs::read).transpose()?;
        let mut report = verify_cms(&bytes, content.as_deref(), opts)?;
        if let Some(o) = original {
            report.notes.push(format!("Đối chiếu với tệp gốc: {}", o.display()));
        }
        return Ok(report);
    }
    bail!("Mộc kiểm được tệp PDF có chữ ký và chữ ký rời .p7s — tệp này không phải hai loại đó")
}

/// Tệp gốc của chữ ký rời: `hop-dong.docx.p7s` → `hop-dong.docx`.
pub fn detached_content_path(p7s: &Path) -> Option<PathBuf> {
    let stem = p7s.file_stem()?;
    let candidate = p7s.with_file_name(stem);
    (candidate.extension().is_some() && candidate.is_file()).then_some(candidate)
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ------------------------------------------------------------------ PDF

pub fn verify_pdf(bytes: &[u8], opts: &VerifyOptions) -> Result<Report> {
    let (sigs, dss) = signatures::find(bytes, opts.password.as_deref())?;
    let mut notes = Vec::new();
    if sigs.is_empty() {
        notes.push("Tệp PDF không có chữ ký số nào.".into());
    }
    let reports = sigs.iter().map(|s| verify_pdf_signature(bytes, s, &dss, opts)).collect();
    Ok(Report { signatures: reports, notes })
}

fn verify_pdf_signature(
    bytes: &[u8],
    sig: &PdfSignature,
    dss: &signatures::Dss,
    opts: &VerifyOptions,
) -> SignatureReport {
    let kind = if sig.doc_timestamp { SignatureKind::DocTimestamp } else { SignatureKind::Pdf };
    let mut r = SignatureReport {
        kind,
        signer: None,
        chain: Vec::new(),
        field: sig.field.clone(),
        page: sig.page,
        reason: sig.reason.clone(),
        location: sig.location.clone(),
        contact: sig.contact.clone(),
        format: format_label(&sig.sub_filter),
        algorithm: None,
        claimed_time: sig.time,
        timestamp: None,
        checks: Vec::new(),
        verdict: Verdict::Valid,
        summary: String::new(),
    };
    if let Some(e) = &sig.structure_error {
        r.checks.push(fail("Toàn vẹn", format!("Cấu trúc chữ ký hỏng: {e}")));
        finish(&mut r, Some(Verdict::Invalid));
        return r;
    }
    let parts = sig.signed_parts(bytes);
    let parts: &[&[u8]] = &parts;

    if sig.doc_timestamp {
        verify_doc_timestamp(&mut r, sig, parts, dss, opts);
        return r;
    }

    let cms = match cms::verify(&sig.contents, Some(parts)) {
        Ok(c) => c,
        Err(e) => {
            r.checks.push(fail("Toàn vẹn", format!("Không đọc được chữ ký: {e:#}")));
            finish(&mut r, Some(Verdict::Invalid));
            return r;
        }
    };
    let mut integrity = cms.integrity.clone();
    // adbe.pkcs7.sha1: nội dung đóng gói là SHA-1 của hai đoạn ByteRange.
    if integrity.is_ok()
        && let Some(e) = &cms.econtent
        && *e != crypto::HashAlg::Sha1.digest(parts)
    {
        integrity = Err("nội dung đã bị thay đổi sau khi ký (giá trị băm không khớp)".into());
    }
    let ocsps: Vec<Vec<u8>> = dss.ocsps.iter().chain(&cms.ocsps).cloned().collect();
    let crls: Vec<Vec<u8>> = dss.crls.iter().chain(&cms.crls).cloned().collect();
    common_checks(&mut r, &cms, integrity, &dss.certs, &ocsps, &crls, opts);
    coverage(&mut r, sig);
    if r.format == "PAdES" {
        let level = if r.checks.iter().any(|c| c.label == "Thu hồi" && c.detail.contains("nhúng trong tài liệu"))
        {
            "B-LT"
        } else if r.timestamp.is_some() {
            "B-T"
        } else {
            "B-B"
        };
        r.format = format!("PAdES {level}");
    }
    finish(&mut r, None);
    r
}

fn verify_doc_timestamp(
    r: &mut SignatureReport,
    sig: &PdfSignature,
    parts: &[&[u8]],
    dss: &signatures::Dss,
    opts: &VerifyOptions,
) {
    match cms::verify_timestamp(&sig.contents, parts) {
        Err(e) => r.checks.push(fail("Toàn vẹn", format!("Không đọc được dấu thời gian: {e:#}"))),
        Ok((tcms, info, ok)) => {
            r.signer = tcms.signer.as_deref().and_then(|c| CertInfo::parse(c).ok());
            r.algorithm = tcms.scheme.map(|s| s.label());
            r.claimed_time = Some(info.time);
            match ok {
                Ok(()) => r.checks.push(pass("Toàn vẹn", "Tài liệu không bị thay đổi kể từ lúc đóng dấu thời gian")),
                Err(e) => r.checks.push(fail("Toàn vẹn", e)),
            }
            let pool: Vec<Vec<u8>> = tcms.certs.iter().chain(&dss.certs).cloned().collect();
            if let Some(cert) = &tcms.signer {
                chain_and_validity(r, cert, &pool, info.time, true, opts);
            }
            r.timestamp = Some(TimestampInfo {
                time: info.time,
                tsa: r.signer_name(),
                trusted: r.checks.iter().all(|c| c.state != CheckState::Fail && c.state != CheckState::Warn),
                problem: None,
            });
        }
    }
    coverage(r, sig);
    finish(r, None);
}

fn format_label(sub_filter: &str) -> String {
    match sub_filter {
        "ETSI.CAdES.detached" => "PAdES".into(),
        "adbe.pkcs7.detached" => "PKCS#7".into(),
        "adbe.pkcs7.sha1" => "PKCS#7 SHA-1".into(),
        "ETSI.RFC3161" => "Dấu thời gian tài liệu".into(),
        "" => "Không rõ".into(),
        other => other.to_string(),
    }
}

fn coverage(r: &mut SignatureReport, sig: &PdfSignature) {
    if sig.covers_whole_file {
        r.checks.push(pass("Phạm vi", "Chữ ký phủ toàn bộ tài liệu"));
        return;
    }
    let count = |k: LaterUpdate| sig.later.iter().filter(|x| **x == k).count();
    let (s, v, o) = (count(LaterUpdate::Signature), count(LaterUpdate::Validation), count(LaterUpdate::Other));
    let mut added = Vec::new();
    if s > 0 {
        added.push(format!("{s} chữ ký / dấu thời gian"));
    }
    if v > 0 {
        added.push("dữ liệu kiểm tra dài hạn".to_string());
    }
    if o == 0 {
        r.checks.push(pass("Phạm vi", format!("Sau khi ký chỉ thêm {}", added.join(" và "))));
    } else {
        r.checks.push(warn(
            "Phạm vi",
            format!(
                "Tài liệu đã được sửa {o} lần sau khi ký (ngoài chữ ký và dữ liệu kiểm tra) — \
                 nội dung đang xem có thể khác bản đã ký"
            ),
        ));
    }
}

// ------------------------------------------------------------------ CMS (.p7s)

/// Kiểm một chữ ký CMS. `content`: tệp gốc nếu chữ ký tách rời.
pub fn verify_cms(p7s: &[u8], content: Option<&[u8]>, opts: &VerifyOptions) -> Result<Report> {
    let der = cms_der(p7s);
    let parts: Vec<&[u8]> = content.into_iter().collect();
    let cms = cms::verify(&der, content.map(|_| parts.as_slice()))?;
    let mut r = SignatureReport {
        kind: SignatureKind::Cms,
        signer: None,
        chain: Vec::new(),
        field: None,
        page: None,
        reason: None,
        location: None,
        contact: None,
        format: String::new(),
        algorithm: None,
        claimed_time: cms.signing_time,
        timestamp: None,
        checks: Vec::new(),
        verdict: Verdict::Valid,
        summary: String::new(),
    };
    let integrity = cms.integrity.clone();
    common_checks(&mut r, &cms, integrity, &[], &cms.ocsps, &cms.crls, opts);
    r.format = if r.timestamp.is_some() { "CAdES-T".into() } else { "CAdES-BES".into() };
    finish(&mut r, None);
    let mut notes = Vec::new();
    if cms.econtent.is_some() {
        notes.push("Chữ ký gói kèm nội dung (attached).".into());
    }
    Ok(Report { signatures: vec![r], notes })
}

/// `.p7s` có thể là DER hoặc PEM (`-----BEGIN PKCS7-----`).
fn cms_der(b: &[u8]) -> Vec<u8> {
    if b.starts_with(b"-----BEGIN") {
        let text = String::from_utf8_lossy(b);
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        if let Some(d) = crate::x509::base64(&body) {
            return d;
        }
    }
    b.to_vec()
}

// ------------------------------------------------------------------ chung

#[allow(clippy::too_many_arguments)]
fn common_checks(
    r: &mut SignatureReport,
    cms: &cms::CmsCheck,
    integrity: std::result::Result<(), String>,
    extra_certs: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    crls: &[Vec<u8>],
    opts: &VerifyOptions,
) {
    r.signer = cms.signer.as_deref().and_then(|c| CertInfo::parse(c).ok());
    r.algorithm = cms.scheme.map(|s| s.label());
    if r.claimed_time.is_none() {
        r.claimed_time = cms.signing_time;
    }
    match &integrity {
        Ok(()) => r.checks.push(pass("Toàn vẹn", "Nội dung không bị thay đổi kể từ khi ký")),
        Err(e) => r.checks.push(fail("Toàn vẹn", capitalize(e))),
    }
    let mut pool: Vec<Vec<u8>> = cms.certs.iter().chain(extra_certs).cloned().collect();

    // Dấu thời gian trên giá trị chữ ký.
    if let Some(token) = &cms.timestamp_token {
        r.timestamp = Some(check_timestamp(token, &cms.signature, extra_certs, opts, &mut pool));
    }
    match &r.timestamp {
        Some(t) if t.trusted => {
            r.checks.push(pass("Dấu thời gian", format!("{} xác nhận chữ ký có từ {}", t.tsa, local(t.time))))
        }
        Some(t) => r.checks.push(warn(
            "Dấu thời gian",
            format!("Dấu thời gian không dùng được: {}", t.problem.clone().unwrap_or_default()),
        )),
        None => r.checks.push(info(
            "Dấu thời gian",
            "Không có dấu thời gian — giờ ký là giờ trên máy người ký, không được chứng thực",
        )),
    }

    let Some(cert) = cms.signer.clone() else { return };
    let at = r.signing_time().unwrap_or_else(Utc::now);
    let issuer = chain_and_validity(r, &cert, &pool, at, false, opts);

    // Thu hồi.
    let status = revocation::check(&cert, issuer.as_deref(), ocsps, crls, &pool, opts.online);
    let ts_time = r.timestamp.as_ref().filter(|t| t.trusted).map(|t| t.time);
    let check = match status {
        RevStatus::Good { source, at: when } => pass(
            "Thu hồi",
            match when {
                Some(w) => format!("Chưa bị thu hồi ({source}, {})", local(w)),
                None => format!("Chưa bị thu hồi ({source})"),
            },
        ),
        RevStatus::Revoked { source, at: when } => match (when, ts_time) {
            (Some(w), Some(ts)) if w > ts => warn(
                "Thu hồi",
                format!(
                    "Chứng thư bị thu hồi lúc {} — sau thời điểm ký đã được chứng thực, chữ ký vẫn có giá trị ({source})",
                    local(w)
                ),
            ),
            (Some(w), _) if w <= at => {
                fail("Thu hồi", format!("Chứng thư đã bị thu hồi lúc {}, trước thời điểm ký ({source})", local(w)))
            }
            (Some(w), None) => Check {
                state: CheckState::Warn,
                label: "Thu hồi",
                detail: format!(
                    "Chứng thư bị thu hồi lúc {} — chữ ký không có dấu thời gian để chứng minh đã ký trước đó ({source})",
                    local(w)
                ),
            },
            _ => fail("Thu hồi", format!("Chứng thư đã bị thu hồi ({source})")),
        },
        RevStatus::Unknown(why) => Check {
            state: CheckState::Warn,
            label: "Thu hồi",
            detail: format!("Chưa kiểm được trạng thái thu hồi: {why}"),
        },
    };
    r.checks.push(check);
}

/// Dựng chuỗi và kiểm thời hạn chứng thư tại `at`. Trả về CA cấp trên.
fn chain_and_validity(
    r: &mut SignatureReport,
    cert: &[u8],
    pool: &[Vec<u8>],
    at: DateTime<Utc>,
    tsa: bool,
    opts: &VerifyOptions,
) -> Option<Vec<u8>> {
    let mut issuer = None;
    match trust::build_chain(cert, pool, &opts.extra_roots, at, opts.online) {
        Ok(ch) => {
            r.chain = ch.chain.iter().filter_map(|c| CertInfo::parse(c).ok()).collect();
            issuer = ch.issuer().map(<[u8]>::to_vec);
            match ch.trusted {
                Ok(root) => r.checks.push(pass(
                    "Chứng thư",
                    format!(
                        "{} do CA tin cậy cấp — gốc “{root}”",
                        if tsa { "Máy chủ dấu thời gian" } else { "Chứng thư" }
                    ),
                )),
                Err(why) => r.checks.push(warn("Chứng thư", format!("Không xác minh được nguồn gốc chứng thư: {why}"))),
            }
        }
        Err(e) => r.checks.push(warn("Chứng thư", format!("{e:#}"))),
    }
    if let Ok(c) = CertInfo::parse(cert) {
        let when = local(at);
        if at < c.not_before {
            r.checks.push(fail("Thời hạn", format!("Chứng thư chưa có hiệu lực lúc ký ({when})")));
        } else if at > c.not_after {
            r.checks.push(fail(
                "Thời hạn",
                format!("Chứng thư đã hết hạn ngày {} — trước thời điểm ký ({when})", local(c.not_after)),
            ));
        } else {
            r.checks.push(pass(
                "Thời hạn",
                format!("Chứng thư còn hiệu lực lúc ký ({when}; hết hạn {})", local(c.not_after)),
            ));
        }
    }
    issuer
}

fn check_timestamp(
    token: &[u8],
    signature: &[u8],
    extra: &[Vec<u8>],
    opts: &VerifyOptions,
    pool: &mut Vec<Vec<u8>>,
) -> TimestampInfo {
    match cms::verify_timestamp(token, &[signature]) {
        Err(e) => {
            TimestampInfo { time: Utc::now(), tsa: String::new(), trusted: false, problem: Some(format!("{e:#}")) }
        }
        Ok((tcms, info, ok)) => {
            let tsa_name = tcms
                .signer
                .as_deref()
                .and_then(|c| CertInfo::parse(c).ok())
                .map(|c| c.subject_cn)
                .unwrap_or_else(|| "Máy chủ dấu thời gian".into());
            for c in &tcms.certs {
                if !pool.contains(c) {
                    pool.push(c.clone());
                }
            }
            let mut problem = ok.err();
            if problem.is_none()
                && let Some(cert) = &tcms.signer
            {
                let tsa_pool: Vec<Vec<u8>> = tcms.certs.iter().chain(extra).cloned().collect();
                match trust::build_chain(cert, &tsa_pool, &opts.extra_roots, info.time, opts.online) {
                    Ok(ch) => {
                        if let Err(why) = ch.trusted {
                            problem = Some(format!("không xác minh được máy chủ dấu thời gian: {why}"));
                        }
                    }
                    Err(e) => problem = Some(format!("{e:#}")),
                }
            }
            TimestampInfo { time: info.time, tsa: tsa_name, trusted: problem.is_none(), problem }
        }
    }
}

/// Chốt kết luận và câu tóm tắt. `forced`: kết luận đã biết (lỗi cấu trúc).
fn finish(r: &mut SignatureReport, forced: Option<Verdict>) {
    const ORDER: [&str; 6] = ["Toàn vẹn", "Phạm vi", "Chứng thư", "Thời hạn", "Thu hồi", "Dấu thời gian"];
    r.checks.sort_by_key(|c| ORDER.iter().position(|l| *l == c.label).unwrap_or(ORDER.len()));
    let fail_reason = r.checks.iter().find(|c| c.state == CheckState::Fail).map(|c| c.detail.clone());
    let warn_reason = r
        .checks
        .iter()
        .find(|c| c.state == CheckState::Warn && matches!(c.label, "Chứng thư" | "Thu hồi"))
        .map(|c| c.detail.clone());
    r.verdict = forced.unwrap_or(if fail_reason.is_some() {
        Verdict::Invalid
    } else if warn_reason.is_some() {
        Verdict::Indeterminate
    } else {
        Verdict::Valid
    });
    r.summary = match r.verdict {
        Verdict::Valid if r.kind == SignatureKind::DocTimestamp => "Dấu thời gian tài liệu hợp lệ".into(),
        Verdict::Valid => "Chữ ký hợp lệ".into(),
        Verdict::Invalid => fail_reason.unwrap_or_else(|| "Chữ ký không hợp lệ".into()),
        Verdict::Indeterminate => warn_reason.unwrap_or_else(|| "Chưa đủ căn cứ để kết luận".into()),
    };
}

fn local(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%d/%m/%Y %H:%M:%S").to_string()
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

fn pass(label: &'static str, detail: impl Into<String>) -> Check {
    Check { state: CheckState::Pass, label, detail: detail.into() }
}

fn info(label: &'static str, detail: impl Into<String>) -> Check {
    Check { state: CheckState::Info, label, detail: detail.into() }
}

fn warn(label: &'static str, detail: impl Into<String>) -> Check {
    Check { state: CheckState::Warn, label, detail: detail.into() }
}

fn fail(label: &'static str, detail: impl Into<String>) -> Check {
    Check { state: CheckState::Fail, label, detail: detail.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(checks: Vec<Check>) -> SignatureReport {
        let mut r = SignatureReport {
            kind: SignatureKind::Pdf,
            signer: None,
            chain: Vec::new(),
            field: None,
            page: None,
            reason: None,
            location: None,
            contact: None,
            format: String::new(),
            algorithm: None,
            claimed_time: None,
            timestamp: None,
            checks,
            verdict: Verdict::Valid,
            summary: String::new(),
        };
        finish(&mut r, None);
        r
    }

    #[test]
    fn verdict_levels() {
        let ok = report(vec![pass("Toàn vẹn", "x"), info("Dấu thời gian", "không có"), pass("Thu hồi", "x")]);
        assert_eq!(ok.verdict, Verdict::Valid);
        let unknown = report(vec![pass("Toàn vẹn", "x"), warn("Thu hồi", "mất mạng")]);
        assert_eq!((unknown.verdict, unknown.summary.as_str()), (Verdict::Indeterminate, "mất mạng"));
        // Sửa sau khi ký chỉ là cảnh báo, không đổi kết luận.
        assert_eq!(report(vec![warn("Phạm vi", "sửa")]).verdict, Verdict::Valid);
        let bad = report(vec![fail("Toàn vẹn", "băm sai"), warn("Chứng thư", "x")]);
        assert_eq!((bad.verdict, bad.summary.as_str()), (Verdict::Invalid, "băm sai"));
        let r = Report { signatures: vec![ok, unknown, bad], notes: vec![] };
        assert_eq!(r.verdict(), Some(Verdict::Invalid));
    }

    #[test]
    fn detached_content_next_to_signature() {
        let dir = std::env::temp_dir().join(format!("moc-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let doc = dir.join("hop-dong.docx");
        std::fs::write(&doc, b"x").unwrap();
        assert_eq!(detached_content_path(&dir.join("hop-dong.docx.p7s")), Some(doc));
        assert_eq!(detached_content_path(&dir.join("khac.txt.p7s")), None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
