//! Ký một tệp hoàn chỉnh: đọc, chọn định dạng chữ ký, ghi tệp đầu ra.

use crate::config::Settings;
use crate::detached;
use crate::keystore::{Identity, RawSigner};
use crate::pdf::{self, PdfSignOptions};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use std::path::{Path, PathBuf};

pub fn is_pdf(path: &Path) -> bool {
    path.extension().map(|e| e.eq_ignore_ascii_case("pdf")).unwrap_or(false)
}

/// Đường dẫn tệp đầu ra không trùng tệp đã có.
pub fn output_path(input: &Path, settings: &Settings) -> PathBuf {
    let dir = settings.output_dir.clone().unwrap_or_else(|| input.parent().map(Path::to_path_buf).unwrap_or_default());
    let stem = input.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name = input.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let make = |n: usize| -> PathBuf {
        let suffix = if n > 1 { format!(" ({n})") } else { String::new() };
        if is_pdf(input) {
            dir.join(format!("{stem}{}{suffix}.pdf", settings.output_suffix))
        } else {
            dir.join(format!("{name}{suffix}.p7s"))
        }
    };
    let mut n = 1;
    loop {
        let p = make(n);
        if !p.exists() {
            return p;
        }
        n += 1;
    }
}

/// Ký một tệp: PDF → PDF có chữ ký nhúng; tệp khác → chữ ký rời .p7s.
pub fn sign_file(
    input: &Path,
    identity: &Identity,
    signer: &mut dyn RawSigner,
    pdf_options: &PdfSignOptions,
    settings: &Settings,
) -> Result<SignOutcome> {
    let bytes = std::fs::read(input).with_context(|| format!("không đọc được {}", input.display()))?;
    let out = output_path(input, settings);
    let (signed, ts, ltv) = if is_pdf(input) {
        let r = pdf::sign_pdf(&bytes, identity, signer, pdf_options)?;
        (r.bytes, r.timestamp, r.ltv)
    } else {
        let (b, ts) = detached::sign_detached(&bytes, identity, signer, pdf_options.tsa_url.as_deref())?;
        (b, ts, None)
    };
    std::fs::write(&out, signed).with_context(|| format!("không ghi được {}", out.display()))?;
    Ok(SignOutcome { output: out, timestamp: ts.map(|t| t.time), ltv })
}

/// Kết quả ký một tệp.
#[derive(Clone, Debug)]
pub struct SignOutcome {
    pub output: PathBuf,
    /// Thời điểm do máy chủ TSA xác nhận (nếu có đóng dấu thời gian).
    pub timestamp: Option<DateTime<Utc>>,
    /// Kết quả nhúng dữ liệu thu hồi (PDF, khi bật B-LT).
    pub ltv: Option<pdf::LtvReport>,
}
