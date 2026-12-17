//! Ký số PDF (PAdES).

mod appearance;
mod crypt;
mod font;
mod inspect;
mod ltv;
#[cfg(windows)]
pub mod preview;
mod serialize;
mod sign;
pub mod signatures;
pub mod stamp;

pub use inspect::{PageGeom, PasswordError, PdfInfo, inspect, inspect_with_password};
pub use ltv::LtvReport;
pub use sign::{SignedPdf, sign_pdf};
pub use stamp::{
    DateStyle, LabelLang, StampAppearance, StampField, StampImage, StampInfo, StampLayout, StampLine, StampStyle,
    stamp_layout, stamp_lines,
};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

/// Vị trí con dấu theo tỉ lệ trên trang đang hiển thị (0..1, gốc ở góc
/// trên-trái như trên màn hình) — ứng dụng không cần biết toạ độ PDF.
/// `w` hoặc `h` ≤ 0: dùng kích thước của mẫu con dấu, đặt ở góc dưới-phải.
#[derive(Clone, Copy, Debug)]
pub struct StampPlacement {
    pub page: usize,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

#[derive(Clone, Debug)]
pub struct PdfSignOptions {
    pub reason: String,
    pub location: String,
    pub contact: String,
    /// None = chữ ký ẩn (không có con dấu hiển thị).
    pub stamp: Option<StampPlacement>,
    /// Kiểu con dấu, các dòng thông tin, ảnh chữ ký tay / con dấu.
    pub appearance: StampAppearance,
    pub time: DateTime<Local>,
    /// Máy chủ dấu thời gian RFC 3161; None = không đóng dấu thời gian.
    pub tsa_url: Option<String>,
    pub format: PdfFormat,
    /// Nhúng OCSP/CRL vào `/DSS` — PAdES B-LT (cần mạng).
    pub ltv: bool,
    /// Mật khẩu mở tệp PDF (mật khẩu người dùng hoặc chủ sở hữu).
    pub password: Option<String>,
}

/// Kiểu chữ ký nhúng trong PDF (khoá /SubFilter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PdfFormat {
    /// PAdES chuẩn châu Âu/ETSI — khuyến nghị.
    #[default]
    Pades,
    /// adbe.pkcs7.detached — tương thích phần mềm kiểm tra đời cũ
    /// (một số cổng dịch vụ công, công cụ ký của VGCA trước đây).
    Pkcs7,
}

impl PdfFormat {
    pub fn sub_filter(&self) -> &'static str {
        match self {
            PdfFormat::Pades => "ETSI.CAdES.detached",
            PdfFormat::Pkcs7 => "adbe.pkcs7.detached",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            PdfFormat::Pades => "PAdES",
            PdfFormat::Pkcs7 => "PKCS#7 tương thích",
        }
    }
}
