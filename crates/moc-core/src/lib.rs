//! # moc-core
//!
//! Lõi ký số của Mộc, không phụ thuộc giao diện.
//!
//! | Module      | Trách nhiệm |
//! |-------------|-------------|
//! | [`asn1`]    | Mã hoá / giải mã DER |
//! | [`x509`]    | Đọc chứng thư, nhận diện CA Việt Nam |
//! | [`keystore`]| Nguồn khoá: kho Windows, PKCS#11 (USB Token), PFX |
//! | [`cms`]     | CMS/CAdES, dấu thời gian RFC 3161 |
//! | [`pdf`]     | PAdES B-B/B-T/B-LT: incremental update, con dấu tiếng Việt, PDF có mật khẩu, xem trước |
//! | [`verify`]  | Kiểm tra chữ ký: PDF, .p7s, dấu thời gian, chuỗi tin cậy, thu hồi |
//! | [`config`]  | Cài đặt và lịch sử |
//!
//! Luồng ký: [`keystore::discover`] → [`keystore::open`] → [`sign_file`].

pub mod asn1;
pub mod cms;
pub mod config;
pub mod detached;
mod job;
pub mod keystore;
pub mod pdf;
#[cfg(windows)]
pub mod verify;
pub mod x509;

pub use config::{HistoryEntry, Settings};
pub use job::{SignOutcome, is_pdf, output_path, sign_file};
pub use keystore::{Identity, KeySource, RawSigner, SourceKind};
pub use pdf::{
    LtvReport, PasswordError, PdfFormat, PdfInfo, PdfSignOptions, StampAppearance, StampImage, StampLayout,
    StampPlacement, StampStyle,
};
pub use x509::{CertInfo, KeyAlgorithm, Vendor};
