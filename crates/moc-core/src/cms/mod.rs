//! CMS (Cryptographic Message Syntax) — định dạng chữ ký dùng chung cho
//! PAdES (PDF) và CAdES (.p7s).

mod signed_data;
pub mod timestamp;

pub use signed_data::{CmsParams, build_detached, estimate_size};
pub use timestamp::{TSA_PRESETS, TimeStamp, VENDOR_TSA, tsa_for_vendor};
