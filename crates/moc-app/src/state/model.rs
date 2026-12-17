//! Kiểu dữ liệu của trạng thái giao diện.

use gpui::{Image, Pixels, Point, SharedString};
use moc_core::verify::Report;
use moc_core::{PasswordError, PdfInfo};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Sign,
    Certs,
    History,
    Verify,
    Settings,
    Help,
}

#[derive(Clone, PartialEq)]
pub enum DocStatus {
    Pending,
    Signing,
    Done(PathBuf),
    Failed(String),
}

pub struct Doc {
    pub path: PathBuf,
    pub name: SharedString,
    pub size: u64,
    pub is_pdf: bool,
    pub info: Option<PdfInfo>,
    pub error: Option<String>,
    pub status: DocStatus,
    /// Trang đang xem (0-based).
    pub view_page: usize,
    /// Mật khẩu mở PDF (chỉ giữ trong bộ nhớ, không lưu xuống đĩa).
    pub password: Option<String>,
    /// PDF cần mật khẩu: chưa nhập / nhập sai / cần mật khẩu chủ sở hữu.
    pub lock: Option<PasswordError>,
}

impl Doc {
    pub fn page_count(&self) -> usize {
        self.info.as_ref().map(|i| i.pages.len()).unwrap_or(0)
    }

    /// Chưa mở được nội dung (thiếu hoặc sai mật khẩu).
    pub fn is_locked(&self) -> bool {
        matches!(self.lock, Some(PasswordError::Required | PasswordError::Incorrect))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StampPage {
    First,
    Last,
    /// Trang cụ thể (0-based); tệp ít trang hơn sẽ dùng trang cuối.
    Index(usize),
}

impl StampPage {
    pub fn resolve(&self, count: usize) -> usize {
        match self {
            StampPage::First => 0,
            StampPage::Last => count.saturating_sub(1),
            StampPage::Index(i) => (*i).min(count.saturating_sub(1)),
        }
    }
}

pub struct PreviewImage {
    pub image: Arc<Image>,
    /// Bề rộng (px) ảnh đã dựng — phóng to quá mức này thì dựng lại nét hơn.
    pub width_px: u32,
}

/// Bề rộng ảnh trang nhỏ nhất / lớn nhất khi dựng (px).
pub const PREVIEW_PX_MIN: u32 = 1100;

pub const PREVIEW_PX_MAX: u32 = 4800;

/// Làm tròn bề rộng cần dựng lên bậc gần nhất (bước 700 px) để không dựng lại liên tục khi thu phóng.
pub fn preview_tier(needed_px: f32) -> u32 {
    const STEP: u32 = 700;
    let n = needed_px.max(0.).ceil() as u32;
    n.div_ceil(STEP).saturating_mul(STEP).clamp(PREVIEW_PX_MIN, PREVIEW_PX_MAX)
}

#[derive(Clone)]
pub enum SecretPurpose {
    Sign,
    AddPfx(PathBuf),
    /// Mật khẩu mở một tệp PDF.
    PdfPassword(PathBuf),
    /// Mật khẩu mở PDF cần kiểm tra chữ ký.
    VerifyPassword(PathBuf),
}

/// Một tệp trên trang Kiểm tra chữ ký.
pub struct VerifyItem {
    pub path: PathBuf,
    pub name: SharedString,
    pub status: VerifyStatus,
    /// Đang mở rộng phần chi tiết.
    pub expanded: bool,
    /// Mật khẩu PDF (chỉ trong bộ nhớ).
    pub password: Option<String>,
}

pub enum VerifyStatus {
    Checking,
    Done(Arc<Report>),
    Failed(String),
    /// PDF có mật khẩu: chưa nhập / nhập sai.
    Locked(PasswordError),
}

pub enum Modal {
    PickCert,
    /// Mẫu con dấu: kiểu, ảnh, dòng thông tin, nhãn, cách ghi ngày.
    StampStyle,
    /// Có bản cập nhật bắt buộc: chưa cập nhật thì không ký được.
    UpdateRequired,
    Secret {
        purpose: SecretPurpose,
        error: Option<String>,
    },
}

/// Menu thả xuống đang mở (chỉ một menu một lúc).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Menu {
    Reason,
    Lang,
    Date,
}

/// Lý do ký gợi ý sẵn.
pub const REASON_PRESETS: [&str; 5] = ["Phê duyệt tài liệu", "Đồng ý", "Xác nhận", "Tác giả", "Đã xem xét"];

/// Số lý do tự gõ được nhớ.
pub const RECENT_REASONS_MAX: usize = 5;

#[derive(Clone, Copy, PartialEq)]
pub enum ToastKind {
    Ok,
    Error,
}

pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub title: SharedString,
    pub body: Option<SharedString>,
    pub reveal: Option<PathBuf>,
}

pub struct Drag {
    pub start_mouse: Point<Pixels>,
    pub start: (f32, f32),
}
