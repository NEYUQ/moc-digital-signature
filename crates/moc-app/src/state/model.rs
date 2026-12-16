//! Kiểu dữ liệu của trạng thái giao diện.

use gpui::{Image, Pixels, Point, SharedString};
use moc_core::PdfInfo;
use std::path::PathBuf;
use std::sync::Arc;

/// Kích thước con dấu mặc định (pt).
pub const STAMP_W_PT: f32 = 200.0;

pub const STAMP_H_PT: f32 = 62.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Sign,
    Certs,
    History,
    Settings,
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
}

impl Doc {
    pub fn page_count(&self) -> usize {
        self.info.as_ref().map(|i| i.pages.len()).unwrap_or(0)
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
}

#[derive(Clone)]
pub enum SecretPurpose {
    Sign,
    AddPfx(PathBuf),
}

pub enum Modal {
    PickCert,
    Secret { purpose: SecretPurpose, error: Option<String> },
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Corner {
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}
