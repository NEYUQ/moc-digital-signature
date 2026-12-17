//! Trạng thái ứng dụng (`MocApp`) và các thao tác trên nó, chia theo mảng.

mod documents;
mod identities;
mod model;
mod notify;
mod signing;
mod stamp;
mod stamp_style;
mod update;
mod verify;
mod zoom;

pub use model::*;
pub use stamp_style::{Resize, StampAssets};
pub use update::UpdateState;
pub use verify::verifiable;
pub use zoom::{PREVIEW_PAD, Pan, ZOOM_MAX, ZOOM_MIN, Zoom, ZoomAnchor, wheel_factor};

use crate::ui::TextInput;
use gpui::{App, AppContext, Context, Entity, FocusHandle, PathPromptOptions, ScrollHandle, Window};
use moc_core::config::{self};
use moc_core::keystore::pkcs11::Pkcs11Library;
use moc_core::{HistoryEntry, Identity, PdfFormat, Settings, Vendor};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct MocApp {
    pub page: Page,
    pub settings: Settings,
    pub identities: Vec<Identity>,
    pub warnings: Vec<String>,
    pub scanning: bool,
    rescan_pending: bool,
    pub selected_identity: Option<String>,

    pub docs: Vec<Doc>,
    pub selected_doc: Option<usize>,
    pub previews: HashMap<(PathBuf, usize), PreviewImage>,
    pub preview_loading: HashSet<(PathBuf, usize)>,

    pub visible_stamp: bool,
    /// Góc trên-trái con dấu theo tỉ lệ trang (0..1).
    pub stamp_pos: (f32, f32),
    pub stamp_page: StampPage,
    pub drag: Option<Drag>,
    /// Đang kéo góc để đổi cỡ con dấu.
    pub resize: Option<Resize>,
    /// Ảnh chữ ký tay / con dấu của chứng thư đang chọn.
    pub stamp_assets: StampAssets,
    /// Menu thả xuống đang mở.
    pub open_menu: Option<Menu>,
    /// Mở phần Bảo mật (dấu thời gian, B-LT) trong bảng tuỳ chọn.
    pub security_open: bool,
    /// Kích thước (px) khung trang đang hiển thị — để đổi kéo chuột ra tỉ lệ.
    pub page_box: (f32, f32),
    /// Mức thu phóng bản xem trước (giữ khi đổi trang/tài liệu).
    pub zoom: Zoom,
    /// Tỉ lệ px/pt "vừa khung" của lần vẽ gần nhất.
    pub fit_scale: f32,
    pub zoom_anchor: Option<ZoomAnchor>,
    pub preview_scroll: ScrollHandle,
    /// Giữ focus cho vùng xem trước để nhận phím tắt thu phóng (Ctrl + = / − / 0).
    pub preview_focus: FocusHandle,
    pub pan: Option<Pan>,
    /// Bề rộng (px thật) nên dùng khi dựng ảnh trang, theo mức thu phóng và DPI.
    pub preview_px: u32,

    pub modal: Option<Modal>,
    pub toasts: Vec<Toast>,
    next_toast: u64,
    pub signing: bool,
    pub sign_progress: (usize, usize),

    pub reason: Entity<TextInput>,
    pub location: Entity<TextInput>,
    pub contact: Entity<TextInput>,
    pub suffix: Entity<TextInput>,
    pub tsa_url: Entity<TextInput>,
    pub new_tsa_name: Entity<TextInput>,
    pub new_tsa_url: Entity<TextInput>,
    /// Nhà cung cấp đang chọn để đặt quy tắc TSA (trang Cài đặt).
    pub rule_vendor: Option<Vendor>,
    /// TSA đang được thử kết nối.
    pub tsa_probe: Option<String>,
    pub secret: Entity<TextInput>,

    pub history: Vec<HistoryEntry>,
    /// Tệp trên trang Kiểm tra chữ ký (mới nhất trước).
    pub verify_items: Vec<VerifyItem>,
    pub detected_libs: Vec<Pkcs11Library>,

    /// Bản cập nhật trên Microsoft Store (xem `update.rs`).
    pub update: UpdateState,
    pub update_installing: bool,
    /// Người dùng đã ẩn thông báo bản không bắt buộc (trong phiên này).
    pub update_dismissed: bool,
}

impl MocApp {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let settings = Settings::load();
        let mk = |cx: &mut Context<Self>, ph: &str, val: &str| {
            let val = val.to_string();
            let ph = ph.to_string();
            cx.new(move |cx| {
                let mut i = TextInput::new(cx, ph);
                i.set_text(val, cx);
                i
            })
        };
        let reason = mk(cx, "Ví dụ: Phê duyệt hợp đồng", &settings.reason);
        let location = mk(cx, "Ví dụ: Hà Nội", &settings.location);
        let contact = mk(cx, "Email hoặc số điện thoại", &settings.contact);
        let suffix = mk(cx, "_signed", &settings.output_suffix);
        let tsa_url = mk(cx, "http://…", &settings.tsa_url);
        let new_tsa_name = mk(cx, "Tên gợi nhớ", "");
        let new_tsa_url = mk(cx, "http://tsa.vi-du.vn", "");
        let secret = cx.new(|cx| TextInput::new(cx, "••••••").masked());

        let update = Self::initial_update_state(&settings);
        let mut app = Self {
            page: Page::Sign,
            visible_stamp: settings.visible_stamp,
            selected_identity: settings.last_identity.clone(),
            settings,
            identities: Vec::new(),
            warnings: Vec::new(),
            scanning: false,
            rescan_pending: false,
            docs: Vec::new(),
            selected_doc: None,
            previews: HashMap::new(),
            preview_loading: HashSet::new(),
            stamp_pos: (0.0, 0.0),
            stamp_page: StampPage::Last,
            drag: None,
            resize: None,
            stamp_assets: StampAssets::default(),
            open_menu: None,
            security_open: false,
            page_box: (1.0, 1.0),
            zoom: Zoom::Fit,
            fit_scale: 1.0,
            zoom_anchor: None,
            preview_scroll: ScrollHandle::new(),
            preview_focus: cx.focus_handle(),
            pan: None,
            preview_px: PREVIEW_PX_MIN,
            modal: None,
            toasts: Vec::new(),
            next_toast: 0,
            signing: false,
            sign_progress: (0, 0),
            reason,
            location,
            contact,
            suffix,
            tsa_url,
            new_tsa_name,
            new_tsa_url,
            rule_vendor: None,
            tsa_probe: None,
            secret,
            history: config::load_history(),
            verify_items: Vec::new(),
            detected_libs: Vec::new(),
            update,
            update_installing: false,
            update_dismissed: false,
        };
        app.stamp_pos = app.default_stamp_pos();
        app.rescan(cx);
        app.start_update_checks(cx);
        // Tệp truyền qua dòng lệnh (Open with… / kéo thả lên biểu tượng).
        // Chữ ký rời .p7s mở bằng Mộc thì kiểm tra; tệp khác thì đưa vào danh sách ký.
        let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).filter(|p| p.is_file()).collect();
        let (to_verify, to_sign): (Vec<PathBuf>, Vec<PathBuf>) =
            args.into_iter().partition(|p| verifiable(p) && !moc_core::is_pdf(p));
        if !to_sign.is_empty() {
            app.add_files(to_sign, cx);
        }
        if !to_verify.is_empty() {
            app.add_verify_files(to_verify, cx);
        }
        let _ = window;
        app
    }

    // -------------------------------------------------------- cài đặt

    pub fn sync_settings(&mut self, cx: &mut Context<Self>) {
        self.settings.reason = self.reason.read(cx).text();
        self.settings.location = self.location.read(cx).text();
        self.settings.contact = self.contact.read(cx).text();
        let suffix = self.suffix.read(cx).text();
        self.settings.output_suffix = if suffix.trim().is_empty() { "_signed".into() } else { suffix };
        self.settings.visible_stamp = self.visible_stamp;
        self.settings.tsa_url = self.tsa_url.read(cx).text().trim().to_string();
        self.settings.save();
    }

    pub fn set_timestamp(&mut self, on: bool, cx: &mut Context<Self>) {
        self.settings.timestamp = on;
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn set_tsa_url(&mut self, url: &str, cx: &mut Context<Self>) {
        self.tsa_url.update(cx, |i, cx| i.set_text(url.to_string(), cx));
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn set_pdf_format(&mut self, f: PdfFormat, cx: &mut Context<Self>) {
        self.settings.pdf_format = f;
        self.sync_settings(cx);
        cx.notify();
    }

    /// Tên máy chủ TSA sẽ dùng cho chứng thư đang chọn, để hiển thị gọn.
    pub fn tsa_label(&self) -> String {
        let mut s = self.settings.clone();
        s.timestamp = true;
        match self.current_identity() {
            Some(id) => {
                let url = s.tsa_for(&id.cert).unwrap_or_default();
                let name = s.tsa_name(&url);
                if s.tsa_by_vendor && s.vendor_rule(id.cert.vendor).is_some() {
                    format!("{name} (theo nhà cung cấp {})", id.cert.vendor.short())
                } else {
                    name
                }
            }
            None => s.tsa_name(&s.tsa_url),
        }
    }

    pub fn set_tsa_by_vendor(&mut self, on: bool, cx: &mut Context<Self>) {
        self.settings.tsa_by_vendor = on;
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn set_ltv(&mut self, on: bool, cx: &mut Context<Self>) {
        self.settings.ltv = on;
        self.sync_settings(cx);
        cx.notify();
    }

    /// Thêm TSA từ hai ô nhập ở trang Cài đặt.
    pub fn add_custom_tsa(&mut self, cx: &mut Context<Self>) {
        let url = self.new_tsa_url.read(cx).text().trim().to_string();
        let name = self.new_tsa_name.read(cx).text().trim().to_string();
        if !(url.starts_with("http://") || url.starts_with("https://")) || url.len() < 12 {
            self.toast(
                ToastKind::Error,
                "Địa chỉ TSA chưa đúng",
                Some("Địa chỉ phải bắt đầu bằng http:// hoặc https://".into()),
                None,
                cx,
            );
            return;
        }
        let name = if name.is_empty() { self.settings.tsa_name(&url) } else { name };
        self.settings.custom_tsa.retain(|e| e.url != url);
        self.settings.custom_tsa.push(config::TsaEntry { name, url });
        self.new_tsa_name.update(cx, |i, cx| i.set_text("", cx));
        self.new_tsa_url.update(cx, |i, cx| i.set_text("", cx));
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn remove_custom_tsa(&mut self, url: &str, cx: &mut Context<Self>) {
        self.settings.custom_tsa.retain(|e| e.url != url);
        self.settings.vendor_tsa.retain(|_, u| u != url);
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn set_vendor_rule(&mut self, vendor: Vendor, url: Option<String>, cx: &mut Context<Self>) {
        match url {
            Some(u) => {
                self.settings.vendor_tsa.insert(vendor, u);
            }
            None => {
                self.settings.vendor_tsa.remove(&vendor);
            }
        }
        self.rule_vendor = None;
        self.sync_settings(cx);
        cx.notify();
    }

    /// Thử xin dấu thời gian từ một TSA và báo kết quả.
    pub fn probe_tsa(&mut self, url: String, cx: &mut Context<Self>) {
        if self.tsa_probe.is_some() {
            return;
        }
        self.tsa_probe = Some(url.clone());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let u = url.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    let t0 = std::time::Instant::now();
                    moc_core::cms::timestamp::request(&u, b"moc tsa probe").map(|ts| (ts, t0.elapsed()))
                })
                .await;
            this.update(cx, |this, cx| {
                this.tsa_probe = None;
                let name = this.settings.tsa_name(&url);
                match res {
                    Ok((ts, dt)) => this.toast(
                        ToastKind::Ok,
                        format!("{name} trả lời tốt"),
                        Some(
                            format!(
                                "Thời điểm máy chủ: {} · {} ms",
                                ts.time.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S"),
                                dt.as_millis()
                            )
                            .into(),
                        ),
                        None,
                        cx,
                    ),
                    Err(e) => this.toast(
                        ToastKind::Error,
                        format!("{name} không dùng được"),
                        Some(format!("{e:#}").into()),
                        None,
                        cx,
                    ),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn pick_output_dir(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Chọn thư mục lưu tệp đã ký".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            this.update(cx, |this, cx| {
                this.settings.output_dir = paths.into_iter().next();
                this.settings.save();
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        self.sync_settings(cx);
        self.page = page;
        cx.notify();
    }
}

pub fn open_path(path: &Path, cx: &mut App) {
    cx.open_with_system(path);
}
