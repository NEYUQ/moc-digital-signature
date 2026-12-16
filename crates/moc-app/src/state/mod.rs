//! Trạng thái ứng dụng (`MocApp`) và các thao tác trên nó, chia theo mảng.

mod documents;
mod identities;
mod model;
mod notify;
mod signing;
mod stamp;

pub use model::*;

use crate::ui::TextInput;
use gpui::{App, AppContext, Context, Entity, PathPromptOptions, Window};
use moc_core::config::{self};
use moc_core::keystore::pkcs11::Pkcs11Library;
use moc_core::{HistoryEntry, Identity, PdfFormat, Settings};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub struct MocApp {
    pub page: Page,
    pub settings: Settings,
    pub identities: Vec<Identity>,
    pub warnings: Vec<String>,
    pub scanning: bool,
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
    /// Kích thước (px) khung trang đang hiển thị — để đổi kéo chuột ra tỉ lệ.
    pub page_box: (f32, f32),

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
    pub secret: Entity<TextInput>,

    pub history: Vec<HistoryEntry>,
    pub detected_libs: Vec<Pkcs11Library>,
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
        let secret = cx.new(|cx| TextInput::new(cx, "••••••").masked());

        let mut app = Self {
            page: Page::Sign,
            visible_stamp: settings.visible_stamp,
            selected_identity: settings.last_identity.clone(),
            settings,
            identities: Vec::new(),
            warnings: Vec::new(),
            scanning: false,
            docs: Vec::new(),
            selected_doc: None,
            previews: HashMap::new(),
            preview_loading: HashSet::new(),
            stamp_pos: (0.0, 0.0),
            stamp_page: StampPage::Last,
            drag: None,
            page_box: (1.0, 1.0),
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
            secret,
            history: config::load_history(),
            detected_libs: Vec::new(),
        };
        app.stamp_pos = app.preset_pos(Corner::BottomRight, None);
        app.rescan(cx);
        // Tệp truyền qua dòng lệnh (Open with… / kéo thả lên biểu tượng).
        let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).filter(|p| p.is_file()).collect();
        if !args.is_empty() {
            app.add_files(args, cx);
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

    /// Tên máy chủ TSA đang dùng, để hiển thị gọn.
    pub fn tsa_label(&self) -> String {
        let url = self.settings.tsa_url.trim();
        moc_core::cms::TSA_PRESETS
            .iter()
            .find(|(_, u)| *u == url)
            .map(|(n, _)| n.to_string())
            .unwrap_or_else(|| url.trim_start_matches("https://").trim_start_matches("http://").to_string())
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
