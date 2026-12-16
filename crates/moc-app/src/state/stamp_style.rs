//! Mẫu con dấu: kiểu, dòng thông tin, ảnh chữ ký tay / con dấu theo chứng thư,
//! kéo giãn kích thước. Bố cục và nội dung lấy từ `moc_core::pdf::stamp` để bản
//! xem trước khớp với tệp đã ký.

use super::*;
use gpui::{Context, Image, ImageFormat, PathPromptOptions, Pixels, Point, Window};
use moc_core::config::StampImageKind;
use moc_core::pdf::stamp::{DateStyle, LabelLang, StampAppearance, StampField, StampImage, StampLayout};
use std::sync::Arc;

/// Kích thước con dấu nhỏ nhất (pt).
pub const STAMP_MIN_PT: (f32, f32) = (60., 24.);

/// Ảnh đã nạp: bản cho lõi PDF và bản để giao diện hiển thị.
#[derive(Clone)]
pub struct LoadedImage {
    pub core: Arc<StampImage>,
    pub view: Arc<Image>,
}

impl LoadedImage {
    fn new(core: Arc<StampImage>) -> Option<Self> {
        let png = core.to_png().ok()?;
        Some(Self { view: Arc::new(Image::from_bytes(ImageFormat::Png, png)), core })
    }
}

/// Ảnh của chứng thư đang chọn.
#[derive(Clone, Default)]
pub struct StampAssets {
    /// Thumbprint chứng thư đã nạp ảnh (None = chưa nạp / không có chứng thư).
    pub thumb: Option<String>,
    pub signature: Option<LoadedImage>,
    pub seal: Option<LoadedImage>,
}

impl StampAssets {
    pub fn get(&self, kind: StampImageKind) -> Option<&LoadedImage> {
        match kind {
            StampImageKind::Signature => self.signature.as_ref(),
            StampImageKind::Seal => self.seal.as_ref(),
        }
    }
}

/// Đang kéo góc để đổi cỡ con dấu.
pub struct Resize {
    pub start_mouse: Point<Pixels>,
    /// Kích thước (pt) lúc bắt đầu kéo.
    pub start_size: (f32, f32),
}

impl MocApp {
    /// Nạp lại ảnh khi chứng thư đang chọn đổi (gọi lúc vẽ, rẻ khi không đổi).
    pub fn sync_stamp_assets(&mut self) {
        let thumb = self.current_identity().map(|i| i.cert.thumbprint.clone());
        if self.stamp_assets.thumb == thumb {
            return;
        }
        let load = |kind| thumb.as_deref().and_then(|t| self.settings.stamp_image(t, kind)).and_then(LoadedImage::new);
        self.stamp_assets =
            StampAssets { signature: load(StampImageKind::Signature), seal: load(StampImageKind::Seal), thumb };
        self.clamp_stamp();
    }

    /// Mẫu con dấu dùng khi ký và khi vẽ bản xem trước.
    pub fn stamp_appearance(&self) -> StampAppearance {
        StampAppearance {
            style: self.settings.stamp_style.clone(),
            signature: self.stamp_assets.signature.as_ref().map(|i| i.core.clone()),
            seal: self.stamp_assets.seal.as_ref().map(|i| i.core.clone()),
        }
    }

    /// Kiểu cần ảnh mà chứng thư chưa có ảnh nào (khi đó ký theo kiểu chỉ chữ).
    pub fn stamp_missing_images(&self) -> bool {
        let l = self.settings.stamp_style.layout;
        l.uses_signature() && self.stamp_assets.signature.is_none() && self.stamp_assets.seal.is_none()
    }

    fn save_stamp_style(&mut self, cx: &mut Context<Self>) {
        self.clamp_stamp();
        self.settings.save();
        cx.notify();
    }

    pub fn set_stamp_layout(&mut self, layout: StampLayout, cx: &mut Context<Self>) {
        if self.settings.stamp_style.layout == layout {
            return;
        }
        // Giữ nguyên góc dưới-phải của con dấu khi đổi cỡ theo kiểu mới.
        let (fw, fh) = self.stamp_frac();
        let br = (self.stamp_pos.0 + fw, self.stamp_pos.1 + fh);
        self.settings.stamp_style.layout = layout;
        self.settings.stamp_style.size = None;
        let (fw, fh) = self.stamp_frac();
        self.stamp_pos = (br.0 - fw, br.1 - fh);
        self.save_stamp_style(cx);
    }

    pub fn toggle_stamp_field(&mut self, f: StampField, cx: &mut Context<Self>) {
        self.settings.stamp_style.toggle(f);
        self.save_stamp_style(cx);
    }

    pub fn set_stamp_lang(&mut self, lang: LabelLang, cx: &mut Context<Self>) {
        self.settings.stamp_style.lang = lang;
        self.open_menu = None;
        self.save_stamp_style(cx);
    }

    pub fn set_stamp_date(&mut self, date: DateStyle, cx: &mut Context<Self>) {
        self.settings.stamp_style.date = date;
        self.open_menu = None;
        self.save_stamp_style(cx);
    }

    pub fn reset_stamp_size(&mut self, cx: &mut Context<Self>) {
        self.settings.stamp_style.size = None;
        self.save_stamp_style(cx);
    }

    /// Kích thước trang đang xem (pt, theo hướng nhìn).
    fn view_page_pt(&self) -> (f32, f32) {
        self.view_page_size().unwrap_or((595., 842.))
    }

    /// Kéo góc con dấu: đổi cỡ theo độ dời chuột (px) ở tỉ lệ `scale` px/pt.
    pub fn resize_stamp_to(&mut self, mouse: Point<Pixels>, scale: f32, cx: &mut Context<Self>) {
        let Some(r) = self.resize.as_ref() else { return };
        let (pw, ph) = self.view_page_pt();
        // Không cho tràn khỏi mép phải/dưới của trang.
        let max_w = ((1. - self.stamp_pos.0) * pw).min(pw * 0.9);
        let max_h = ((1. - self.stamp_pos.1) * ph).min(ph * 0.5);
        let w = r.start_size.0 + f32::from(mouse.x - r.start_mouse.x) / scale;
        let h = r.start_size.1 + f32::from(mouse.y - r.start_mouse.y) / scale;
        let size =
            (w.clamp(STAMP_MIN_PT.0, max_w.max(STAMP_MIN_PT.0)), h.clamp(STAMP_MIN_PT.1, max_h.max(STAMP_MIN_PT.1)));
        self.settings.stamp_style.size = Some((size.0.round(), size.1.round()));
        cx.notify();
    }

    pub fn finish_resize(&mut self, cx: &mut Context<Self>) {
        if self.resize.take().is_some() {
            self.save_stamp_style(cx);
        }
    }

    /// Chọn ảnh chữ ký tay / con dấu cho chứng thư đang chọn.
    pub fn pick_stamp_image(&mut self, kind: StampImageKind, window: &mut Window, cx: &mut Context<Self>) {
        let Some(thumb) = self.current_identity().map(|i| i.cert.thumbprint.clone()) else { return };
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                match kind {
                    StampImageKind::Signature => "Chọn ảnh chữ ký tay (PNG/JPEG)",
                    StampImageKind::Seal => "Chọn ảnh con dấu (PNG/JPEG)",
                }
                .into(),
            ),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let res = cx.background_executor().spawn(async move { StampImage::load(&path) }).await;
            this.update(cx, |this, cx| {
                let res = res.and_then(|img| {
                    this.settings.store_stamp_image(&thumb, kind, &img)?;
                    Ok(img)
                });
                match res {
                    Ok(_) => {
                        this.settings.save();
                        // Nạp lại từ tệp đã lưu.
                        this.stamp_assets.thumb = None;
                        this.sync_stamp_assets();
                        cx.notify();
                    }
                    Err(e) => {
                        this.toast(ToastKind::Error, "Không dùng được ảnh này", Some(format!("{e:#}").into()), None, cx)
                    }
                }
            })
            .ok();
        })
        .detach();
    }

    /// Nhớ lý do tự gõ (không phải lý do gợi ý sẵn) để lần sau chọn lại.
    pub fn remember_reason(&mut self) {
        let r = self.settings.reason.trim().to_string();
        if r.is_empty() || REASON_PRESETS.contains(&r.as_str()) {
            return;
        }
        let recent = &mut self.settings.recent_reasons;
        recent.retain(|x| x != &r);
        recent.insert(0, r);
        recent.truncate(RECENT_REASONS_MAX);
        self.settings.save();
    }

    /// Lý do gợi ý: lý do gần đây trước, rồi lý do có sẵn.
    pub fn reason_options(&self) -> Vec<String> {
        let mut v = self.settings.recent_reasons.clone();
        v.extend(REASON_PRESETS.iter().map(|s| s.to_string()).filter(|p| !self.settings.recent_reasons.contains(p)));
        v
    }

    pub fn set_reason(&mut self, reason: String, cx: &mut Context<Self>) {
        self.reason.update(cx, |r, cx| r.set_text(reason, cx));
        self.open_menu = None;
        self.sync_settings(cx);
        cx.notify();
    }

    pub fn toggle_menu(&mut self, m: Menu, cx: &mut Context<Self>) {
        self.open_menu = if self.open_menu == Some(m) { None } else { Some(m) };
        cx.notify();
    }

    pub fn close_menu(&mut self, cx: &mut Context<Self>) {
        if self.open_menu.take().is_some() {
            cx.notify();
        }
    }

    pub fn open_stamp_style(&mut self, cx: &mut Context<Self>) {
        self.open_menu = None;
        self.modal = Some(Modal::StampStyle);
        cx.notify();
    }

    pub fn remove_stamp_image(&mut self, kind: StampImageKind, cx: &mut Context<Self>) {
        let Some(thumb) = self.current_identity().map(|i| i.cert.thumbprint.clone()) else { return };
        self.settings.remove_stamp_image(&thumb, kind);
        self.settings.save();
        self.stamp_assets.thumb = None;
        self.sync_stamp_assets();
        cx.notify();
    }
}
