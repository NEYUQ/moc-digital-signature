//! Giao diện: khung cửa sổ và các trang.

mod certs;
mod help;
mod history;
mod modal;
mod settings;
mod sidebar;
mod sign;
mod stamp_style;
mod titlebar;
mod toasts;
mod update;
mod verify;

use crate::state::{MocApp, Modal, Page, Zoom};
use crate::theme as t;
use gpui::{Context, IntoElement, KeyDownEvent, Window, div, prelude::*, px};

pub const TOPBAR_H: f32 = 52.;

/// Chiều cao dải thông báo cập nhật (khi đang hiện).
pub const BANNER_H: f32 = 46.;

/// Bề rộng các cột theo bề rộng cửa sổ — màn hình hẹp thu gọn thanh bên thành
/// cột biểu tượng và co danh sách, bảng tuỳ chọn để nhường chỗ cho trang PDF.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Layout {
    pub sidebar_w: f32,
    /// Thanh bên chỉ có biểu tượng.
    pub compact_nav: bool,
    pub list_w: f32,
    pub panel_w: f32,
    /// Bề rộng vùng nội dung bên phải thanh bên.
    pub content_w: f32,
}

impl Layout {
    pub fn of(window: &Window) -> Self {
        Self::for_width(f32::from(window.viewport_size().width))
    }

    pub fn for_width(w: f32) -> Self {
        let l = Self::columns(w);
        Layout { content_w: w - l.sidebar_w, ..l }
    }

    fn columns(w: f32) -> Self {
        if w < 1180. {
            Layout { sidebar_w: 64., compact_nav: true, list_w: 216., panel_w: 284., content_w: 0. }
        } else if w < 1480. {
            Layout { sidebar_w: 216., compact_nav: false, list_w: 244., panel_w: 304., content_w: 0. }
        } else if w < 2000. {
            Layout { sidebar_w: 232., compact_nav: false, list_w: 272., panel_w: 324., content_w: 0. }
        } else {
            Layout { sidebar_w: 248., compact_nav: false, list_w: 300., panel_w: 348., content_w: 0. }
        }
    }

    /// Số cột thẻ cho lưới có bề rộng thẻ tối thiểu `min_card` (trừ lề trang 2 × 28).
    pub fn grid_cols(&self, min_card: f32, gap: f32) -> u16 {
        let usable = self.content_w - 56.;
        (((usable + gap) / (min_card + gap)).floor() as u16).clamp(1, 3)
    }
}

impl Render for MocApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match self.page {
            Page::Sign => self.render_sign(window, cx),
            Page::Certs => self.render_certs(window, cx),
            Page::History => self.render_history(window, cx),
            Page::Verify => self.render_verify(window, cx),
            Page::Settings => self.render_settings(window, cx),
            Page::Help => self.render_help(window, cx),
        };

        div()
            .id("root")
            .relative()
            .size_full()
            .flex()
            .font_family(t::FONT)
            .text_size(px(13.))
            .text_color(t::ink())
            .bg(t::app_bg())
            .on_key_down(cx.listener(|this, e: &KeyDownEvent, window, cx| {
                let ctrl = e.keystroke.modifiers.control;
                let zoomable = ctrl && this.modal.is_none() && this.page == Page::Sign && this.current_doc().is_some();
                match e.keystroke.key.as_str() {
                    "escape" if this.modal.is_some() => this.close_modal(cx),
                    "enter" if matches!(this.modal, Some(Modal::Secret { .. })) => this.submit_secret(window, cx),
                    "=" | "+" if zoomable => this.zoom_step(1, cx),
                    "-" if zoomable => this.zoom_step(-1, cx),
                    "0" if zoomable => this.set_zoom(Zoom::Fit, None, cx),
                    _ => {}
                }
            }))
            .child(self.render_sidebar(window, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_topbar(window, cx))
                    .children(self.render_update_banner(cx))
                    .child(div().flex_1().min_h_0().child(body)),
            )
            .children(self.render_modal(window, cx))
            .child(self.render_toasts(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::Layout;

    #[test]
    fn preview_keeps_room_at_every_width() {
        // Từ bề rộng tối thiểu của cửa sổ trở lên, trang PDF luôn còn ≥ 320 px.
        for w in (crate::MIN_WINDOW_W as u32..=3840).step_by(20) {
            let l = Layout::for_width(w as f32);
            let preview = w as f32 - l.sidebar_w - l.list_w - l.panel_w;
            assert!(preview >= 320., "w={w}: còn {preview}");
        }
    }
}
