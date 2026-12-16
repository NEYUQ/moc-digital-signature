//! Giao diện: khung cửa sổ và các trang.

mod certs;
mod help;
mod history;
mod modal;
mod settings;
mod sidebar;
mod sign;
mod titlebar;
mod toasts;
mod update;

use crate::state::{MocApp, Modal, Page};
use crate::theme as t;
use gpui::{Context, IntoElement, KeyDownEvent, Window, div, prelude::*, px};

pub const SIDEBAR_W: f32 = 232.;

pub const TOPBAR_H: f32 = 52.;

impl Render for MocApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body = match self.page {
            Page::Sign => self.render_sign(window, cx),
            Page::Certs => self.render_certs(window, cx),
            Page::History => self.render_history(window, cx),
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
            .on_key_down(cx.listener(|this, e: &KeyDownEvent, window, cx| match e.keystroke.key.as_str() {
                "escape" if this.modal.is_some() => this.close_modal(cx),
                "enter" if matches!(this.modal, Some(Modal::Secret { .. })) => this.submit_secret(window, cx),
                _ => {}
            }))
            .child(self.render_sidebar(cx))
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
