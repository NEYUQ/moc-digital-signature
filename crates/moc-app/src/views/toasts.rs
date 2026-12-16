//! Thông báo nổi góc dưới phải.

use crate::state::{MocApp, ToastKind};
use crate::theme as t;
use crate::ui::icon;
use gpui::{Context, FontWeight, IntoElement, div, prelude::*, px};

impl MocApp {
    pub(crate) fn render_toasts(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        div().absolute().bottom(px(20.)).right(px(20.)).flex().flex_col().gap(px(10.)).children(self.toasts.iter().map(
            |toast| {
                let id = toast.id;
                let (ic, color) = match toast.kind {
                    ToastKind::Ok => ("check", t::ok()),
                    ToastKind::Error => ("alert", t::danger()),
                };
                let reveal = toast.reveal.clone();
                div()
                    .id(("toast", id as usize))
                    .w(px(360.))
                    .flex()
                    .gap(px(12.))
                    .p(px(14.))
                    .bg(t::ink())
                    .text_color(gpui::rgb(0xF5F3EF))
                    .rounded(px(10.))
                    .shadow(vec![gpui::BoxShadow {
                        color: gpui::hsla(0., 0., 0., 0.25),
                        offset: gpui::point(px(0.), px(10.)),
                        blur_radius: px(30.),
                        spread_radius: px(-6.),
                        inset: false,
                    }])
                    .child(
                        div()
                            .size(px(22.))
                            .flex_none()
                            .rounded_full()
                            .bg(color)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon(ic, 13., gpui::white())),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .child(div().font_weight(FontWeight::SEMIBOLD).child(toast.title.clone()))
                            .children(
                                toast
                                    .body
                                    .clone()
                                    .map(|b| div().text_size(px(12.5)).text_color(gpui::rgb(0xBDB7AC)).child(b)),
                            )
                            .children(reveal.map(|p| {
                                div()
                                    .id(("toast-open", id as usize))
                                    .mt(px(4.))
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .text_size(px(12.5))
                                    .text_color(gpui::rgb(0xF2B8AE))
                                    .cursor_pointer()
                                    .hover(|s| s.text_color(gpui::white()))
                                    .child(icon("folder", 14., gpui::rgb(0xF2B8AE)))
                                    .child("Mở thư mục chứa tệp")
                                    .on_click(move |_, _, cx| cx.reveal_path(&p))
                            })),
                    )
                    .child(
                        div()
                            .id(("toast-x", id as usize))
                            .cursor_pointer()
                            .child(icon("x", 14., gpui::rgb(0x8C877D)))
                            .on_click(cx.listener(move |this, _, _, cx| this.dismiss_toast(id, cx))),
                    )
            },
        ))
    }
}
