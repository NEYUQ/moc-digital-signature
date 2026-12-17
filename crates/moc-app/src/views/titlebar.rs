//! Thanh tiêu đề tự vẽ (kéo cửa sổ, thu nhỏ, phóng to, đóng).

use super::TOPBAR_H;
use crate::state::{MocApp, Page};
use crate::theme as t;
use gpui::{Context, FontWeight, IntoElement, SharedString, Window, WindowControlArea, div, prelude::*, px};

impl MocApp {
    pub(crate) fn render_topbar(&mut self, window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let (title, sub): (&str, String) = match self.page {
            Page::Sign => (
                "Ký tài liệu",
                if self.docs.is_empty() {
                    "PDF ký nhúng chuẩn PAdES · tệp khác ký rời .p7s".into()
                } else {
                    format!("{} tài liệu · {} chờ ký", self.docs.len(), self.pending_count())
                },
            ),
            Page::Certs => ("Chứng thư số", "USB Token, kho chứng thư Windows và tệp PFX".into()),
            Page::History => ("Lịch sử ký", format!("{} lần ký gần nhất", self.history.len())),
            Page::Verify => ("Kiểm tra chữ ký", "PDF đã ký và chữ ký rời .p7s — toàn vẹn, chứng thư, thu hồi".into()),
            Page::Settings => ("Cài đặt", "Đầu ra, dấu thời gian, kiểm tra dài hạn và thư viện token".into()),
            Page::Help => ("Hướng dẫn", "Mộc làm được gì và cách dùng".into()),
        };
        let maximized = window.is_maximized();
        let ctl = |id: &'static str, ic: &'static str, area: WindowControlArea, close: bool| {
            div()
                .id(id)
                .w(px(46.))
                .h(px(34.))
                .flex()
                .items_center()
                .justify_center()
                .window_control_area(area)
                .hover(
                    move |s| if close { s.bg(gpui::rgb(0xC42B1C)).text_color(gpui::white()) } else { s.bg(t::hover()) },
                )
                .text_color(t::ink2())
                .child(
                    gpui::svg()
                        .path(SharedString::from(format!("icons/{ic}.svg")))
                        .size(px(16.))
                        .text_color(gpui::rgb(0x55514A)),
                )
        };
        div()
            .h(px(TOPBAR_H))
            .flex_none()
            .flex()
            .items_start()
            .border_b_1()
            .border_color(t::border())
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .px(px(24.))
                    .window_control_area(WindowControlArea::Drag)
                    .min_w_0()
                    .child(div().flex_none().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child(title))
                    .child(div().min_w_0().truncate().text_size(px(12.5)).text_color(t::ink3()).child(sub)),
            )
            .child(
                div()
                    .flex()
                    .child(ctl("win-min", "win-min", WindowControlArea::Min, false))
                    .child(ctl(
                        "win-max",
                        if maximized { "win-restore" } else { "win-max" },
                        WindowControlArea::Max,
                        false,
                    ))
                    .child(ctl("win-close", "win-close", WindowControlArea::Close, true)),
            )
    }
}
