//! Màn hình trống: kéo thả tệp vào.

use crate::state::MocApp;
use crate::theme as t;
use crate::ui::{button, icon};
use gpui::{Context, ExternalPaths, FontWeight, IntoElement, div, prelude::*, px};

impl MocApp {
    pub(crate) fn render_dropzone(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let step = |n: &str, title: &str, body: &str| {
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .gap(px(12.))
                .child(
                    div()
                        .size(px(24.))
                        .flex_none()
                        .rounded_full()
                        .border_1()
                        .border_color(t::border_strong())
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t::ink2())
                        .child(n.to_string()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(title.to_string()))
                        .child(div().text_size(px(12.5)).text_color(t::ink2()).child(body.to_string())),
                )
        };
        div()
            .size_full()
            .p(px(32.))
            .flex()
            .flex_col()
            .gap(px(28.))
            .child(
                div()
                    .id("dropzone")
                    .flex_1()
                    .min_h(px(320.))
                    .rounded(px(14.))
                    .border_2()
                    .border_dashed()
                    .border_color(t::border_strong())
                    .bg(t::surface())
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(18.))
                    .drag_over::<ExternalPaths>(|s, _, _, _| s.border_color(t::seal()).bg(t::seal_soft()))
                    .child(
                        div()
                            .size(px(56.))
                            .rounded(px(14.))
                            .bg(t::seal_soft())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("upload", 26., t::seal())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(20.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Kéo thả tài liệu vào đây"),
                            )
                            .child(
                                div()
                                    .text_color(t::ink2())
                                    .child("Hỗ trợ ký nhiều tệp một lần — PDF, Word, Excel, XML, ảnh…"),
                            ),
                    )
                    .child(
                        div().flex().gap(px(10.)).child(
                            button("pick-files", "Chọn tài liệu")
                                .primary()
                                .icon("plus")
                                .build()
                                .on_click(cx.listener(|this, _, window, cx| this.pick_files(window, cx))),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(28.))
                    .px(px(4.))
                    .child(step(
                        "1",
                        "Chọn tài liệu",
                        "PDF được ký nhúng theo chuẩn PAdES, các định dạng khác tạo tệp chữ ký rời .p7s.",
                    ))
                    .child(step(
                        "2",
                        "Chọn chứng thư",
                        "USB Token của VNPT, Viettel, BKAV, FPT, MISA, CA2, NewCA… hoặc tệp PFX.",
                    ))
                    .child(step("3", "Đặt con dấu và ký", "Kéo con dấu tới vị trí mong muốn, nhập PIN khi được hỏi.")),
            )
    }
}
