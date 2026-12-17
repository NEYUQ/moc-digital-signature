//! Trang "Lịch sử ký".

use crate::state::{MocApp, open_path};
use crate::theme as t;
use crate::ui::{self, button, icon_button};
use gpui::{AnyElement, Context, FontWeight, IntoElement, Window, div, prelude::*, px};

impl MocApp {
    pub fn render_history(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let header = |label: &str, w: Option<f32>| {
            let d = div()
                .text_size(px(11.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t::ink3())
                .child(label.to_uppercase());
            match w {
                Some(w) => d.w(px(w)).flex_none(),
                None => d.flex_1().min_w_0(),
            }
        };
        let rows = self.history.iter().enumerate().map(|(i, h)| {
            let out = h.output.clone();
            let out2 = h.output.clone();
            let out3 = h.output.clone();
            let exists = h.output.exists();
            let name = h.output.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let dir = h.output.parent().map(|p| p.display().to_string()).unwrap_or_default();
            div()
                .id(("h", i))
                .group("h-row")
                .flex()
                .items_center()
                .gap(px(16.))
                .px(px(18.))
                .py(px(11.))
                .border_t_1()
                .border_color(t::border())
                .hover(|s| s.bg(t::app_bg()))
                .child(
                    div()
                        .w(px(128.))
                        .flex_none()
                        .flex()
                        .flex_col()
                        .child(div().child(h.time.format("%d/%m/%Y").to_string()))
                        .child(
                            div().text_size(px(12.)).text_color(t::ink3()).child(h.time.format("%H:%M:%S").to_string()),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .truncate()
                                .when(!exists, |d| d.text_color(t::ink3()).line_through())
                                .child(name),
                        )
                        .child(div().text_size(px(12.)).text_color(t::ink3()).truncate().child(dir)),
                )
                .child(
                    div()
                        .w(px(220.))
                        .flex_none()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(div().truncate().child(h.signer.clone()))
                        .child(
                            div()
                                .flex()
                                .gap(px(6.))
                                .child(ui::vendor_tag(h.vendor))
                                .child(div().text_size(px(12.)).text_color(t::ink3()).child(format!("· {}", h.source)))
                                .when(h.timestamp.is_some(), |d| {
                                    d.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(3.))
                                            .text_size(px(12.))
                                            .text_color(t::ok())
                                            .child(ui::icon("clock", 12., t::ok()))
                                            .child("TSA"),
                                    )
                                })
                                .when(h.ltv.is_some(), |d| {
                                    let full = h.ltv == Some(true);
                                    let c = if full { t::ok() } else { t::warn() };
                                    d.child(div().text_size(px(12.)).text_color(c).child(if full {
                                        "B-LT"
                                    } else {
                                        "B-LT thiếu"
                                    }))
                                }),
                        ),
                )
                .child(
                    div()
                        .w(px(96.))
                        .flex_none()
                        .flex()
                        .justify_end()
                        .gap(px(2.))
                        .invisible()
                        .group_hover("h-row", |s| s.visible())
                        .when(exists, |d| {
                            d.child(
                                icon_button(("verify", i), "shield")
                                    .build()
                                    .tooltip(ui::tooltip("Kiểm tra chữ ký"))
                                    .on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            this.add_verify_files(vec![out3.clone()], cx)
                                        }),
                                    ),
                            )
                            .child(
                                icon_button(("open", i), "external")
                                    .build()
                                    .on_click(move |_, _, cx| open_path(&out, cx)),
                            )
                            .child(
                                icon_button(("reveal", i), "folder")
                                    .build()
                                    .on_click(move |_, _, cx| cx.reveal_path(&out2)),
                            )
                        }),
                )
        });

        div()
            .id("history-page")
            .size_full()
            .overflow_y_scroll()
            .p(px(28.))
            .flex()
            .flex_col()
            .gap(px(16.))
            .when(!self.history.is_empty(), |d| {
                d.child(div().flex().justify_end().child(
                    button("clear-history", "Xoá lịch sử").small().ghost().icon("trash").build().on_click(cx.listener(
                        |this, _, _, cx| {
                            moc_core::config::clear_history();
                            this.history.clear();
                            cx.notify();
                        },
                    )),
                ))
            })
            .child(if self.history.is_empty() {
                ui::card()
                    .child(ui::empty_state(
                        "clock",
                        "Chưa có lần ký nào",
                        "Các tài liệu bạn ký sẽ xuất hiện ở đây để mở lại nhanh.",
                    ))
                    .into_any_element()
            } else {
                ui::card()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .gap(px(16.))
                            .px(px(18.))
                            .py(px(10.))
                            .bg(t::app_bg())
                            .child(header("Thời gian", Some(128.)))
                            .child(header("Tệp đã ký", None))
                            .child(header("Người ký", Some(220.)))
                            .child(header("", Some(96.))),
                    )
                    .children(rows)
                    .into_any_element()
            })
            .into_any_element()
    }
}
