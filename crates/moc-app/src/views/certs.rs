//! Trang "Chứng thư số".

use crate::state::MocApp;
use crate::theme as t;
use crate::ui::{self, button};
use gpui::{AnyElement, Context, FontWeight, IntoElement, SharedString, Window, div, prelude::*, px};
use moc_core::KeySource;

impl MocApp {
    pub fn render_certs(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let selected = self.selected_identity.clone();
        let cards = self.identities.iter().enumerate().map(|(i, id)| {
            let key = id.id();
            let active = selected.as_ref() == Some(&key);
            let c = &id.cert;
            let total = (c.not_after - c.not_before).num_days().max(1) as f32;
            let used = (chrono::Utc::now() - c.not_before).num_days().max(0) as f32;
            let frac = (used / total).clamp(0., 1.);
            let days = c.days_left();
            let (bar, status) = if !c.is_valid_now() {
                (t::danger(), ui::badge("Hết hiệu lực", t::danger(), t::seal_soft()))
            } else if days < 30 {
                (t::warn(), ui::badge(format!("Còn {days} ngày"), t::warn(), t::warn_soft()))
            } else {
                (t::ok(), ui::badge("Đang hiệu lực", t::ok(), t::ok_soft()))
            };
            let pfx_path = match &id.source {
                KeySource::Pfx { path } => Some(path.clone()),
                _ => None,
            };
            let row = |k: &str, v: String| {
                div()
                    .flex()
                    .gap(px(12.))
                    .text_size(px(12.5))
                    .child(div().w(px(92.)).flex_none().text_color(t::ink3()).child(k.to_string()))
                    .child(div().flex_1().min_w_0().truncate().text_color(t::ink2()).child(v))
            };
            ui::card()
                .id(("cert", i))
                .p(px(18.))
                .flex()
                .flex_col()
                .gap(px(14.))
                .when(active, |d| d.border_color(t::seal()))
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(px(14.))
                        .child(
                            div()
                                .size(px(40.))
                                .flex_none()
                                .rounded(px(10.))
                                .bg(t::tint(c.vendor.tint()))
                                .opacity(0.92)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(ui::icon(if pfx_path.is_some() { "key" } else { "usb" }, 20., gpui::white())),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(3.))
                                .child(
                                    div()
                                        .text_size(px(15.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .truncate()
                                        .child(c.subject_cn.clone()),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .child(ui::vendor_tag(c.vendor))
                                        .child(div().text_color(t::border_strong()).child("·"))
                                        .child(
                                            div().text_size(px(12.)).text_color(t::ink2()).whitespace_nowrap().child(
                                                if id.alternates.is_empty() {
                                                    id.source.kind_label().to_string()
                                                } else {
                                                    format!(
                                                        "{} · {} đường ký",
                                                        id.source.kind_label(),
                                                        id.alternates.len() + 1
                                                    )
                                                },
                                            ),
                                        ),
                                ),
                        )
                        .child(status),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .children(c.subject_o.clone().map(|o| row("Tổ chức", o)))
                        .children(c.subject_id.clone().map(|o| row("Định danh", o)))
                        .child(row("Cấp bởi", c.issuer_cn.clone()))
                        .child(row("Số hiệu", c.serial_hex.clone()))
                        .child(row("Thuật toán", c.key.label()))
                        .child(row("Nơi giữ khoá", id.source.detail())),
                )
                .when(!id.alternates.is_empty(), |d| {
                    let thumb = c.thumbprint.clone();
                    let current = id.source.kind();
                    d.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .child(
                                div().w(px(92.)).flex_none().text_size(px(12.5)).text_color(t::ink3()).child("Ký qua"),
                            )
                            .child(div().flex().flex_wrap().gap(px(6.)).children(id.sources().enumerate().map(
                                |(j, s)| {
                                    let kind = s.kind();
                                    let thumb = thumb.clone();
                                    ui::chip(
                                        SharedString::from(format!("src-{i}-{j}")),
                                        s.route_label(),
                                        kind == current,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| this.set_source(&thumb, kind, cx)))
                                },
                            ))),
                    )
                })
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex()
                                .justify_between()
                                .text_size(px(11.5))
                                .text_color(t::ink3())
                                .child(c.not_before.format("%d/%m/%Y").to_string())
                                .child(c.not_after.format("%d/%m/%Y").to_string()),
                        )
                        .child(
                            div()
                                .h(px(4.))
                                .w_full()
                                .rounded_full()
                                .bg(t::surface_sunken())
                                .child(div().h_full().w(gpui::relative(frac)).rounded_full().bg(bar)),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .child(if active {
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .text_size(px(12.5))
                                .text_color(t::seal())
                                .font_weight(FontWeight::MEDIUM)
                                .child(ui::icon("check", 15., t::seal()))
                                .child("Đang dùng để ký")
                                .into_any_element()
                        } else {
                            button(("use", i), "Dùng chứng thư này")
                                .small()
                                .build()
                                .on_click(cx.listener(move |this, _, _, cx| this.select_identity(key.clone(), cx)))
                                .into_any_element()
                        })
                        .child(div().flex_1())
                        .children(pfx_path.map(|p| {
                            button(("rm-pfx", i), "Gỡ")
                                .small()
                                .ghost()
                                .icon("trash")
                                .build()
                                .on_click(cx.listener(move |this, _, _, cx| this.remove_pfx(&p, cx)))
                        })),
                )
        });

        let warnings = self.warnings.clone();
        let cols = super::Layout::of(window).grid_cols(380., 16.);
        div()
            .id("certs-page")
            .size_full()
            .overflow_y_scroll()
            .p(px(28.))
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex_1()
                            .text_color(t::ink2())
                            .child("Mộc tự dò chứng thư trong kho Windows (driver token của nhà cung cấp) và qua thư viện PKCS#11."),
                    )
                    .child(
                        button("rescan", if self.scanning { "Đang dò…" } else { "Làm mới" })
                            .icon("refresh")
                            .disabled(self.scanning)
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.rescan(cx))),
                    )
                    .child(
                        button("add-pfx", "Thêm tệp PFX")
                            .icon("plus")
                            .build()
                            .on_click(cx.listener(|this, _, window, cx| this.add_pfx(window, cx))),
                    ),
            )
            .children(warnings.into_iter().map(|w| {
                div()
                    .flex()
                    .gap(px(8.))
                    .p(px(12.))
                    .rounded(px(8.))
                    .bg(t::warn_soft())
                    .text_color(t::warn())
                    .text_size(px(12.5))
                    .child(ui::icon("alert", 15., t::warn()))
                    .child(w)
            }))
            .when(self.identities.is_empty() && !self.scanning, |d| {
                d.child(ui::card().child(ui::empty_state(
                    "usb",
                    "Chưa tìm thấy chứng thư số",
                    "Cắm USB Token và chắc chắn đã cài driver/phần mềm của nhà cung cấp (VNPT-CA, Viettel-CA, BKAV-CA, FPT-CA, MISA…). Nếu token chỉ có thư viện PKCS#11, thêm tệp .dll trong Cài đặt.",
                )))
            })
            .child(div().grid().grid_cols(cols).gap(px(16.)).children(cards))
            .into_any_element()
    }
}
