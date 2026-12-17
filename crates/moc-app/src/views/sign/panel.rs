//! Bảng tuỳ chọn ký bên phải.

use crate::state::{Menu, MocApp, Modal, StampPage};
use crate::theme as t;
use crate::ui::{self, button, icon};
use gpui::{Context, FontWeight, IntoElement, div, prelude::*, px};
use moc_core::PdfFormat;

impl MocApp {
    pub(crate) fn render_panel(&mut self, width: f32, cx: &mut Context<Self>) -> impl IntoElement {
        // Dựng trước: cần `&mut self`, còn các closure bên dưới mượn `self`.
        let inner_w = width - 40.;
        let stamp_card = self.render_stamp_card(inner_w, cx).into_any_element();
        let reason_field = self.render_reason_field(inner_w, cx).into_any_element();
        let security = self.render_security(cx).into_any_element();
        let identity = self.current_identity().cloned();
        let pending = self.pending_count();
        let signing = self.signing;
        let timestamp = self.settings.timestamp;
        let footer = match (self.settings.pdf_format, timestamp) {
            (PdfFormat::Pades, true) if self.settings.ltv => "PAdES B-LT · CAdES-T · SHA-256",
            (PdfFormat::Pades, true) => "PAdES B-T · CAdES-T · SHA-256",
            (PdfFormat::Pades, false) => "PAdES B-B · CAdES-BES · SHA-256",
            (PdfFormat::Pkcs7, true) => "PKCS#7 + dấu thời gian · SHA-256",
            (PdfFormat::Pkcs7, false) => "PKCS#7 · SHA-256",
        };

        let signer_card =
            match &identity {
                Some(id) => {
                    let days = id.cert.days_left();
                    let expiry = if !id.cert.is_valid_now() {
                        ui::badge("Hết hạn", t::danger(), t::seal_soft())
                    } else if days < 30 {
                        ui::badge(format!("Còn {days} ngày"), t::warn(), t::warn_soft())
                    } else {
                        ui::badge(format!("Đến {}", id.cert.not_after.format("%d/%m/%Y")), t::ok(), t::ok_soft())
                    };
                    div()
                        .id("signer-card")
                        .p(px(14.))
                        .rounded(px(10.))
                        .border_1()
                        .border_color(t::border())
                        .bg(t::app_bg())
                        .flex()
                        .flex_col()
                        .gap(px(10.))
                        .cursor_pointer()
                        .hover(|s| s.border_color(t::border_strong()))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.modal = Some(Modal::PickCert);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .items_start()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .text_size(px(14.))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .truncate()
                                                .child(id.cert.subject_cn.clone()),
                                        )
                                        .children(id.cert.subject_o.clone().map(|o| {
                                            div().text_size(px(12.)).text_color(t::ink2()).truncate().child(o)
                                        }))
                                        .children(id.cert.subject_id.clone().map(|o| {
                                            div().text_size(px(12.)).text_color(t::ink3()).truncate().child(o)
                                        })),
                                )
                                .child(icon("chevron-down", 16., t::ink3())),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(ui::vendor_tag(id.cert.vendor))
                                .child(div().text_color(t::border_strong()).child("·"))
                                .child(div().text_size(px(12.)).text_color(t::ink2()).child(id.source.kind_label()))
                                .child(div().flex_1())
                                .child(expiry),
                        )
                        .into_any_element()
                }
                None => div()
                    .id("signer-empty")
                    .p(px(14.))
                    .rounded(px(10.))
                    .border_1()
                    .border_dashed()
                    .border_color(t::border_strong())
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .cursor_pointer()
                    .hover(|s| s.bg(t::hover()))
                    .on_click(cx.listener(|this, _, _, cx| {
                        // Chưa thấy chứng thư: bấm vào là dò lại (vừa cắm token xong).
                        this.rescan(cx);
                        this.modal = Some(Modal::PickCert);
                        cx.notify();
                    }))
                    .child(icon("usb", 18., t::ink3()))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(div().font_weight(FontWeight::MEDIUM).child(if self.scanning {
                                "Đang dò USB Token…"
                            } else {
                                "Chưa có chứng thư"
                            }))
                            .child(div().text_size(px(12.)).text_color(t::ink3()).child("Cắm token rồi bấm để chọn")),
                    )
                    .into_any_element(),
            };

        let blocked = self.update_blocks_signing() && !signing && pending > 0;
        let label = if blocked {
            "Cập nhật để tiếp tục ký".to_string()
        } else if signing {
            format!("Đang ký {}/{}…", self.sign_progress.0 + 1, self.sign_progress.1)
        } else if pending == 0 {
            "Đã ký xong".into()
        } else if pending == 1 {
            "Ký tài liệu".into()
        } else {
            format!("Ký {pending} tài liệu")
        };

        div()
            .w(px(width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(t::surface())
            .border_l_1()
            .border_color(t::border())
            .child(
                div()
                    .id("panel-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .p(px(20.))
                    .flex()
                    .flex_col()
                    .gap(px(22.))
                    .child(div().flex().flex_col().gap(px(10.)).child(ui::section_label("Người ký")).child(signer_card))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(ui::section_label("Hiển thị trên trang"))
                                    .child(ui::toggle("stamp-toggle", self.visible_stamp).on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.visible_stamp = !this.visible_stamp;
                                            cx.notify();
                                        },
                                    ))),
                            )
                            .child(stamp_card),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(ui::section_label("Lý do và nơi ký"))
                            .child(reason_field)
                            .child(ui::field("Nơi ký", self.location.clone())),
                    )
                    .child(security),
            )
            .child(
                div()
                    .p(px(20.))
                    .border_t_1()
                    .border_color(t::border())
                    .flex()
                    .flex_col()
                    .gap(px(10.))
                    .child(
                        button("sign", label)
                            .primary()
                            .icon(if blocked {
                                "refresh"
                            } else if pending == 0 {
                                "check"
                            } else {
                                "pen"
                            })
                            .full()
                            .disabled(signing || pending == 0)
                            .build()
                            .h(px(40.))
                            .on_click(cx.listener(|this, _, window, cx| this.start_sign(window, cx))),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_center()
                            .gap(px(6.))
                            .text_size(px(11.5))
                            .text_color(t::ink3())
                            .child(icon("lock", 12., t::ink3()))
                            .child(footer),
                    ),
            )
    }

    /// Con dấu: xem nhanh đúng như sẽ in, tóm tắt mẫu, nút Sửa mẫu, chọn trang.
    fn render_stamp_card(&mut self, inner_w: f32, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.visible_stamp {
            return div()
                .flex()
                .gap(px(8.))
                .text_size(px(12.))
                .text_color(t::ink2())
                .child(icon("eye-off", 15., t::ink3()))
                .child("Chữ ký ẩn: vẫn hợp lệ, xem trong bảng Chữ ký của trình đọc PDF.")
                .into_any_element();
        }
        let style = self.settings.stamp_style.clone();
        let (sw, sh) = style.size();
        let avail = inner_w - 26.;
        let scale = (avail / sw).min(64. / sh).min(1.2);
        let thumb = self.stamp_paint(sw, sh, scale, cx).into_box(sw * scale, sh * scale);
        let missing = self.stamp_missing_images();
        let n_lines = self.stamp_lines_now(cx).len();
        let summary = if style.layout.has_text() && !missing {
            format!("{n_lines} dòng · {} × {} pt", sw.round(), sh.round())
        } else if missing {
            format!("Chưa có ảnh · {} × {} pt", sw.round(), sh.round())
        } else {
            format!("Không in chữ · {} × {} pt", sw.round(), sh.round())
        };

        let page_seg = |id: &'static str, label: String, p: StampPage, first: bool, cx: &mut Context<Self>| {
            let active = match (self.stamp_page, p) {
                (StampPage::Index(_), StampPage::Index(_)) => true,
                (a, b) => a == b,
            };
            ui::segment(id, label, active, first)
                .on_click(cx.listener(move |this, _, _, cx| this.set_stamp_page(p, cx)))
        };
        let view_page = self.current_doc().map(|d| d.view_page).unwrap_or(0);
        let this_page = match self.stamp_page {
            StampPage::Index(i) => format!("Trang {}", i + 1),
            _ => "Trang này".into(),
        };

        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .rounded(px(10.))
                    .border_1()
                    .border_color(t::border())
                    .overflow_hidden()
                    .child(
                        div()
                            .id("stamp-thumb")
                            .h(px(88.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .bg(t::canvas())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.open_stamp_style(cx)))
                            .child(thumb)
                            .tooltip(ui::tooltip("Sửa mẫu con dấu")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .px(px(12.))
                            .py(px(10.))
                            .border_t_1()
                            .border_color(t::border())
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate()
                                            .child(style.layout.label()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .truncate()
                                            .text_color(if missing { t::warn() } else { t::ink3() })
                                            .child(summary),
                                    ),
                            )
                            .child(
                                button("stamp-edit", "Sửa mẫu")
                                    .small()
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.open_stamp_style(cx))),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(div().text_size(px(12.)).text_color(t::ink2()).child("Trang"))
                    .child(
                        ui::segmented()
                            .child(page_seg("p-first", "Trang đầu".into(), StampPage::First, true, cx))
                            .child(page_seg("p-last", "Trang cuối".into(), StampPage::Last, false, cx))
                            .child(page_seg("p-this", this_page, StampPage::Index(view_page), false, cx)),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(t::ink3())
                            .child("Kéo con dấu trên trang để đặt; kéo góc dưới-phải để đổi cỡ."),
                    ),
            )
            .into_any_element()
    }

    /// Ô Lý do ký: gõ tự do, hoặc chọn từ lý do gợi ý / đã dùng.
    fn render_reason_field(&mut self, inner_w: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let open = self.open_menu == Some(Menu::Reason);
        let current = self.reason.read(cx).text();
        let options = self.reason_options();
        ui::field(
            "Lý do ký",
            div()
                .relative()
                .child(self.reason.clone())
                .child(
                    div()
                        .id("reason-menu")
                        .absolute()
                        .top(px(1.))
                        .right(px(1.))
                        .bottom(px(1.))
                        .w(px(32.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded_r(px(7.))
                        .cursor_pointer()
                        .hover(|s| s.bg(t::hover()))
                        .on_mouse_down(
                            gpui::MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.open_menu = Some(Menu::Reason);
                                cx.stop_propagation();
                                cx.notify();
                            }),
                        )
                        .child(icon("chevron-down", 14., t::ink3()))
                        .tooltip(ui::tooltip("Chọn lý do có sẵn")),
                )
                .when(open, |d| {
                    let items = options.into_iter().enumerate().map(|(i, r)| {
                        let active = r == current;
                        let value = r.clone();
                        ui::dropdown_item(("reason-opt", i), r, active)
                            .on_click(cx.listener(move |this, _, _, cx| this.set_reason(value.clone(), cx)))
                            .into_any_element()
                    });
                    d.child(
                        div()
                            .on_mouse_down_out(cx.listener(|this, _, _, cx| this.close_menu(cx)))
                            .child(ui::dropdown(inner_w, 40., true, items)),
                    )
                }),
        )
    }

    /// Dấu thời gian và B-LT, thu gọn thành một dòng tóm tắt.
    fn render_security(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let open = self.security_open;
        let timestamp = self.settings.timestamp;
        let ltv = self.settings.ltv;
        let tsa_label = self.tsa_label();
        let summary = format!(
            "Dấu thời gian {} · B-LT {}",
            if timestamp { "bật" } else { "tắt" },
            if ltv { "bật" } else { "tắt" }
        );
        let option = |id: &'static str,
                      title: &'static str,
                      on: bool,
                      desc: String,
                      ic: &'static str,
                      cx: &mut Context<Self>| {
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_size(px(12.5)).font_weight(FontWeight::MEDIUM).child(title))
                        .child(ui::toggle(id, on).on_click(cx.listener(move |this, _, _, cx| match id {
                            "tsa-toggle" => this.set_timestamp(!on, cx),
                            _ => this.set_ltv(!on, cx),
                        }))),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .text_size(px(12.))
                        .text_color(t::ink2())
                        .child(icon(ic, 15., t::ink3()))
                        .child(div().flex_1().min_w_0().child(desc)),
                )
        };
        div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .id("security-toggle")
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.security_open = !this.security_open;
                        cx.notify();
                    }))
                    .child(ui::section_label("Bảo mật"))
                    .child(div().flex_1())
                    .child(div().text_size(px(12.)).text_color(t::ink3()).child(summary))
                    .child(icon(if open { "chevron-down" } else { "chevron-right" }, 14., t::ink3())),
            )
            .when(open, |d| {
                d.child(option(
                    "tsa-toggle",
                    "Dấu thời gian",
                    timestamp,
                    if timestamp {
                        format!("Xác nhận thời điểm ký bởi {tsa_label}. Cần kết nối mạng.")
                    } else {
                        "Tắt: thời điểm ký lấy theo đồng hồ máy này.".into()
                    },
                    "clock",
                    cx,
                ))
                .child(option(
                    "ltv-toggle",
                    "Kiểm tra dài hạn (B-LT)",
                    ltv,
                    if ltv {
                        "Nhúng OCSP/CRL của CA vào PDF để kiểm tra được lâu dài. Cần kết nối mạng.".into()
                    } else {
                        "Tắt: người nhận cần mạng để kiểm tra trạng thái thu hồi.".into()
                    },
                    "shield",
                    cx,
                ))
            })
    }
}
