//! Bảng tuỳ chọn ký bên phải.

use super::*;
use crate::state::{Corner, MocApp, Modal, StampPage};
use crate::theme as t;
use crate::ui::{self, button, icon};
use gpui::{Context, FontWeight, IntoElement, div, prelude::*, px};
use moc_core::PdfFormat;

impl MocApp {
    pub(crate) fn render_panel(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let identity = self.current_identity().cloned();
        let pending = self.pending_count();
        let signing = self.signing;
        let timestamp = self.settings.timestamp;
        let ltv = self.settings.ltv;
        let tsa_label = self.tsa_label();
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

        let corner = |id: &'static str, c: Corner, cx: &mut Context<Self>| {
            let (px_, py_) = self.preset_pos(c, None);
            let active = (self.stamp_pos.0 - px_).abs() < 0.005 && (self.stamp_pos.1 - py_).abs() < 0.005;
            let (top, left) = match c {
                Corner::TopLeft => (true, true),
                Corner::TopRight => (true, false),
                Corner::BottomLeft => (false, true),
                Corner::BottomRight => (false, false),
            };
            div()
                .id(id)
                .size(px(30.))
                .rounded(px(6.))
                .border_1()
                .border_color(if active { t::seal() } else { t::border_strong() })
                .bg(if active { t::seal_soft() } else { t::surface() })
                .cursor_pointer()
                .hover(|s| s.border_color(t::seal()))
                .relative()
                .child(
                    div()
                        .absolute()
                        .w(px(12.))
                        .h(px(5.))
                        .rounded(px(1.5))
                        .bg(if active { t::seal() } else { t::ink3() })
                        .when(top, |d| d.top(px(5.)))
                        .when(!top, |d| d.bottom(px(5.)))
                        .when(left, |d| d.left(px(5.)))
                        .when(!left, |d| d.right(px(5.))),
                )
                .on_click(cx.listener(move |this, _, _, cx| this.place_corner(c, cx)))
        };

        let page_chip = |id: &'static str, label: String, p: StampPage, cx: &mut Context<Self>| {
            let active = match (self.stamp_page, p) {
                (StampPage::Index(_), StampPage::Index(_)) => true,
                (a, b) => a == b,
            };
            ui::chip(id, label, active).on_click(cx.listener(move |this, _, _, cx| this.set_stamp_page(p, cx)))
        };
        let custom_label = match self.stamp_page {
            StampPage::Index(i) => format!("Trang {}", i + 1),
            _ => "Trang đang xem".into(),
        };
        let view_page = self.current_doc().map(|d| d.view_page).unwrap_or(0);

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
            .w(px(PANEL_W))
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
                            .gap(px(12.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(ui::section_label("Con dấu hiển thị"))
                                    .child(ui::toggle("stamp-toggle", self.visible_stamp).on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.visible_stamp = !this.visible_stamp;
                                            cx.notify();
                                        },
                                    ))),
                            )
                            .when(self.visible_stamp, |d| {
                                d.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(14.))
                                        .child(
                                            div()
                                                .grid()
                                                .grid_cols(2)
                                                .gap(px(5.))
                                                .flex_none()
                                                .child(corner("c-tl", Corner::TopLeft, cx))
                                                .child(corner("c-tr", Corner::TopRight, cx))
                                                .child(corner("c-bl", Corner::BottomLeft, cx))
                                                .child(corner("c-br", Corner::BottomRight, cx)),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_size(px(12.))
                                                .text_color(t::ink2())
                                                .child("Chọn góc nhanh, hoặc kéo con dấu trực tiếp trên trang."),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .gap(px(6.))
                                        .child(page_chip("p-first", "Trang đầu".into(), StampPage::First, cx))
                                        .child(page_chip("p-last", "Trang cuối".into(), StampPage::Last, cx))
                                        .child(page_chip("p-custom", custom_label, StampPage::Index(view_page), cx)),
                                )
                            })
                            .when(!self.visible_stamp, |d| {
                                d.child(
                                    div()
                                        .flex()
                                        .gap(px(8.))
                                        .text_size(px(12.))
                                        .text_color(t::ink2())
                                        .child(icon("eye-off", 15., t::ink3()))
                                        .child("Chữ ký ẩn: vẫn hợp lệ, xem trong bảng Chữ ký của trình đọc PDF."),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(ui::section_label("Thông tin chữ ký"))
                            .child(ui::field("Lý do ký", self.reason.clone()))
                            .child(ui::field("Nơi ký", self.location.clone())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(ui::section_label("Dấu thời gian"))
                                    .child(ui::toggle("tsa-toggle", timestamp).on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.set_timestamp(!timestamp, cx);
                                        },
                                    ))),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(8.))
                                    .text_size(px(12.))
                                    .text_color(t::ink2())
                                    .child(icon("clock", 15., t::ink3()))
                                    .child(div().flex_1().min_w_0().child(if timestamp {
                                        format!("Xác nhận thời điểm ký bởi {}. Cần kết nối mạng.", tsa_label)
                                    } else {
                                        "Tắt: thời điểm ký lấy theo đồng hồ máy này.".to_string()
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .pt(px(6.))
                                    .child(ui::section_label("Kiểm tra dài hạn (B-LT)"))
                                    .child(ui::toggle("ltv-toggle", ltv).on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            this.set_ltv(!ltv, cx);
                                        },
                                    ))),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(8.))
                                    .text_size(px(12.))
                                    .text_color(t::ink2())
                                    .child(icon("shield", 15., t::ink3()))
                                    .child(div().flex_1().min_w_0().child(if ltv {
                                        "Nhúng OCSP/CRL của CA vào PDF để kiểm tra được lâu dài. Cần kết nối mạng."
                                    } else {
                                        "Tắt: người nhận cần mạng để kiểm tra trạng thái thu hồi."
                                    })),
                            ),
                    ),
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
}
