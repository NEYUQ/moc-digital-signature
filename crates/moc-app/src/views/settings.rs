//! Trang "Cài đặt".

use crate::state::MocApp;
use crate::theme as t;
use crate::ui::{self, button, icon_button};
use gpui::{AnyElement, Context, FontWeight, IntoElement, Window, div, prelude::*, px};
use moc_core::PdfFormat;

fn section(title: &str, desc: &str, body: impl IntoElement) -> impl IntoElement {
    div()
        .flex()
        .gap(px(32.))
        .py(px(24.))
        .border_b_1()
        .border_color(t::border())
        .child(
            div()
                .w(px(240.))
                .flex_none()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(div().font_weight(FontWeight::SEMIBOLD).child(title.to_string()))
                .child(div().text_size(px(12.5)).text_color(t::ink3()).child(desc.to_string())),
        )
        .child(div().flex_1().min_w_0().max_w(px(560.)).child(body))
}

impl MocApp {
    pub fn render_settings(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let out_dir = self.settings.output_dir.clone();
        let timestamp = self.settings.timestamp;
        let tsa_url = self.settings.tsa_url.clone();
        let format = self.settings.pdf_format;
        let lib_row =
            |i: usize, label: String, path: String, removable: Option<std::path::PathBuf>, cx: &mut Context<Self>| {
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .px(px(12.))
                    .py(px(9.))
                    .border_t_1()
                    .border_color(t::border())
                    .child(ui::icon("usb", 16., t::ink3()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(div().font_weight(FontWeight::MEDIUM).child(label))
                            .child(div().text_size(px(12.)).text_color(t::ink3()).truncate().child(path)),
                    )
                    .children(removable.map(|p| {
                        icon_button(("rm-lib", i), "x")
                            .build()
                            .on_click(cx.listener(move |this, _, _, cx| this.remove_pkcs11_library(&p, cx)))
                    }))
            };

        let mut libs: Vec<AnyElement> = Vec::new();
        for (i, p) in self.settings.pkcs11_libraries.clone().into_iter().enumerate() {
            let name = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            libs.push(
                lib_row(i, format!("{name} (thêm thủ công)"), p.display().to_string(), Some(p.clone()), cx)
                    .into_any_element(),
            );
        }
        if self.settings.auto_detect_pkcs11 {
            for (i, l) in self.detected_libs.clone().into_iter().enumerate() {
                libs.push(
                    lib_row(1000 + i, l.label.clone(), l.path.display().to_string(), None, cx).into_any_element(),
                );
            }
        }
        let libs_empty = libs.is_empty();

        div()
            .id("settings-page")
            .size_full()
            .overflow_y_scroll()
            .px(px(28.))
            .pb(px(40.))
            .child(section(
                "Tệp đầu ra",
                "PDF đã ký được lưu thành tệp mới, tệp gốc giữ nguyên.",
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(ui::field("Hậu tố tên tệp PDF đã ký", self.suffix.clone()))
                    .child(
                        ui::field(
                            "Thư mục lưu",
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .h(px(34.))
                                        .px(px(10.))
                                        .flex()
                                        .items_center()
                                        .rounded(px(7.))
                                        .bg(t::surface_sunken())
                                        .text_color(t::ink2())
                                        .truncate()
                                        .child(match &out_dir {
                                            Some(p) => p.display().to_string(),
                                            None => "Cùng thư mục với tệp gốc".into(),
                                        }),
                                )
                                .child(
                                    button("pick-out", "Chọn…")
                                        .build()
                                        .on_click(cx.listener(|this, _, window, cx| this.pick_output_dir(window, cx))),
                                )
                                .when(out_dir.is_some(), |d| {
                                    d.child(
                                        icon_button("reset-out", "x").build().on_click(cx.listener(|this, _, _, cx| {
                                            this.settings.output_dir = None;
                                            this.settings.save();
                                            cx.notify();
                                        })),
                                    )
                                }),
                        ),
                    ),
            ))
            .child(section(
                "Thông tin mặc định",
                "Ghi vào chữ ký và hiện trên con dấu.",
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(ui::field("Lý do ký", self.reason.clone()))
                    .child(ui::field("Nơi ký", self.location.clone()))
                    .child(ui::field("Liên hệ", self.contact.clone()))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_color(t::ink2()).child("Bật con dấu hiển thị khi ký PDF"))
                            .child(ui::toggle("default-stamp", self.visible_stamp).on_click(cx.listener(|this, _, _, cx| {
                                this.visible_stamp = !this.visible_stamp;
                                this.sync_settings(cx);
                                cx.notify();
                            }))),
                    ),
            ))
            .child(section(
                "Dấu thời gian và định dạng",
                "Dấu thời gian RFC 3161 chứng minh chữ ký có trước thời điểm máy chủ xác nhận — vẫn kiểm tra được sau khi chứng thư hết hạn.",
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_color(t::ink2()).child("Đóng dấu thời gian khi ký"))
                            .child(ui::toggle("set-tsa", timestamp).on_click(cx.listener(move |this, _, _, cx| {
                                this.set_timestamp(!timestamp, cx);
                            }))),
                    )
                    .child(ui::field("Máy chủ dấu thời gian (TSA)", self.tsa_url.clone()))
                    .child(div().flex().flex_wrap().gap(px(6.)).children(
                        moc_core::cms::TSA_PRESETS.iter().enumerate().map(|(i, (name, url))| {
                            let active = tsa_url == *url;
                            ui::chip(("tsa-preset", i), *name, active)
                                .on_click(cx.listener(move |this, _, _, cx| this.set_tsa_url(url, cx)))
                        }),
                    ))
                    .child(
                        ui::field(
                            "Kiểu chữ ký PDF",
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(6.))
                                .child(div().flex().gap(px(6.)).children([PdfFormat::Pades, PdfFormat::Pkcs7].into_iter().map(|f| {
                                    ui::chip(("pdf-format", f as usize), f.label(), format == f)
                                        .on_click(cx.listener(move |this, _, _, cx| this.set_pdf_format(f, cx)))
                                })))
                                .child(div().text_size(px(12.)).text_color(t::ink3()).child(match format {
                                    PdfFormat::Pades => "ETSI.CAdES.detached — chuẩn PAdES, khuyến nghị cho hồ sơ điện tử.",
                                    PdfFormat::Pkcs7 => "adbe.pkcs7.detached — cho phần mềm kiểm tra hoặc cổng dịch vụ công đời cũ chưa nhận PAdES.",
                                })),
                        ),
                    ),
            ))
            .child(section(
                "USB Token (PKCS#11)",
                "Dùng khi driver của token không đăng ký vào kho Windows, hoặc CSP không hỗ trợ SHA-256.",
                div()
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_color(t::ink2()).child("Tự dò thư viện (System32 và thư mục cài đặt của hãng)"))
                            .child(ui::toggle("auto-p11", self.settings.auto_detect_pkcs11).on_click(cx.listener(|this, _, _, cx| {
                                this.settings.auto_detect_pkcs11 = !this.settings.auto_detect_pkcs11;
                                this.settings.save();
                                this.rescan(cx);
                            }))),
                    )
                    .child(
                        ui::card()
                            .overflow_hidden()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .px(px(12.))
                                    .py(px(8.))
                                    .bg(t::app_bg())
                                    .child(ui::section_label("Thư viện"))
                                    .child(
                                        button("add-lib", "Thêm .dll")
                                            .small()
                                            .ghost()
                                            .icon("plus")
                                            .build()
                                            .on_click(cx.listener(|this, _, window, cx| this.add_pkcs11_library(window, cx))),
                                    ),
                            )
                            .children(libs)
                            .when(libs_empty, |d| {
                                d.child(
                                    div()
                                        .px(px(12.))
                                        .py(px(14.))
                                        .border_t_1()
                                        .border_color(t::border())
                                        .text_size(px(12.5))
                                        .text_color(t::ink3())
                                        .child("Chưa thấy thư viện nào. Cài driver token của nhà cung cấp (VNPT, Viettel, VGCA…) rồi bấm làm mới ở trang Chứng thư."),
                                )
                            }),
                    ),
            ))
            .child(section(
                "Về Mộc",
                concat!("Phiên bản ", env!("CARGO_PKG_VERSION")),
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .text_color(t::ink2())
                    .child("Chữ ký PDF: PAdES B-B / B-T, cập nhật tăng dần — chữ ký trước đó vẫn hợp lệ.")
                    .child("Tệp khác: chữ ký rời CAdES (.p7s). Băm SHA-256, RSA PKCS#1 v1.5 hoặc ECDSA.")
                    .child("Hỗ trợ chứng thư của các CA công cộng và chứng thư chuyên dùng Chính phủ (VGCA).")
                    .child("Mộc không lưu mã PIN. Chỉ gửi ra ngoài giá trị băm tới máy chủ dấu thời gian và tải chứng thư CA còn thiếu — nội dung tài liệu không rời khỏi máy."),
            ))
            .into_any_element()
    }
}
