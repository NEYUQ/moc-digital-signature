//! Trang "Cài đặt".

use crate::state::MocApp;
use crate::theme as t;
use crate::ui::{self, button, icon_button};
use gpui::{AnyElement, Context, FontWeight, IntoElement, Window, div, prelude::*, px};
use moc_core::{PdfFormat, Vendor};

/// Hàng: nhãn + mô tả bên trái, công tắc bên phải.
fn toggle_row(
    id: &'static str,
    title: &str,
    desc: &str,
    on: bool,
    click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .flex()
        .items_start()
        .gap(px(16.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(div().text_color(t::ink2()).child(title.to_string()))
                .child(div().text_size(px(12.)).text_color(t::ink3()).child(desc.to_string())),
        )
        .child(ui::toggle(id, on).on_click(click))
}

fn section(title: &str, desc: &str, body: impl IntoElement) -> impl IntoElement {
    // Hẹp quá thì phần nội dung xuống dòng dưới tiêu đề.
    div()
        .flex()
        .flex_wrap()
        .gap_x(px(32.))
        .gap_y(px(14.))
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
        .child(div().flex_1().min_w(px(300.)).max_w(px(560.)).child(body))
}

impl MocApp {
    pub fn render_settings(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let out_dir = self.settings.output_dir.clone();
        let timestamp = self.settings.timestamp;
        let ltv = self.settings.ltv;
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
                "Mẫu con dấu",
                "Kiểu con dấu, ảnh chữ ký tay và con dấu đỏ, các dòng thông tin in lên trang.",
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(t::ink2())
                            .truncate()
                            .child(format!(
                                "{} · {} dòng thông tin",
                                self.settings.stamp_style.layout.label(),
                                self.settings.stamp_style.fields.len()
                            )),
                    )
                    .child(
                        button("settings-stamp-style", "Sửa mẫu con dấu")
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.open_stamp_style(cx))),
                    ),
            ))
            .child(section(
                "Dấu thời gian",
                "Dấu thời gian RFC 3161 chứng minh chữ ký có trước thời điểm máy chủ xác nhận — vẫn kiểm tra được sau khi chứng thư hết hạn.",
                self.render_tsa_settings(cx),
            ))
            .child(section(
                "Định dạng và kiểm tra dài hạn",
                "Kiểu chữ ký nhúng trong PDF, và dữ liệu thu hồi để chữ ký vẫn kiểm tra được sau nhiều năm.",
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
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
                    )
                    .child(toggle_row(
                        "set-ltv",
                        "Nhúng dữ liệu kiểm tra thu hồi (PAdES B-LT)",
                        "Sau khi ký, Mộc hỏi máy chủ OCSP (hoặc tải CRL) của CA cho chứng thư người ký và chứng thư máy chủ dấu thời gian, rồi nhúng vào /DSS của PDF. Người nhận kiểm tra được cả khi không có mạng hay CA đã ngừng dịch vụ. Chứng thư đã bị thu hồi thì Mộc dừng, không ký.",
                        ltv,
                        cx.listener(move |this, _, _, cx| this.set_ltv(!ltv, cx)),
                    ))
                    .when(ltv && !timestamp, |d| {
                        d.child(
                            div()
                                .text_size(px(12.))
                                .text_color(t::warn())
                                .child("Nên bật dấu thời gian: B-LT đầy đủ gồm cả dấu thời gian (B-T) lẫn dữ liệu thu hồi."),
                        )
                    }),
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
                    .child("Chữ ký PDF: PAdES B-B / B-T / B-LT, cập nhật tăng dần — chữ ký trước đó vẫn hợp lệ. Ký được cả PDF có mật khẩu.")
                    .child("Tệp khác: chữ ký rời CAdES (.p7s). Băm SHA-256, RSA PKCS#1 v1.5 hoặc ECDSA.")
                    .child("Hỗ trợ chứng thư của các CA công cộng và chứng thư chuyên dùng Chính phủ (VGCA).")
                    .child("Mộc không lưu mã PIN hay mật khẩu PDF. Chỉ gửi ra ngoài giá trị băm tới máy chủ dấu thời gian, số hiệu chứng thư tới máy chủ OCSP và tải chứng thư/CRL của CA — nội dung tài liệu không rời khỏi máy."),
            ))
            .into_any_element()
    }

    fn render_tsa_settings(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let timestamp = self.settings.timestamp;
        let by_vendor = self.settings.tsa_by_vendor;
        let tsa_url = self.settings.tsa_url.trim().to_string();
        let known = self.settings.known_tsa();
        let custom = self.settings.custom_tsa.clone();
        let probing = self.tsa_probe.clone();
        let rule_vendor = self.rule_vendor;
        let rules: Vec<(Vendor, String, bool)> = Vendor::ALL
            .iter()
            .filter_map(|v| {
                let url = self.settings.vendor_rule(*v)?.to_string();
                Some((*v, url, self.settings.vendor_tsa.contains_key(v)))
            })
            .collect();
        let name_of = |u: &str| self.settings.tsa_name(u);

        let rule_rows = rules.iter().enumerate().map(|(i, (v, url, user))| {
            let v = *v;
            let builtin = moc_core::cms::tsa_for_vendor(v).is_some();
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(12.))
                .py(px(8.))
                .border_t_1()
                .border_color(t::border())
                .child(div().w(px(84.)).flex_none().child(ui::vendor_tag(v)))
                .child(div().text_color(t::ink3()).child("→"))
                .child(div().flex_1().min_w_0().truncate().child(name_of(url)))
                .child(div().text_size(px(11.5)).text_color(t::ink3()).child(if *user {
                    "tự đặt"
                } else {
                    "có sẵn"
                }))
                .when(*user, |d| {
                    d.child(
                        icon_button(("rm-rule", i), "x")
                            .build()
                            .on_click(cx.listener(move |this, _, _, cx| this.set_vendor_rule(v, None, cx))),
                    )
                })
                .when(!*user && builtin, |d| d.child(div().w(px(28.))))
        });

        let picker = match rule_vendor {
            None => div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(div().text_size(px(12.)).text_color(t::ink3()).child("Thêm/sửa quy tắc — chọn nhà cung cấp:"))
                .child(div().flex().flex_wrap().gap(px(6.)).children(Vendor::ALL.iter().enumerate().map(|(i, v)| {
                    let v = *v;
                    ui::chip(("rule-vendor", i), v.short(), false).on_click(cx.listener(move |this, _, _, cx| {
                        this.rule_vendor = Some(v);
                        cx.notify();
                    }))
                }))),
            Some(v) => div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(t::ink2())
                        .child(format!("Chứng thư {} dùng máy chủ:", v.short())),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(6.))
                        .children(known.iter().enumerate().map(|(i, (name, url))| {
                            let url = url.clone();
                            ui::chip(("rule-tsa", i), name.clone(), false).on_click(
                                cx.listener(move |this, _, _, cx| this.set_vendor_rule(v, Some(url.clone()), cx)),
                            )
                        }))
                        .child(ui::chip("rule-cancel", "Huỷ", false).on_click(cx.listener(|this, _, _, cx| {
                            this.rule_vendor = None;
                            cx.notify();
                        }))),
                ),
        };

        let custom_rows = custom.iter().enumerate().map(|(i, e)| {
            let (u1, u2) = (e.url.clone(), e.url.clone());
            let busy = probing.as_deref() == Some(e.url.as_str());
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .px(px(12.))
                .py(px(8.))
                .border_t_1()
                .border_color(t::border())
                .child(ui::icon("clock", 15., t::ink3()))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(div().font_weight(FontWeight::MEDIUM).truncate().child(e.name.clone()))
                        .child(div().text_size(px(12.)).text_color(t::ink3()).truncate().child(e.url.clone())),
                )
                .child(
                    button(("probe-custom", i), if busy { "Đang thử…" } else { "Thử" })
                        .small()
                        .ghost()
                        .disabled(probing.is_some())
                        .build()
                        .on_click(cx.listener(move |this, _, _, cx| this.probe_tsa(u1.clone(), cx))),
                )
                .child(
                    icon_button(("rm-tsa", i), "x")
                        .build()
                        .on_click(cx.listener(move |this, _, _, cx| this.remove_custom_tsa(&u2, cx))),
                )
        });
        let probe_default = tsa_url.clone();

        div()
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(toggle_row(
                "set-tsa",
                "Đóng dấu thời gian khi ký",
                "Cần kết nối mạng. Chỉ giá trị băm của chữ ký được gửi đi.",
                timestamp,
                cx.listener(move |this, _, _, cx| this.set_timestamp(!timestamp, cx)),
            ))
            .child(ui::field(
                "Máy chủ dấu thời gian mặc định (TSA)",
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().flex_1().min_w_0().child(self.tsa_url.clone()))
                    .child(
                        button("probe-tsa", if probing.as_deref() == Some(tsa_url.as_str()) { "Đang thử…" } else { "Thử kết nối" })
                            .disabled(probing.is_some() || tsa_url.is_empty())
                            .build()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.sync_settings(cx);
                                this.probe_tsa(probe_default.clone(), cx)
                            })),
                    ),
            ))
            .child(div().flex().flex_wrap().gap(px(6.)).children(known.iter().enumerate().map(|(i, (name, url))| {
                let active = tsa_url == *url;
                let url = url.clone();
                ui::chip(("tsa-preset", i), name.clone(), active)
                    .on_click(cx.listener(move |this, _, _, cx| this.set_tsa_url(&url, cx)))
            })))
            .child(toggle_row(
                "tsa-by-vendor",
                "Tự chọn TSA theo nhà cung cấp chứng thư",
                "Ví dụ chứng thư của Ban Cơ yếu (VGCA) → TSA của VGCA. Nhà cung cấp chưa có quy tắc thì dùng máy chủ mặc định ở trên.",
                by_vendor,
                cx.listener(move |this, _, _, cx| this.set_tsa_by_vendor(!by_vendor, cx)),
            ))
            .when(by_vendor, |d| {
                d.child(
                    ui::card()
                        .overflow_hidden()
                        .child(
                            div()
                                .px(px(12.))
                                .py(px(8.))
                                .bg(t::app_bg())
                                .child(ui::section_label("Quy tắc theo nhà cung cấp")),
                        )
                        .children(rule_rows)
                        .child(div().px(px(12.)).py(px(10.)).border_t_1().border_color(t::border()).child(picker)),
                )
            })
            .child(
                ui::card()
                    .overflow_hidden()
                    .child(
                        div()
                            .px(px(12.))
                            .py(px(8.))
                            .bg(t::app_bg())
                            .child(ui::section_label("TSA tự thêm")),
                    )
                    .children(custom_rows)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .px(px(12.))
                            .py(px(10.))
                            .border_t_1()
                            .border_color(t::border())
                            .child(div().w(px(140.)).flex_none().child(self.new_tsa_name.clone()))
                            .child(div().flex_1().min_w_0().child(self.new_tsa_url.clone()))
                            .child(
                                button("add-tsa", "Thêm")
                                    .icon("plus")
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.add_custom_tsa(cx))),
                            ),
                    ),
            )
    }
}
