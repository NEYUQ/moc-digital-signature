//! Hộp thoại: nhập PIN/mật khẩu, chọn chứng thư, yêu cầu cập nhật.

use crate::state::{MocApp, Modal, SecretPurpose};
use crate::theme as t;
use crate::ui::{self, button, icon, icon_button};
use gpui::{AnyElement, Context, FontWeight, IntoElement, MouseButton, Window, div, prelude::*, px};

impl MocApp {
    pub(crate) fn render_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let modal = self.modal.as_ref()?;
        let content: AnyElement = match modal {
            Modal::PickCert => self.render_cert_picker(cx).into_any_element(),
            Modal::StampStyle => {
                let max_h = f32::from(window.viewport_size().height) - 48.;
                self.render_stamp_style_modal(max_h, cx).into_any_element()
            }
            Modal::UpdateRequired => self.render_update_required(cx).into_any_element(),
            Modal::Secret { purpose, error } => {
                let (title, prompt, action) = match purpose {
                    SecretPurpose::Sign => {
                        let p = self.current_identity().and_then(|i| i.source.secret_prompt()).unwrap_or("Mã PIN");
                        ("Xác thực để ký", p, "Ký ngay")
                    }
                    SecretPurpose::AddPfx(_) => ("Mở tệp PFX", "Mật khẩu tệp PFX", "Mở"),
                    SecretPurpose::PdfPassword(_) => ("Mở PDF có mật khẩu", "Mật khẩu PDF", "Mở"),
                    SecretPurpose::VerifyPassword(_) => ("Mở PDF có mật khẩu", "Mật khẩu PDF", "Kiểm tra"),
                };
                let note = match purpose {
                    SecretPurpose::VerifyPassword(_) => {
                        "Cần mật khẩu mở tệp để đọc lý do, nơi ký trong chữ ký. Mộc chỉ giữ mật khẩu trong lúc ứng dụng đang mở."
                    }
                    SecretPurpose::PdfPassword(_) => {
                        "Nhập mật khẩu mở tệp, hoặc mật khẩu chủ sở hữu nếu tệp cấm thêm chữ ký. Tệp đã ký vẫn giữ nguyên mật khẩu như tệp gốc; Mộc chỉ giữ mật khẩu trong lúc ứng dụng đang mở."
                    }
                    _ => "Mã PIN chỉ dùng cho phiên ký này, Mộc không lưu lại.",
                };
                let sub = match purpose {
                    SecretPurpose::Sign => self
                        .current_identity()
                        .map(|i| format!("{} · {}", i.cert.subject_cn, i.source.detail()))
                        .unwrap_or_default(),
                    SecretPurpose::AddPfx(p) | SecretPurpose::PdfPassword(p) | SecretPurpose::VerifyPassword(p) => {
                        p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
                    }
                };
                div()
                    .w(px(400.))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .p(px(22.))
                            .flex()
                            .flex_col()
                            .gap(px(16.))
                            .child(
                                div()
                                    .flex()
                                    .gap(px(12.))
                                    .child(
                                        div()
                                            .size(px(36.))
                                            .flex_none()
                                            .rounded(px(9.))
                                            .bg(t::seal_soft())
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(icon("lock", 18., t::seal())),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .min_w_0()
                                            .gap(px(2.))
                                            .child(
                                                div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child(title),
                                            )
                                            .child(
                                                div().text_size(px(12.)).text_color(t::ink3()).truncate().child(sub),
                                            ),
                                    ),
                            )
                            .child(ui::field(prompt, self.secret.clone()))
                            .children(error.clone().map(|e| {
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .px(px(10.))
                                    .py(px(8.))
                                    .rounded(px(7.))
                                    .bg(t::seal_soft())
                                    .text_color(t::danger())
                                    .text_size(px(12.5))
                                    .child(icon("alert", 15., t::danger()))
                                    .child(e)
                            }))
                            .child(div().text_size(px(11.5)).text_color(t::ink3()).child(note)),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(8.))
                            .px(px(22.))
                            .py(px(14.))
                            .bg(t::app_bg())
                            .border_t_1()
                            .border_color(t::border())
                            .rounded_b(px(12.))
                            .child(
                                button("secret-cancel", "Huỷ")
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.close_modal(cx))),
                            )
                            .child(
                                button("secret-ok", action)
                                    .primary()
                                    .build()
                                    .on_click(cx.listener(|this, _, window, cx| this.submit_secret(window, cx))),
                            ),
                    )
                    .into_any_element()
            }
        };
        Some(
            div()
                .id("modal-scrim")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(t::scrim())
                .occlude()
                .on_mouse_down(MouseButton::Left, cx.listener(|this, _, _, cx| this.close_modal(cx)))
                .child(
                    div()
                        .id("modal-card")
                        .bg(t::surface())
                        .rounded(px(12.))
                        .border_1()
                        .border_color(t::border())
                        .shadow(vec![gpui::BoxShadow {
                            color: gpui::hsla(0., 0., 0., 0.22),
                            offset: gpui::point(px(0.), px(18.)),
                            blur_radius: px(48.),
                            spread_radius: px(-8.),
                            inset: false,
                        }])
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(content),
                )
                .into_any_element(),
        )
    }

    fn render_update_required(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let installing = self.update_installing;
        div()
            .w(px(420.))
            .flex()
            .flex_col()
            .child(
                div()
                    .p(px(22.))
                    .flex()
                    .gap(px(12.))
                    .child(
                        div()
                            .size(px(36.))
                            .flex_none()
                            .rounded(px(9.))
                            .bg(t::seal_soft())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("refresh", 18., t::seal())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Cần cập nhật Mộc để tiếp tục ký"),
                            )
                            .child(div().text_size(px(12.5)).text_color(t::ink2()).child(
                                "Nhà phát hành đã đánh dấu bản mới là bắt buộc, thường vì sửa lỗi ảnh hưởng tới chữ ký. \
                                 Bạn vẫn xem được lịch sử, chứng thư và cài đặt; việc ký sẽ mở lại sau khi cập nhật.",
                            ))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(t::ink3())
                                    .child("Cập nhật qua Microsoft Store. Mộc sẽ đóng trong lúc cài — mở lại khi xong."),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.))
                    .px(px(22.))
                    .py(px(14.))
                    .bg(t::app_bg())
                    .border_t_1()
                    .border_color(t::border())
                    .rounded_b(px(12.))
                    .child(button("update-later", "Để sau").build().on_click(cx.listener(|this, _, _, cx| this.close_modal(cx))))
                    .child(
                        button("update-now", if installing { "Đang mở Store…" } else { "Cập nhật ngay" })
                            .primary()
                            .icon("refresh")
                            .disabled(installing)
                            .build()
                            .on_click(cx.listener(|this, _, window, cx| this.install_update(window, cx))),
                    ),
            )
    }

    pub(crate) fn render_cert_picker(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_identity.clone();
        let rows = self.identities.iter().enumerate().map(|(i, id)| {
            let key = id.id();
            let active = selected.as_ref() == Some(&key);
            let valid = id.cert.is_valid_now();
            div()
                .id(("pick", i))
                .flex()
                .items_center()
                .gap(px(12.))
                .px(px(14.))
                .py(px(10.))
                .rounded(px(8.))
                .cursor_pointer()
                .border_1()
                .border_color(if active { t::seal() } else { gpui::transparent_black().into() })
                .when(active, |d| d.bg(t::seal_soft()))
                .when(!active, |d| d.hover(|s| s.bg(t::hover())))
                .child(icon(
                    if matches!(id.source, moc_core::KeySource::Pfx { .. }) { "key" } else { "usb" },
                    18.,
                    t::ink2(),
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(div().font_weight(FontWeight::MEDIUM).truncate().child(id.cert.subject_cn.clone()))
                        .child(
                            div()
                                .flex()
                                .gap(px(8.))
                                .text_size(px(12.))
                                .text_color(t::ink3())
                                .child(ui::vendor_tag(id.cert.vendor))
                                .child(id.source.kind_label())
                                .child(format!("đến {}", id.cert.not_after.format("%d/%m/%Y"))),
                        ),
                )
                .when(!valid, |d| d.child(ui::badge("Hết hạn", t::danger(), t::seal_soft())))
                .when(active, |d| d.child(icon("check", 17., t::seal())))
                .on_click(cx.listener(move |this, _, _, cx| this.select_identity(key.clone(), cx)))
        });
        div()
            .w(px(520.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(20.))
                    .pt(px(18.))
                    .pb(px(12.))
                    .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child("Chọn chứng thư ký"))
                    .child(
                        icon_button("picker-refresh", "refresh")
                            .disabled(self.scanning)
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.rescan(cx))),
                    ),
            )
            .child(
                div()
                    .id("picker-list")
                    .max_h(px(380.))
                    .overflow_y_scroll()
                    .px(px(10.))
                    .pb(px(12.))
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .children(rows)
                    .when(self.identities.is_empty(), |d| {
                        d.child(ui::empty_state(
                            "usb",
                            "Chưa thấy chứng thư nào",
                            "Cắm USB Token (đã cài driver của nhà cung cấp) rồi bấm làm mới, hoặc thêm tệp PFX trong mục Chứng thư số.",
                        ))
                    }),
            )
    }
}
