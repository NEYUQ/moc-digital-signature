//! Xem trước trang và con dấu kéo thả được.

use super::*;
use crate::state::{Drag, MocApp, StampPage};
use crate::theme as t;
use crate::ui::{self, button, icon, icon_button};
use crate::views::{SIDEBAR_W, TOPBAR_H};
use gpui::{
    Context, FontWeight, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent, Window, div, img, prelude::*, px,
};

impl MocApp {
    pub(crate) fn render_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let vp = window.viewport_size();
        let avail_w = f32::from(vp.width) - SIDEBAR_W - LIST_W - PANEL_W - 48.;
        let avail_h = f32::from(vp.height) - TOPBAR_H - 56. - 48.;

        let area = div().id("preview-area").flex_1().min_w_0().h_full().flex().flex_col().bg(t::canvas());

        let Some(doc) = self.current_doc() else {
            return area;
        };

        if !doc.is_pdf {
            let name = doc.name.clone();
            return area.items_center().justify_center().child(
                ui::card().w(px(420.)).p(px(24.)).flex().flex_col().gap(px(14.)).child(
                    div()
                        .flex()
                        .gap(px(12.))
                        .items_center()
                        .child(icon("file", 22., t::ink2()))
                        .child(div().font_weight(FontWeight::SEMIBOLD).truncate().child(name)),
                )
                .child(div().text_color(t::ink2()).child(
                    "Tệp này không phải PDF nên sẽ được ký rời: Mộc tạo thêm tệp chữ ký .p7s (CAdES-BES) nằm cạnh tệp gốc. Tệp gốc giữ nguyên.",
                ))
                .child(div().text_size(px(12.)).text_color(t::ink3()).child(
                    "Người nhận kiểm tra bằng phần mềm hỗ trợ CMS/CAdES, hoặc lệnh: openssl cms -verify -binary -inform DER -in tệp.p7s -content tệp",
                )),
            );
        }

        if doc.is_locked() {
            let wrong = doc.lock == Some(moc_core::PasswordError::Incorrect);
            let idx = self.selected_doc.unwrap_or(0);
            return area.items_center().justify_center().child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(14.))
                    .child(ui::empty_state(
                        "lock",
                        if wrong { "Mật khẩu không đúng" } else { "Tệp PDF có mật khẩu" },
                        "Nhập mật khẩu để xem và ký. Tệp đã ký giữ nguyên mật khẩu như tệp gốc.",
                    ))
                    .child(
                        button("unlock-doc", "Nhập mật khẩu")
                            .primary()
                            .icon("lock")
                            .build()
                            .on_click(cx.listener(move |this, _, window, cx| this.unlock_doc(idx, window, cx))),
                    ),
            );
        }

        if let Some(e) = doc.error.clone().filter(|_| doc.info.is_none()) {
            return area.items_center().justify_center().child(ui::empty_state("alert", "Không mở được tệp PDF", e));
        }

        let Some((pw, ph)) = self.view_page_size() else {
            return area.items_center().justify_center().child(div().text_color(t::ink3()).child("Đang đọc tài liệu…"));
        };
        let scale = (avail_w / pw).min(avail_h / ph).max(0.05);
        let (bw, bh) = (pw * scale, ph * scale);
        self.page_box = (bw, bh);

        let doc = self.current_doc().unwrap();
        let key = (doc.path.clone(), doc.view_page);
        let page = doc.view_page;
        let count = doc.page_count();
        let image = self.previews.get(&key).map(|p| p.image.clone());
        let on_stamp_page = self.stamp_on_view_page();
        let stamp_target = self.stamp_page.resolve(count);

        let mut sheet =
            div().id("page-sheet").relative().w(px(bw)).h(px(bh)).flex_none().bg(gpui::white()).shadow(vec![
                gpui::BoxShadow {
                    color: gpui::hsla(0., 0., 0., 0.10),
                    offset: gpui::point(px(0.), px(1.)),
                    blur_radius: px(2.),
                    spread_radius: px(0.),
                    inset: false,
                },
                gpui::BoxShadow {
                    color: gpui::hsla(0., 0., 0., 0.10),
                    offset: gpui::point(px(0.), px(12.)),
                    blur_radius: px(32.),
                    spread_radius: px(-10.),
                    inset: false,
                },
            ]);
        sheet = match image {
            Some(img_src) => sheet.child(img(img_src).size_full()),
            None => sheet.child(
                div()
                    .size_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(t::ink3())
                    .child("Đang dựng trang…"),
            ),
        };
        if self.visible_stamp && on_stamp_page {
            sheet = sheet.child(self.render_stamp_overlay(bw, bh, scale, cx));
        }

        let nav =
            div()
                .h(px(56.))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .gap(px(10.))
                .child(
                    icon_button("prev-page", "chevron-left")
                        .disabled(page == 0)
                        .build()
                        .on_click(cx.listener(move |this, _, _, cx| this.set_view_page(page.saturating_sub(1), cx))),
                )
                .child(div().text_size(px(12.5)).text_color(t::ink2()).min_w(px(90.)).text_center().child(format!(
                    "Trang {} / {}",
                    page + 1,
                    count
                )))
                .child(
                    icon_button("next-page", "chevron-right")
                        .disabled(page + 1 >= count)
                        .build()
                        .on_click(cx.listener(move |this, _, _, cx| this.set_view_page(page + 1, cx))),
                )
                .when(self.visible_stamp && !on_stamp_page, |d| {
                    d.child(div().w(px(1.)).h(px(18.)).bg(t::border_strong()).mx(px(6.)))
                        .child(
                            button("goto-stamp", format!("Con dấu ở trang {}", stamp_target + 1))
                                .ghost()
                                .small()
                                .icon("stamp")
                                .build()
                                .on_click(cx.listener(move |this, _, _, cx| this.set_view_page(stamp_target, cx))),
                        )
                        .child(button("stamp-here", "Đặt ở trang này").small().build().on_click(
                            cx.listener(move |this, _, _, cx| this.set_stamp_page(StampPage::Index(page), cx)),
                        ))
                });

        area.on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| {
            let Some(drag) = this.drag.as_ref() else { return };
            if e.pressed_button != Some(MouseButton::Left) {
                this.drag = None;
                cx.notify();
                return;
            }
            let dx = f32::from(e.position.x - drag.start_mouse.x) / this.page_box.0;
            let dy = f32::from(e.position.y - drag.start_mouse.y) / this.page_box.1;
            this.stamp_pos = (drag.start.0 + dx, drag.start.1 + dy);
            this.clamp_stamp();
            cx.notify();
        }))
        .on_mouse_up(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.drag = None;
                cx.notify();
            }),
        )
        .child(div().flex_1().min_h_0().flex().items_center().justify_center().pt(px(24.)).child(sheet))
        .child(nav)
    }

    /// Con dấu xem trước — mô phỏng đúng bố cục sẽ được vẽ vào PDF.
    pub(crate) fn render_stamp_overlay(
        &mut self,
        bw: f32,
        bh: f32,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (fw, fh) = self.stamp_frac();
        let (x, y) = self.stamp_pos;
        let dragging = self.drag.is_some();
        let id = self.current_identity().cloned();
        let name = id.as_ref().map(|i| i.cert.subject_cn.clone()).unwrap_or_else(|| "Chưa chọn chứng thư".into());
        let org = id
            .as_ref()
            .and_then(|i| i.cert.subject_o.clone())
            .filter(|o| Some(o) != id.as_ref().map(|i| &i.cert.subject_cn));
        let reason = self.reason.read(cx).text();
        let now = chrono::Local::now().format("%d/%m/%Y %H:%M:%S").to_string();

        let mut lines: Vec<(&str, String, bool)> = vec![("Ký bởi: ", name, true)];
        if let Some(o) = org {
            lines.push(("Tổ chức: ", o, false));
        }
        lines.push(("Ngày ký: ", now, false));
        if !reason.trim().is_empty() {
            lines.push(("Lý do: ", reason, false));
        }
        // Cùng công thức cỡ chữ với lõi PDF.
        let pad_pt = 6.0f32.min(crate::state::STAMP_W_PT * 0.06);
        let size_pt = ((crate::state::STAMP_H_PT - 2. * pad_pt) / (lines.len() as f32 * 1.32)).clamp(4., 11.);
        let fs = size_pt * scale;

        div()
            .id("stamp")
            .absolute()
            .left(px(x * bw))
            .top(px(y * bh))
            .w(px(fw * bw))
            .h(px(fh * bh))
            .cursor(if dragging { gpui::CursorStyle::ClosedHand } else { gpui::CursorStyle::OpenHand })
            .bg(gpui::rgb(0xFDFBF7))
            .border_1()
            .border_color(if dragging { t::seal() } else { gpui::rgb(0xCCC4B8) })
            .when(!dragging, |d| d.hover(|s| s.border_color(t::seal())))
            .shadow(vec![gpui::BoxShadow {
                color: if dragging { t::seal_ring().into() } else { gpui::hsla(0., 0., 0., 0.0) },
                offset: gpui::point(px(0.), px(0.)),
                blur_radius: px(0.),
                spread_radius: px(3.),
                inset: false,
            }])
            .flex()
            .items_center()
            .gap(px(6. * scale))
            .px(px(pad_pt * scale))
            .overflow_hidden()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, e: &MouseDownEvent, _, cx| {
                    this.drag = Some(Drag { start_mouse: e.position, start: this.stamp_pos });
                    cx.stop_propagation();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(2.2 * scale))
                    .h(px((crate::state::STAMP_H_PT - 2. * pad_pt) * scale))
                    .flex_none()
                    .bg(t::seal()),
            )
            .child(div().flex_1().min_w_0().flex().flex_col().text_size(px(fs)).line_height(px(fs * 1.32)).children(
                lines.into_iter().map(|(label, value, bold)| {
                    div()
                        .flex()
                        .whitespace_nowrap()
                        .overflow_hidden()
                        .child(div().flex_none().text_color(gpui::rgb(0x6B665E)).child(label))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(t::ink())
                                .when(bold, |d| d.font_weight(FontWeight::BOLD))
                                .child(value),
                        )
                }),
            ))
    }
}
