//! Xem trước trang (thu phóng, cuộn, kéo để di chuyển) và con dấu kéo thả được.

use crate::state::{Drag, MocApp, PREVIEW_PAD, Pan, StampPage, Zoom, preview_tier, wheel_factor};
use crate::theme as t;
use crate::ui::{self, button, icon, icon_button};
use crate::views::{BANNER_H, Layout, TOPBAR_H};
use gpui::{
    Context, CursorStyle, FontWeight, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent, PinchEvent,
    ScrollEvent, Window, div, img, prelude::*, px, relative,
};

/// Chiều cao thanh trang/thu phóng dưới vùng xem trước.
const NAV_H: f32 = 48.;

impl MocApp {
    pub(crate) fn render_preview(
        &mut self,
        layout: Layout,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let vp = window.viewport_size();
        let banner = if self.update_banner_shown() { BANNER_H } else { 0. };
        // Trừ các cột, đường viền 1 px của danh sách và bảng tuỳ chọn, và khoảng trống quanh trang.
        let avail_w = f32::from(vp.width) - layout.sidebar_w - layout.list_w - layout.panel_w - 2. - 2. * PREVIEW_PAD;
        let avail_h = f32::from(vp.height) - TOPBAR_H - banner - NAV_H - 1. - 2. * PREVIEW_PAD;

        let area = div()
            .id("preview-area")
            .track_focus(&self.preview_focus)
            .relative()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(t::canvas());

        let Some(doc) = self.current_doc() else {
            return area;
        };

        if !doc.is_pdf {
            let name = doc.name.clone();
            return area.items_center().justify_center().p(px(PREVIEW_PAD)).child(
                ui::card().w_full().max_w(px(420.)).p(px(24.)).flex().flex_col().gap(px(14.)).child(
                    div()
                        .flex()
                        .gap(px(12.))
                        .items_center()
                        .child(icon("file", 22., t::ink2()))
                        .child(div().min_w_0().font_weight(FontWeight::SEMIBOLD).truncate().child(name)),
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
            return area.items_center().justify_center().p(px(PREVIEW_PAD)).child(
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
            return area.items_center().justify_center().p(px(PREVIEW_PAD)).child(ui::empty_state(
                "alert",
                "Không mở được tệp PDF",
                e,
            ));
        }

        let Some((pw, ph)) = self.view_page_size() else {
            return area.items_center().justify_center().child(div().text_color(t::ink3()).child("Đang đọc tài liệu…"));
        };
        let fit = (avail_w.max(40.) / pw).min(avail_h.max(40.) / ph).max(0.02);
        self.fit_scale = fit;
        let scale = self.zoom.scale(fit);
        let (bw, bh) = (pw * scale, ph * scale);
        self.page_box = (bw, bh);
        self.apply_zoom_anchor(bw, bh);
        // Phóng to thì dựng lại ảnh trang ở độ phân giải cao hơn (tính cả DPI màn hình).
        let tier = preview_tier(bw * window.scale_factor());
        if tier != self.preview_px {
            self.preview_px = tier;
            self.ensure_preview(cx);
        }
        // Trang lớn hơn khung nhìn: kéo nền để di chuyển.
        let pannable = bw > avail_w + 0.5 || bh > avail_h + 0.5;
        let panning = self.pan.is_some();
        let fit_mode = self.zoom == Zoom::Fit;
        let percent = (self.zoom_ratio() * 100.).round();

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

        // Nội dung cuộn: phủ kín khung nhìn (để bắt Ctrl + lăn chuột ở mọi chỗ), trang nằm giữa.
        let content = div()
            .id("preview-content")
            .flex_none()
            .min_w(relative(1.))
            .min_h(relative(1.))
            .p(px(PREVIEW_PAD))
            .flex()
            .items_center()
            .justify_center()
            .when(pannable, |d| d.cursor(if panning { CursorStyle::ClosedHand } else { CursorStyle::OpenHand }))
            .on_scroll(cx.listener(|this, e: &ScrollEvent, window, cx| {
                if e.modifiers.control {
                    this.preview_focus.focus(window, cx);
                    // Chặn cuộn của khung cha: Ctrl + lăn chỉ để thu phóng.
                    cx.stop_propagation();
                    this.zoom_by(wheel_factor(e.delta), Some(e.position), cx);
                }
            }))
            .on_pinch(cx.listener(|this, e: &PinchEvent, _, cx| {
                cx.stop_propagation();
                this.zoom_by((1. + e.delta).clamp(0.5, 2.), Some(e.position), cx);
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, e: &MouseDownEvent, _, cx| {
                    if pannable {
                        this.pan = Some(Pan { start_mouse: e.position, start_offset: this.preview_scroll.offset() });
                        cx.notify();
                    }
                }),
            )
            .child(sheet);

        let scroller = div()
            .id("preview-scroll")
            .flex_1()
            .min_h_0()
            .flex()
            .items_start()
            .overflow_scroll()
            .track_scroll(&self.preview_scroll)
            .child(content);

        let narrow = avail_w < 380.;
        let page_label =
            if narrow { format!("{} / {}", page + 1, count) } else { format!("Trang {} / {}", page + 1, count) };
        let nav =
            div()
                .h(px(NAV_H))
                .flex_none()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .px(px(12.))
                .border_t_1()
                .border_color(t::border())
                .bg(t::app_bg())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(icon_button("prev-page", "chevron-left").disabled(page == 0).build().on_click(
                            cx.listener(move |this, _, _, cx| this.set_view_page(page.saturating_sub(1), cx)),
                        ))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(t::ink2())
                                .min_w(px(if narrow { 52. } else { 84. }))
                                .text_center()
                                .whitespace_nowrap()
                                .child(page_label),
                        )
                        .child(
                            icon_button("next-page", "chevron-right")
                                .disabled(page + 1 >= count)
                                .build()
                                .on_click(cx.listener(move |this, _, _, cx| this.set_view_page(page + 1, cx))),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(
                            icon_button("zoom-out", "minus")
                                .disabled(self.zoom_ratio() <= crate::state::ZOOM_MIN + 0.001)
                                .build()
                                .on_click(cx.listener(|this, _, _, cx| this.zoom_step(-1, cx))),
                        )
                        .child(
                            div()
                                .id("zoom-level")
                                .min_w(px(48.))
                                .h(px(28.))
                                .px(px(4.))
                                .rounded(px(6.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(12.5))
                                .text_color(t::ink2())
                                .cursor_pointer()
                                .hover(|s| s.bg(t::hover()))
                                .child(format!("{percent:.0}%"))
                                .on_click(cx.listener(|this, _, _, cx| this.set_zoom(Zoom::Ratio(1.), None, cx)))
                                .tooltip(ui::tooltip("Về 100% (Ctrl + lăn chuột để thu phóng)")),
                        )
                        .child(
                            icon_button("zoom-in", "plus")
                                .disabled(self.zoom_ratio() >= crate::state::ZOOM_MAX - 0.001)
                                .build()
                                .on_click(cx.listener(|this, _, _, cx| this.zoom_step(1, cx))),
                        )
                        .child(div().w(px(1.)).h(px(18.)).bg(t::border_strong()).mx(px(2.)))
                        .child(
                            icon_button("zoom-fit", "fit")
                                .disabled(fit_mode)
                                .build()
                                .on_click(cx.listener(|this, _, _, cx| this.set_zoom(Zoom::Fit, None, cx)))
                                .tooltip(ui::tooltip("Vừa khung (Ctrl + 0)")),
                        ),
                );

        // Con dấu nằm ở trang khác: nhắc nhẹ ở đầu vùng xem trước.
        let stamp_hint =
            (self.visible_stamp && !on_stamp_page).then(|| {
                div().absolute().top(px(10.)).left_0().right_0().flex().justify_center().child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .p(px(4.))
                        .pl(px(10.))
                        .rounded(px(8.))
                        .bg(t::surface())
                        .border_1()
                        .border_color(t::border())
                        .shadow(vec![gpui::BoxShadow {
                            color: gpui::hsla(0., 0., 0., 0.08),
                            offset: gpui::point(px(0.), px(2.)),
                            blur_radius: px(8.),
                            spread_radius: px(0.),
                            inset: false,
                        }])
                        .child(icon("stamp", 14., t::seal()))
                        .when(!narrow, |d| {
                            d.child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(t::ink2())
                                    .whitespace_nowrap()
                                    .child(format!("Con dấu ở trang {}", stamp_target + 1)),
                            )
                        })
                        .child(
                            button(
                                "goto-stamp",
                                if narrow { format!("Trang {}", stamp_target + 1) } else { "Đến trang".into() },
                            )
                            .ghost()
                            .small()
                            .build()
                            .on_click(cx.listener(move |this, _, _, cx| this.set_view_page(stamp_target, cx))),
                        )
                        .child(button("stamp-here", "Đặt ở đây").small().build().on_click(
                            cx.listener(move |this, _, _, cx| this.set_stamp_page(StampPage::Index(page), cx)),
                        )),
                )
            });

        area.on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _: &MouseDownEvent, window, cx| this.preview_focus.focus(window, cx)),
        )
        .on_mouse_move(cx.listener(|this, e: &MouseMoveEvent, _, cx| {
            if this.pan.is_some() {
                if e.pressed_button == Some(MouseButton::Left) {
                    this.pan_to(e.position, cx);
                } else {
                    this.pan = None;
                    cx.notify();
                }
                return;
            }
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
                this.pan = None;
                cx.notify();
            }),
        )
        .child(scroller)
        .children(stamp_hint)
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
            .cursor(if dragging { CursorStyle::ClosedHand } else { CursorStyle::OpenHand })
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
