//! Thanh bên: thương hiệu, việc chính (ký, kiểm tra, lịch sử, chứng thư), tiện ích ở đáy
//! (hướng dẫn, cài đặt), trạng thái chứng thư. Cửa sổ hẹp: chỉ còn cột biểu tượng.

use super::{Layout, TOPBAR_H};
use crate::state::{MocApp, Page};
use crate::theme as t;
use crate::ui::{self, icon};
use gpui::{Context, FontWeight, IntoElement, Window, WindowControlArea, div, prelude::*, px};

impl MocApp {
    pub(crate) fn render_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let layout = Layout::of(window);
        let compact = layout.compact_nav;
        let nav = |this: &Self,
                   id: &'static str,
                   label: &'static str,
                   ic: &'static str,
                   page: Page,
                   count: Option<usize>,
                   cx: &mut Context<Self>| {
            let active = this.page == page;
            div()
                .id(id)
                .flex()
                .items_center()
                .gap(px(10.))
                .h(px(34.))
                .px(px(10.))
                .rounded(px(7.))
                .cursor_pointer()
                .text_color(if active { t::ink() } else { t::ink2() })
                .when(active, |d| {
                    d.bg(t::surface()).font_weight(FontWeight::MEDIUM).shadow(vec![gpui::BoxShadow {
                        color: gpui::hsla(0., 0., 0., 0.06),
                        offset: gpui::point(px(0.), px(1.)),
                        blur_radius: px(2.),
                        spread_radius: px(0.),
                        inset: false,
                    }])
                })
                .when(!active, |d| d.hover(|s| s.bg(t::hover())))
                .child(icon(ic, 17., if active { t::seal() } else { t::ink3() }))
                .when(!compact, |d| {
                    d.child(div().flex_1().child(label)).children(
                        count
                            .filter(|c| *c > 0)
                            .map(|c| div().text_size(px(11.5)).text_color(t::ink3()).child(c.to_string())),
                    )
                })
                .when(compact, |d| {
                    // Chỉ biểu tượng: số đếm thành chấm nhỏ, tên hiện khi rê chuột.
                    d.relative()
                        .justify_center()
                        .px_0()
                        .children(count.filter(|c| *c > 0).map(|c| {
                            div()
                                .absolute()
                                .top(px(2.))
                                .right(px(4.))
                                .min_w(px(15.))
                                .h(px(15.))
                                .px(px(3.))
                                .rounded_full()
                                .bg(t::surface_sunken())
                                .border_1()
                                .border_color(t::border())
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(9.5))
                                .text_color(t::ink2())
                                .child(c.to_string())
                        }))
                        .tooltip(ui::tooltip(label))
                })
                .on_click(cx.listener(move |this, _, _, cx| this.navigate(page, cx)))
        };

        // Cùng một con số cho mục điều hướng và thẻ trạng thái: chỉ đếm chứng thư còn hiệu lực.
        let valid_certs = self.identities.iter().filter(|i| i.cert.is_valid_now()).count();
        let id = self.current_identity().cloned();
        let status_color = if self.scanning {
            t::warn()
        } else if id.is_some() {
            t::ok()
        } else {
            t::border_strong()
        };
        if compact {
            let tip = match &id {
                Some(id) => format!("{} · {}", id.cert.subject_cn, id.source.kind_label()),
                None if self.scanning => "Đang dò thiết bị…".to_string(),
                None => "Chưa thấy chứng thư".to_string(),
            };
            let token_status = div()
                .id("token-status")
                .mx_auto()
                .mb(px(12.))
                .size(px(40.))
                .relative()
                .rounded(px(9.))
                .border_1()
                .border_color(t::border())
                .bg(t::app_bg())
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(|s| s.border_color(t::border_strong()))
                .on_click(cx.listener(|this, _, _, cx| this.navigate(Page::Certs, cx)))
                .child(icon("usb", 17., t::ink2()))
                .child(div().absolute().top(px(5.)).right(px(5.)).size(px(7.)).rounded_full().bg(status_color))
                .tooltip(ui::tooltip(tip));
            return self.sidebar_frame(layout, nav, valid_certs, token_status.into_any_element(), cx);
        }
        let token_status = div()
            .id("token-status")
            .mx(px(12.))
            .mb(px(12.))
            .p(px(12.))
            .rounded(px(9.))
            .border_1()
            .border_color(t::border())
            .bg(t::app_bg())
            .flex()
            .flex_col()
            .gap(px(6.))
            .cursor_pointer()
            .hover(|s| s.border_color(t::border_strong()))
            .on_click(cx.listener(|this, _, _, cx| this.navigate(Page::Certs, cx)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .text_size(px(11.5))
                    .text_color(t::ink3())
                    .child(div().size(px(7.)).rounded_full().bg(status_color))
                    .child(if self.scanning {
                        "Đang dò thiết bị…".to_string()
                    } else {
                        match (valid_certs, self.identities.len()) {
                            (0, 0) => "Chưa thấy chứng thư".to_string(),
                            (0, _) => "Chứng thư đều đã hết hạn".to_string(),
                            (v, _) => format!("{v} chứng thư còn hiệu lực"),
                        }
                    }),
            )
            .child(match &id {
                Some(id) => div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .truncate()
                            .child(id.cert.subject_cn.clone()),
                    )
                    .child(div().text_size(px(11.5)).text_color(t::ink3()).child(format!(
                        "{} · {}",
                        id.cert.vendor.short(),
                        id.source.kind_label()
                    ))),
                None => div().text_size(px(12.)).text_color(t::ink2()).child("Cắm USB Token hoặc thêm tệp PFX"),
            });

        self.sidebar_frame(layout, nav, valid_certs, token_status.into_any_element(), cx)
    }

    fn sidebar_frame(
        &mut self,
        layout: Layout,
        nav: impl Fn(
            &Self,
            &'static str,
            &'static str,
            &'static str,
            Page,
            Option<usize>,
            &mut Context<Self>,
        ) -> gpui::Stateful<gpui::Div>,
        valid_certs: usize,
        token_status: gpui::AnyElement,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let compact = layout.compact_nav;
        div()
            .w(px(layout.sidebar_w))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(t::sidebar_bg())
            .border_r_1()
            .border_color(t::border())
            .child(
                // Vùng kéo cửa sổ + nhận diện
                div()
                    .h(px(TOPBAR_H))
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .when(compact, |d| d.justify_center())
                    .when(!compact, |d| d.px(px(18.)))
                    .window_control_area(WindowControlArea::Drag)
                    .child(seal_mark(26.))
                    .when(!compact, |d| {
                        d.child(
                            div()
                                .flex()
                                .flex_col()
                                .child(div().text_size(px(15.)).font_weight(FontWeight::BOLD).child("Mộc"))
                                .child(
                                    div().text_size(px(10.5)).text_color(t::ink3()).mt(px(-2.)).child("Ký số tài liệu"),
                                ),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .px(px(if compact { 12. } else { 10. }))
                    .pt(px(8.))
                    .child(nav(self, "nav-sign", "Ký tài liệu", "pen", Page::Sign, Some(self.docs.len()), cx))
                    .child(nav(self, "nav-verify", "Kiểm tra chữ ký", "shield", Page::Verify, None, cx))
                    .child(nav(self, "nav-history", "Lịch sử ký", "clock", Page::History, None, cx))
                    .child(nav(self, "nav-certs", "Chứng thư số", "cert", Page::Certs, Some(valid_certs), cx)),
            )
            .child(div().flex_1())
            .child(
                // Tiện ích ít dùng: để ở đáy, tách khỏi việc chính.
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .px(px(if compact { 12. } else { 10. }))
                    .pb(px(8.))
                    .child(nav(self, "nav-help", "Hướng dẫn", "book", Page::Help, None, cx))
                    .child(nav(self, "nav-settings", "Cài đặt", "sliders", Page::Settings, None, cx)),
            )
            .child(token_status)
            .into_any_element()
    }
}

/// Dấu mộc: hình vuông viền đỏ son với chữ "Mộc" — nhận diện của ứng dụng.
pub fn seal_mark(size: f32) -> impl IntoElement {
    div()
        .size(px(size))
        .flex_none()
        .rounded(px(size * 0.22))
        .bg(t::seal())
        .flex()
        .items_center()
        .justify_center()
        .child(
            div()
                .size(px(size - 6.))
                .rounded(px(size * 0.15))
                .border_1()
                .border_color(gpui::rgba(0xFFFBF7AA))
                .flex()
                .items_center()
                .justify_center()
                .text_color(t::ink_on_accent())
                .text_size(px(size * 0.36))
                .font_weight(FontWeight::BOLD)
                .child("Mộc"),
        )
}
