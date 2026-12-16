//! Lựa chọn: nhóm nút liền (segmented), ô tick, ô chọn có menu thả xuống.

use super::icon;
use crate::theme as t;
use gpui::{AnyElement, Div, ElementId, IntoElement, SharedString, Stateful, anchored, deferred, div, prelude::*, px};

/// Khung của nhóm nút liền; con là các `segment`.
pub fn segmented() -> Div {
    div().flex().w_full().h(px(30.)).rounded(px(7.)).border_1().border_color(t::border_strong()).overflow_hidden()
}

/// Một nút trong nhóm nút liền.
pub fn segment(id: impl Into<ElementId>, label: impl Into<SharedString>, active: bool, first: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex_1()
        .min_w_0()
        .h_full()
        .flex()
        .items_center()
        .justify_center()
        .px(px(6.))
        .text_size(px(12.5))
        .cursor_pointer()
        .when(!first, |d| d.border_l_1().border_color(t::border_strong()))
        .when(active, |d| d.bg(t::seal_soft()).text_color(t::seal()).font_weight(gpui::FontWeight::MEDIUM))
        .when(!active, |d| d.text_color(t::ink2()).hover(|s| s.bg(t::hover())))
        .child(div().truncate().child(label.into()))
}

/// Ô tick.
pub fn checkbox(on: bool) -> Div {
    div()
        .size(px(16.))
        .flex_none()
        .rounded(px(4.))
        .border_1()
        .flex()
        .items_center()
        .justify_center()
        .when(on, |d| d.bg(t::seal()).border_color(t::seal()).child(icon("check", 12., t::ink_on_accent())))
        .when(!on, |d| d.bg(t::surface()).border_color(t::border_strong()))
}

/// Nút mở ô chọn: hiện giá trị đang chọn và mũi tên.
pub fn select_trigger(id: impl Into<ElementId>, value: impl Into<SharedString>, open: bool) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(34.))
        .px(px(10.))
        .flex()
        .items_center()
        .gap(px(8.))
        .rounded(px(7.))
        .border_1()
        .border_color(if open { t::seal() } else { t::border_strong() })
        .bg(t::surface())
        .cursor_pointer()
        .hover(|s| s.border_color(t::seal()))
        .child(div().flex_1().min_w_0().truncate().text_size(px(13.)).child(value.into()))
        .child(icon("chevron-down", 14., t::ink3()))
}

/// Danh sách thả xuống, vẽ trên cùng (đặt làm con của khung `relative` chứa nút mở).
/// `top` là khoảng cách từ đỉnh khung tới mép trên menu; `up` mở lên phía trên
/// khung (cho ô chọn ở sát đáy cửa sổ, vd. cuối hộp thoại).
pub fn dropdown(width: f32, top: f32, up: bool, items: impl IntoIterator<Item = AnyElement>) -> impl IntoElement {
    let anchor = if up { gpui::Anchor::BottomLeft } else { gpui::Anchor::TopLeft };
    deferred(
        anchored().anchor(anchor).snap_to_window_with_margin(px(8.)).child(
            div()
                .id("dropdown")
                .when(up, |d| d.mb(px(4.)))
                .when(!up, |d| d.mt(px(top)))
                .w(px(width))
                .max_h(px(260.))
                .overflow_y_scroll()
                .p(px(4.))
                .flex()
                .flex_col()
                .bg(t::surface())
                .border_1()
                .border_color(t::border())
                .rounded(px(8.))
                .shadow(vec![gpui::BoxShadow {
                    color: gpui::hsla(0., 0., 0., 0.16),
                    offset: gpui::point(px(0.), px(8.)),
                    blur_radius: px(24.),
                    spread_radius: px(-4.),
                    inset: false,
                }])
                .occlude()
                .children(items),
        ),
    )
    .with_priority(2)
}

/// Một dòng trong danh sách thả xuống.
pub fn dropdown_item(id: impl Into<ElementId>, label: impl Into<SharedString>, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(10.))
        .py(px(7.))
        .rounded(px(5.))
        .flex()
        .items_center()
        .gap(px(8.))
        .text_size(px(13.))
        .cursor_pointer()
        .hover(|s| s.bg(t::hover()))
        .child(div().flex_1().min_w_0().truncate().child(label.into()))
        .when(active, |d| d.child(icon("check", 14., t::seal())))
}
