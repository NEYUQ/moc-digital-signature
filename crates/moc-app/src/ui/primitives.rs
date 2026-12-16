//! Các khối nhỏ: nhãn, công tắc, thẻ, ô nhập có tiêu đề, trạng thái trống.

use super::icon;
use crate::theme as t;
use gpui::{Div, ElementId, IntoElement, Rgba, SharedString, Stateful, div, prelude::*, px};

pub fn badge(text: impl Into<SharedString>, fg: Rgba, bg: Rgba) -> Div {
    div()
        .flex_none()
        .px(px(7.))
        .h(px(20.))
        .flex()
        .items_center()
        .rounded(px(5.))
        .bg(bg)
        .text_color(fg)
        .text_size(px(11.5))
        .font_weight(gpui::FontWeight::MEDIUM)
        .child(text.into())
}

/// Nhãn nhà cung cấp CA: chấm màu + tên.
pub fn vendor_tag(v: moc_core::Vendor) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(6.))
        .text_size(px(12.))
        .text_color(t::ink2())
        .child(div().size(px(7.)).rounded_full().bg(t::tint(v.tint())))
        .child(v.short())
}

pub fn toggle(id: impl Into<ElementId>, on: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .w(px(34.))
        .h(px(20.))
        .rounded_full()
        .p(px(2.))
        .cursor_pointer()
        .bg(if on { t::seal() } else { t::border_strong() })
        .flex()
        .when(on, |d| d.justify_end())
        .child(div().size(px(16.)).rounded_full().bg(t::surface()).shadow(vec![gpui::BoxShadow {
            color: gpui::hsla(0., 0., 0., 0.18),
            offset: gpui::point(px(0.), px(1.)),
            blur_radius: px(2.),
            spread_radius: px(0.),
            inset: false,
        }]))
}

pub fn section_label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(t::ink3())
        .child(text.into().to_uppercase())
}

pub fn card() -> Div {
    div().bg(t::surface()).border_1().border_color(t::border()).rounded(px(10.))
}

/// Ô nhập có nhãn.
pub fn field(label: impl Into<SharedString>, input: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(div().text_size(px(12.)).text_color(t::ink2()).child(label.into()))
        .child(input)
}

pub fn empty_state(icon_name: &'static str, title: impl Into<SharedString>, body: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(10.))
        .py(px(48.))
        .child(
            div()
                .size(px(44.))
                .rounded(px(12.))
                .bg(t::surface_sunken())
                .flex()
                .items_center()
                .justify_center()
                .child(icon(icon_name, 22., t::ink3())),
        )
        .child(div().text_size(px(15.)).font_weight(gpui::FontWeight::SEMIBOLD).child(title.into()))
        .child(div().max_w(px(380.)).text_size(px(13.)).text_color(t::ink2()).text_center().child(body.into()))
}

pub fn human_size(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.0} KB", n as f64 / 1024.)
    } else {
        format!("{:.1} MB", n as f64 / 1024. / 1024.)
    }
}

/// Nút chọn dạng viên — một lựa chọn trong nhóm.
pub fn chip(id: impl Into<ElementId>, label: impl Into<SharedString>, active: bool) -> Stateful<Div> {
    div()
        .id(id)
        .px(px(10.))
        .h(px(28.))
        .flex()
        .items_center()
        .rounded(px(6.))
        .text_size(px(12.5))
        .cursor_pointer()
        .border_1()
        .border_color(if active { t::seal() } else { t::border_strong() })
        .bg(if active { t::seal_soft() } else { t::surface() })
        .text_color(if active { t::seal() } else { t::ink2() })
        .when(!active, |d| d.hover(|s| s.bg(t::hover())))
        .child(label.into())
}
