//! Chú thích nhỏ hiện khi rê chuột (dùng cho nút chỉ có biểu tượng).

use crate::theme as t;
use gpui::{AnyView, App, AppContext, Context, IntoElement, Render, SharedString, Window, div, prelude::*, px};

struct Tooltip(SharedString);

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .font_family(t::FONT)
            .text_size(px(12.))
            .text_color(t::ink_on_accent())
            .bg(t::ink())
            .rounded(px(6.))
            .px(px(8.))
            .py(px(4.))
            .mt(px(6.))
            .child(self.0.clone())
    }
}

/// Dùng với `.tooltip(ui::tooltip("…"))` trên phần tử có id.
pub fn tooltip(text: impl Into<SharedString>) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |_, cx| cx.new(|_| Tooltip(text.clone())).into()
}
