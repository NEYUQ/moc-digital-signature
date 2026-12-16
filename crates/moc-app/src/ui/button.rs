//! Nút bấm: chính, phụ, không viền; kèm biểu tượng.

use super::icon;
use crate::theme as t;
use gpui::{Div, ElementId, Rgba, SharedString, Stateful, div, prelude::*, px};

#[derive(Clone, Copy, PartialEq)]
pub enum Variant {
    Primary,
    Secondary,
    Ghost,
}

pub struct Button {
    id: ElementId,
    label: Option<SharedString>,
    icon: Option<&'static str>,
    variant: Variant,
    disabled: bool,
    full: bool,
    small: bool,
}

pub fn button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Button {
    Button {
        id: id.into(),
        label: Some(label.into()),
        icon: None,
        variant: Variant::Secondary,
        disabled: false,
        full: false,
        small: false,
    }
}

pub fn icon_button(id: impl Into<ElementId>, icon: &'static str) -> Button {
    Button {
        id: id.into(),
        label: None,
        icon: Some(icon),
        variant: Variant::Ghost,
        disabled: false,
        full: false,
        small: true,
    }
}

impl Button {
    pub fn primary(mut self) -> Self {
        self.variant = Variant::Primary;
        self
    }
    pub fn ghost(mut self) -> Self {
        self.variant = Variant::Ghost;
        self
    }
    pub fn icon(mut self, icon: &'static str) -> Self {
        self.icon = Some(icon);
        self
    }
    pub fn disabled(mut self, d: bool) -> Self {
        self.disabled = d;
        self
    }
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    pub fn small(mut self) -> Self {
        self.small = true;
        self
    }

    pub fn build(self) -> Stateful<Div> {
        let (bg, fg, border, hover_bg): (Rgba, Rgba, Rgba, Rgba) = match self.variant {
            Variant::Primary => (t::seal(), t::ink_on_accent(), t::seal(), t::seal_hover()),
            Variant::Secondary => (t::surface(), t::ink(), t::border_strong(), t::surface_sunken()),
            Variant::Ghost => {
                (gpui::transparent_black().into(), t::ink2(), gpui::transparent_black().into(), t::hover())
            }
        };
        let h = if self.small { 28. } else { 34. };
        let only_icon = self.label.is_none();
        let mut el = div()
            .id(self.id)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap(px(7.))
            .h(px(h))
            .when(only_icon, |d| d.w(px(h)))
            .when(!only_icon, |d| d.px(px(if self.small { 10. } else { 14. })))
            .when(self.full, |d| d.w_full())
            .rounded(px(7.))
            .border_1()
            .border_color(border)
            .bg(bg)
            .text_color(fg)
            .text_size(px(if self.small { 12.5 } else { 13. }))
            .font_weight(gpui::FontWeight::MEDIUM)
            .when(self.variant == Variant::Secondary, |d| {
                d.shadow(vec![gpui::BoxShadow {
                    color: gpui::hsla(0., 0., 0., 0.04),
                    offset: gpui::point(px(0.), px(1.)),
                    blur_radius: px(1.),
                    spread_radius: px(0.),
                    inset: false,
                }])
            });
        if let Some(i) = self.icon {
            el = el.child(icon(i, if self.small { 15. } else { 16. }, fg));
        }
        if let Some(l) = self.label {
            el = el.child(l);
        }
        if self.disabled {
            el.opacity(0.45).cursor_default()
        } else {
            el.cursor_pointer().hover(move |s| s.bg(hover_bg)).active(|s| s.opacity(0.88))
        }
    }
}
