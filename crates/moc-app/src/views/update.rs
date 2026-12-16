//! Dải thông báo bản cập nhật (dưới thanh tiêu đề, mọi trang).

use crate::state::{MocApp, UpdateState};
use crate::theme as t;
use crate::ui::{button, icon};
use gpui::{AnyElement, Context, FontWeight, IntoElement, div, prelude::*, px};

impl MocApp {
    /// Dải thông báo đang hiện (để trừ chiều cao khi tính chỗ cho trang PDF).
    pub(crate) fn update_banner_shown(&self) -> bool {
        match self.update {
            UpdateState::Mandatory => true,
            UpdateState::Optional => !self.update_dismissed,
            _ => false,
        }
    }

    pub(crate) fn render_update_banner(&mut self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let mandatory = match self.update {
            UpdateState::Mandatory => true,
            UpdateState::Optional if !self.update_dismissed => false,
            _ => return None,
        };
        let installing = self.update_installing;
        let (title, body) = if mandatory {
            ("Có bản cập nhật bắt buộc", "Cập nhật để tiếp tục ký. Lịch sử, chứng thư và cài đặt vẫn dùng được.")
        } else {
            ("Có bản Mộc mới", "Cập nhật qua Microsoft Store khi tiện.")
        };
        Some(
            div()
                .flex_none()
                .flex()
                .items_center()
                .gap(px(12.))
                .h(px(super::BANNER_H))
                .px(px(24.))
                .border_b_1()
                .border_color(t::border())
                .bg(if mandatory { t::seal_soft() } else { t::surface_sunken() })
                .child(icon("refresh", 16., if mandatory { t::seal() } else { t::ink3() }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .gap(px(8.))
                        .text_size(px(12.5))
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
                        .child(div().text_color(t::ink2()).truncate().child(body)),
                )
                .when(!mandatory, |d| {
                    d.child(
                        button("update-dismiss", "Để sau")
                            .ghost()
                            .small()
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.dismiss_update(cx))),
                    )
                })
                .child({
                    let b = button("update-banner", if installing { "Đang mở Store…" } else { "Cập nhật ngay" })
                        .small()
                        .disabled(installing);
                    let b = if mandatory { b.primary() } else { b };
                    b.build().on_click(cx.listener(|this, _, window, cx| this.install_update(window, cx)))
                })
                .into_any_element(),
        )
    }
}
