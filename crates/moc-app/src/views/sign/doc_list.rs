//! Danh sách tài liệu bên trái.

use super::*;
use crate::state::{DocStatus, MocApp};
use crate::theme as t;
use crate::ui::{self, icon, icon_button};
use gpui::{Context, ExternalPaths, FontWeight, IntoElement, div, prelude::*, px};
use moc_core::PasswordError;

impl MocApp {
    pub(crate) fn render_doc_list(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_doc;
        let signing = self.signing;
        let rows = self.docs.iter().enumerate().map(|(i, d)| {
            let active = selected == Some(i);
            let ext = d.path.extension().map(|e| e.to_string_lossy().to_uppercase()).unwrap_or_else(|| "TỆP".into());
            let ext: String = ext.chars().take(4).collect();
            let (status_text, status_color): (String, gpui::Rgba) = match &d.status {
                DocStatus::Pending => (
                    if d.is_pdf {
                        match &d.info {
                            _ if d.lock == Some(PasswordError::Incorrect) => "Sai mật khẩu — bấm để nhập lại".into(),
                            _ if d.is_locked() => "Có mật khẩu — bấm để nhập".into(),
                            Some(info) if info.restricted => "Cần mật khẩu chủ sở hữu để ký".into(),
                            Some(info) if info.signature_count > 0 => {
                                format!("{} trang · đã có {} chữ ký", info.pages.len(), info.signature_count)
                            }
                            Some(info) => format!("{} trang · {}", info.pages.len(), ui::human_size(d.size)),
                            None if d.error.is_some() => "Không đọc được".into(),
                            None => "Đang đọc…".into(),
                        }
                    } else {
                        format!("{} · chữ ký rời .p7s", ui::human_size(d.size))
                    },
                    if d.lock.is_some() { t::warn() } else { t::ink3() },
                ),
                DocStatus::Signing => ("Đang ký…".into(), t::warn()),
                DocStatus::Done(_) => ("Đã ký".into(), t::ok()),
                DocStatus::Failed(e) => (e.clone(), t::danger()),
            };
            let done = matches!(d.status, DocStatus::Done(_));
            div()
                .id(("doc", i))
                .group("doc-row")
                .flex()
                .items_center()
                .gap(px(11.))
                .px(px(10.))
                .py(px(9.))
                .rounded(px(8.))
                .cursor_pointer()
                .when(active, |r| r.bg(t::surface()).border_1().border_color(t::border()))
                .when(!active, |r| r.border_1().border_color(gpui::transparent_black()).hover(|s| s.bg(t::hover())))
                .on_click(cx.listener(move |this, _, window, cx| {
                    let reopen = this.selected_doc == Some(i) && this.docs.get(i).is_some_and(|d| d.lock.is_some());
                    this.select_doc(i, cx);
                    if reopen || this.docs.get(i).is_some_and(|d| d.is_locked()) {
                        this.unlock_doc(i, window, cx);
                    }
                }))
                .child(
                    div()
                        .w(px(34.))
                        .h(px(40.))
                        .flex_none()
                        .relative()
                        .rounded(px(5.))
                        .border_1()
                        .border_color(if d.is_pdf { t::seal_ring() } else { t::border_strong() })
                        .bg(if d.is_pdf { t::seal_soft() } else { t::surface_sunken() })
                        .flex()
                        .items_end()
                        .justify_center()
                        .pb(px(5.))
                        .text_size(px(9.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(if d.is_pdf { t::seal() } else { t::ink2() })
                        .child(ext)
                        .when(d.lock.is_some(), |b| {
                            b.child(
                                div()
                                    .absolute()
                                    .top(px(-5.))
                                    .left(px(-5.))
                                    .size(px(16.))
                                    .rounded_full()
                                    .bg(t::surface())
                                    .border_1()
                                    .border_color(t::border_strong())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(icon("lock", 9., t::ink2())),
                            )
                        })
                        .when(done, |b| {
                            b.child(
                                div()
                                    .absolute()
                                    .top(px(-5.))
                                    .right(px(-5.))
                                    .size(px(16.))
                                    .rounded_full()
                                    .bg(t::ok())
                                    .border_2()
                                    .border_color(t::app_bg())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(icon("check", 9., gpui::white())),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div().text_size(px(13.)).font_weight(FontWeight::MEDIUM).truncate().child(d.name.clone()),
                        )
                        .child(div().text_size(px(11.5)).text_color(status_color).truncate().child(status_text)),
                )
                .when(!signing, |r| {
                    r.child(div().invisible().group_hover("doc-row", |s| s.visible()).child(
                        icon_button(("rm", i), "x").build().on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.remove_doc(i, cx)
                        })),
                    ))
                })
        });

        div()
            .w(px(LIST_W))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(t::border())
            .drag_over::<ExternalPaths>(|s, _, _, _| s.bg(t::seal_soft()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(16.))
                    .pt(px(16.))
                    .pb(px(10.))
                    .child(ui::section_label(format!("Tài liệu ({})", self.docs.len())))
                    .child(
                        div()
                            .flex()
                            .gap(px(2.))
                            .child(
                                icon_button("clear-docs", "trash")
                                    .disabled(self.signing)
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.clear_docs(cx))),
                            )
                            .child(
                                icon_button("add-docs", "plus")
                                    .disabled(self.signing)
                                    .build()
                                    .on_click(cx.listener(|this, _, window, cx| this.pick_files(window, cx))),
                            ),
                    ),
            )
            .child(
                div()
                    .id("doc-scroll")
                    .flex_1()
                    .overflow_y_scroll()
                    .px(px(8.))
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .children(rows),
            )
            .child(
                div()
                    .px(px(16.))
                    .py(px(12.))
                    .border_t_1()
                    .border_color(t::border())
                    .text_size(px(11.5))
                    .text_color(t::ink3())
                    .child("Kéo thêm tệp vào đây để ký cùng lúc"),
            )
    }
}
