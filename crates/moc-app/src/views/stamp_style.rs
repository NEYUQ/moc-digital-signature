//! Hộp thoại Mẫu con dấu: kiểu, ảnh chữ ký tay / con dấu của chứng thư, dòng
//! thông tin, nhãn, cách ghi ngày. Bản xem trước ở đầu cập nhật ngay khi đổi.

use crate::state::{Menu, MocApp};
use crate::theme as t;
use crate::ui::{self, button, icon, icon_button};
use gpui::{AnyElement, Context, Div, FontWeight, IntoElement, ObjectFit, div, img, prelude::*, px};
use moc_core::config::StampImageKind;
use moc_core::pdf::stamp::{DateStyle, LabelLang, StampField, StampLayout};

const DIALOG_W: f32 = 580.;
const BODY_PAD: f32 = 22.;

/// Hình minh hoạ nhỏ cho từng kiểu (vẽ bằng khối, không cần ảnh).
fn layout_glyph(layout: StampLayout, active: bool) -> Div {
    let ink = if active { t::seal() } else { t::ink3() };
    let lines = || {
        div()
            .flex()
            .flex_col()
            .gap(px(3.))
            .child(div().w(px(18.)).h(px(2.)).rounded(px(1.)).bg(ink))
            .child(div().w(px(14.)).h(px(2.)).rounded(px(1.)).bg(ink))
            .child(div().w(px(16.)).h(px(2.)).rounded(px(1.)).bg(ink))
    };
    let stroke = || div().w(px(18.)).h(px(3.)).rounded(px(2.)).bg(ink);
    let ring = || div().size(px(16.)).rounded_full().border_2().border_color(t::seal());
    let g = div().h(px(22.)).flex().items_center().justify_center().gap(px(4.));
    match layout {
        StampLayout::Text => g.child(div().w(px(2.)).h(px(16.)).bg(t::seal())).child(lines()),
        StampLayout::SignatureText => g.child(stroke()).child(lines()),
        StampLayout::SealSignatureText => {
            g.child(div().flex().items_center().child(ring()).child(stroke().ml(px(-6.)))).child(lines())
        }
        StampLayout::ImageOnly => g.child(div().flex().items_center().child(ring()).child(stroke().ml(px(-6.)))),
    }
}

impl MocApp {
    pub(crate) fn render_stamp_style_modal(&mut self, max_h: f32, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_stamp_assets();
        let style = self.settings.stamp_style.clone();
        let layout = style.layout;
        let has_identity = self.current_identity().is_some();
        let inner_w = DIALOG_W - 2. * BODY_PAD;

        // Xem trước: đúng tỉ lệ, phóng tới vừa khung.
        let (sw, sh) = style.size();
        let scale = ((inner_w - 32.) / sw).min(130. / sh).min(1.8);
        let preview = self.stamp_paint(sw, sh, scale, cx).into_box(sw * scale, sh * scale);

        let images = layout.uses_signature().then(|| self.render_image_slots(layout, has_identity, cx));

        let tiles: Vec<_> = StampLayout::ALL
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let l = *l;
                let active = l == layout;
                div()
                    .id(("stamp-layout", i))
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(6.))
                    .py(px(10.))
                    .rounded(px(8.))
                    .border_1()
                    .cursor_pointer()
                    .border_color(if active { t::seal() } else { t::border_strong() })
                    .when(active, |d| d.bg(t::seal_soft()))
                    .when(!active, |d| d.hover(|s| s.bg(t::hover())))
                    .child(layout_glyph(l, active))
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(if active { t::seal() } else { t::ink2() })
                            .when(active, |d| d.font_weight(FontWeight::MEDIUM))
                            .child(l.label()),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| this.set_stamp_layout(l, cx)))
            })
            .collect();

        let fields: Vec<_> = StampField::ALL
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let f = *f;
                let on = style.has(f);
                let sample = self.stamp_field_sample(f, cx);
                div()
                    .id(("stamp-field", i))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(8.))
                    .py(px(6.))
                    .rounded(px(6.))
                    .cursor_pointer()
                    .hover(|s| s.bg(t::hover()))
                    .child(ui::checkbox(on))
                    .child(div().flex_none().text_size(px(12.5)).child(f.label(LabelLang::Vi)))
                    .child(div().flex_1().min_w_0().truncate().text_size(px(11.5)).text_color(t::ink3()).child(match (
                        &sample,
                        has_identity,
                    ) {
                        (Some(v), _) => v.clone(),
                        (None, true) => "không có".into(),
                        (None, false) => String::new(),
                    }))
                    .on_click(cx.listener(move |this, _, _, cx| this.toggle_stamp_field(f, cx)))
            })
            .collect();

        let now = chrono::Local::now();
        let half = (inner_w - 12.) / 2.;
        let lang_open = self.open_menu == Some(Menu::Lang);
        let date_open = self.open_menu == Some(Menu::Date);
        let lang_select = div()
            .relative()
            .child(
                ui::select_trigger("lang-select", style.lang.label(), lang_open)
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_menu(Menu::Lang, cx))),
            )
            .when(lang_open, |d| {
                let items = LabelLang::ALL.iter().enumerate().map(|(i, l)| {
                    let l = *l;
                    ui::dropdown_item(("lang-opt", i), l.label(), l == style.lang)
                        .on_click(cx.listener(move |this, _, _, cx| this.set_stamp_lang(l, cx)))
                        .into_any_element()
                });
                d.child(
                    div()
                        .on_mouse_down_out(cx.listener(|this, _, _, cx| this.close_menu(cx)))
                        .child(ui::dropdown(half, 38., true, items)),
                )
            });
        let date_select = div()
            .relative()
            .child(
                ui::select_trigger("date-select", style.date.format(&now), date_open)
                    .on_click(cx.listener(|this, _, _, cx| this.toggle_menu(Menu::Date, cx))),
            )
            .when(date_open, |d| {
                let items = DateStyle::ALL.iter().enumerate().map(|(i, ds)| {
                    let ds = *ds;
                    ui::dropdown_item(("date-opt", i), ds.format(&now), ds == style.date)
                        .on_click(cx.listener(move |this, _, _, cx| this.set_stamp_date(ds, cx)))
                        .into_any_element()
                });
                d.child(
                    div()
                        .on_mouse_down_out(cx.listener(|this, _, _, cx| this.close_menu(cx)))
                        .child(ui::dropdown(half, 38., true, items)),
                )
            });

        let label = |text: &'static str| div().text_size(px(12.)).text_color(t::ink2()).child(text);

        div()
            .w(px(DIALOG_W))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(12.))
                    .px(px(BODY_PAD))
                    .pt(px(18.))
                    .pb(px(12.))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child("Mẫu con dấu"))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(t::ink3())
                                    .child("Dùng cho mọi lần ký. Ảnh chữ ký và con dấu gắn riêng theo từng chứng thư."),
                            ),
                    )
                    .child(
                        icon_button("stamp-style-close", "x")
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.close_modal(cx))),
                    ),
            )
            .child(
                div()
                    .id("stamp-style-body")
                    .max_h(px((max_h - 140.).max(200.)))
                    .overflow_y_scroll()
                    .px(px(BODY_PAD))
                    .pb(px(18.))
                    .flex()
                    .flex_col()
                    .gap(px(16.))
                    .child(
                        div()
                            .h(px(150.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(10.))
                            .bg(t::canvas())
                            .child(preview),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .child(label("Kiểu"))
                            .child(div().flex().gap(px(8.)).children(tiles)),
                    )
                    .children(images)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .child(label("Nội dung"))
                            .when(!layout.has_text(), |d| {
                                d.child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(t::ink3())
                                        .child("Kiểu Chỉ ảnh không in chữ; thông tin vẫn nằm trong chữ ký số."),
                                )
                            })
                            .child(div().grid().grid_cols(2).gap_x(px(8.)).children(fields)),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(12.))
                            .child(
                                div().w(px(half)).flex().flex_col().gap(px(6.)).child(label("Nhãn")).child(lang_select),
                            )
                            .child(
                                div()
                                    .w(px(half))
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
                                    .child(label("Ngày ký"))
                                    .child(date_select),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .px(px(BODY_PAD))
                    .py(px(14.))
                    .bg(t::app_bg())
                    .border_t_1()
                    .border_color(t::border())
                    .rounded_b(px(12.))
                    .child(div().text_size(px(12.)).text_color(t::ink2()).child(format!(
                        "Cỡ {} × {} pt",
                        sw.round(),
                        sh.round()
                    )))
                    .when(style.size.is_some(), |d| {
                        d.child(
                            button("stamp-size-reset", "Cỡ mặc định")
                                .ghost()
                                .small()
                                .build()
                                .on_click(cx.listener(|this, _, _, cx| this.reset_stamp_size(cx))),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        button("stamp-style-done", "Xong")
                            .primary()
                            .build()
                            .on_click(cx.listener(|this, _, _, cx| this.close_modal(cx))),
                    ),
            )
    }

    /// Ô ảnh chữ ký tay / con dấu: bấm để chọn hoặc đổi ảnh.
    fn render_image_slots(&mut self, layout: StampLayout, has_identity: bool, cx: &mut Context<Self>) -> AnyElement {
        let slot = |this: &Self, kind: StampImageKind, cx: &mut Context<Self>| {
            let (title, hint, ic, idx) = match kind {
                StampImageKind::Signature => {
                    ("Chữ ký tay", "Ảnh chụp trên giấy trắng hoặc PNG trong suốt", "pen", 0usize)
                }
                StampImageKind::Seal => ("Con dấu", "Ảnh con dấu đỏ, nền trắng hoặc trong suốt", "stamp", 1usize),
            };
            let image = this.stamp_assets.get(kind).map(|i| i.view.clone());
            let has = image.is_some();
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .id(("img-slot", idx))
                        .h(px(76.))
                        .p(px(8.))
                        .rounded(px(8.))
                        .border_1()
                        .border_dashed()
                        .border_color(t::border_strong())
                        .bg(t::surface())
                        .flex()
                        .items_center()
                        .justify_center()
                        .when(has_identity, |d| {
                            d.cursor_pointer().hover(|s| s.border_color(t::seal())).on_click(
                                cx.listener(move |this, _, window, cx| this.pick_stamp_image(kind, window, cx)),
                            )
                        })
                        .child(match image {
                            Some(i) => img(i).size_full().object_fit(ObjectFit::Contain).into_any_element(),
                            None => div()
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(px(4.))
                                .child(icon(ic, 18., t::ink3()))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(t::ink2())
                                        .child(format!("Chọn ảnh {}", title.to_lowercase())),
                                )
                                .into_any_element(),
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(11.5))
                                .text_color(t::ink3())
                                .child(if has { format!("{title} · đã gắn") } else { hint.to_string() }),
                        )
                        .when(has, |d| {
                            d.child(button(("img-change", idx), "Đổi").ghost().small().build().on_click(
                                cx.listener(move |this, _, window, cx| this.pick_stamp_image(kind, window, cx)),
                            ))
                            .child(
                                button(("img-remove", idx), "Gỡ")
                                    .ghost()
                                    .small()
                                    .build()
                                    .on_click(cx.listener(move |this, _, _, cx| this.remove_stamp_image(kind, cx))),
                            )
                        }),
                )
        };
        let missing = has_identity && self.stamp_missing_images();
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(div().text_size(px(12.)).text_color(t::ink2()).child("Ảnh của chứng thư này"))
            .child(
                div()
                    .flex()
                    .gap(px(12.))
                    .child(slot(self, StampImageKind::Signature, cx))
                    .when(layout.uses_seal(), |d| d.child(slot(self, StampImageKind::Seal, cx))),
            )
            .when(!has_identity, |d| {
                d.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(t::ink3())
                        .child("Chọn chứng thư ở bảng bên trước để gắn ảnh — mỗi chứng thư giữ ảnh riêng."),
                )
            })
            .when(missing, |d| {
                d.child(
                    div()
                        .flex()
                        .gap(px(6.))
                        .text_size(px(11.5))
                        .text_color(t::warn())
                        .child(icon("alert", 13., t::warn()))
                        .child("Chưa có ảnh: tạm ký theo kiểu Chỉ chữ."),
                )
            })
            .when(layout == StampLayout::SealSignatureText, |d| {
                d.child(
                    div().text_size(px(11.5)).text_color(t::ink3()).child(
                        "Con dấu trùm khoảng 1/3 chữ ký về bên trái, theo thể thức chữ ký số của cơ quan, tổ chức.",
                    ),
                )
            })
            .into_any_element()
    }
}
