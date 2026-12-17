//! Trang "Kiểm tra chữ ký": kéo thả PDF đã ký hoặc chữ ký rời .p7s, xem
//! kết luận và từng mục kiểm của mỗi chữ ký.

use crate::state::{MocApp, VerifyItem, VerifyStatus, open_path};
use crate::theme as t;
use crate::ui::{self, button, icon, icon_button};
use gpui::{AnyElement, Context, ExternalPaths, FontWeight, IntoElement, Rgba, Window, div, prelude::*, px};
use moc_core::PasswordError;
use moc_core::verify::{CheckState, SignatureKind, SignatureReport, Verdict};

fn verdict_colors(v: Verdict) -> (Rgba, Rgba) {
    match v {
        Verdict::Valid => (t::ok(), t::ok_soft()),
        Verdict::Indeterminate => (t::warn(), t::warn_soft()),
        Verdict::Invalid => (t::danger(), t::seal_soft()),
    }
}

fn verdict_icon(v: Verdict) -> &'static str {
    match v {
        Verdict::Valid => "check",
        Verdict::Indeterminate => "alert",
        Verdict::Invalid => "x",
    }
}

fn local(t: chrono::DateTime<chrono::Utc>) -> String {
    t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S").to_string()
}

impl MocApp {
    pub fn render_verify(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let online = self.settings.verify_online;
        let toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(10.))
            .child(
                button("verify-pick", "Chọn tệp cần kiểm")
                    .primary()
                    .icon("plus")
                    .build()
                    .on_click(cx.listener(|this, _, window, cx| this.pick_verify_files(window, cx))),
            )
            .child(div().flex_1())
            .child(
                div()
                    .id("verify-online")
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .text_size(px(12.5))
                    .text_color(t::ink2())
                    .child("Kiểm tra trực tuyến (OCSP, CRL)")
                    .child(
                        ui::toggle("verify-online-toggle", online)
                            .on_click(cx.listener(move |this, _, _, cx| this.set_verify_online(!online, cx))),
                    )
                    .tooltip(ui::tooltip(
                        "Hỏi máy chủ của CA xem chứng thư có bị thu hồi không và tải CA còn thiếu. \
                         Tắt thì chỉ dùng dữ liệu nhúng trong tài liệu.",
                    )),
            )
            .when(!self.verify_items.is_empty(), |d| {
                d.child(
                    button("verify-recheck", "Kiểm lại")
                        .small()
                        .ghost()
                        .icon("refresh")
                        .build()
                        .on_click(cx.listener(|this, _, _, cx| this.recheck_all(cx))),
                )
                .child(
                    button("verify-clear", "Xoá danh sách")
                        .small()
                        .ghost()
                        .icon("trash")
                        .build()
                        .on_click(cx.listener(|this, _, _, cx| this.clear_verify_items(cx))),
                )
            });

        let items: Vec<AnyElement> =
            (0..self.verify_items.len()).map(|i| self.render_verify_item(i, cx).into_any_element()).collect();

        div()
            .id("verify-page")
            .size_full()
            .overflow_y_scroll()
            .p(px(28.))
            .flex()
            .flex_col()
            .gap(px(16.))
            .on_drop(
                cx.listener(|this, paths: &ExternalPaths, _, cx| this.add_verify_files(paths.paths().to_vec(), cx)),
            )
            .child(toolbar)
            .when(self.verify_items.is_empty(), |d| d.child(self.render_verify_empty(cx)))
            // Khung cuộn: mỗi thẻ phải `flex_none`, nếu không flex co thẻ lại bằng khung và
            // overflow_hidden cắt mất phần còn lại (không cuộn xuống được).
            .children(items.into_iter().map(|it| div().flex_none().child(it)))
            .into_any_element()
    }

    fn render_verify_empty(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let level = |v: Verdict, title: &str, body: &str| {
            let (fg, bg) = verdict_colors(v);
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .gap(px(10.))
                .child(
                    div()
                        .size(px(24.))
                        .flex_none()
                        .rounded_full()
                        .bg(bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(verdict_icon(v), 13., fg)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(title.to_string()))
                        .child(div().text_size(px(12.5)).text_color(t::ink2()).child(body.to_string())),
                )
        };
        div()
            .flex()
            .flex_col()
            .gap(px(24.))
            .child(
                div()
                    .id("verify-dropzone")
                    .min_h(px(260.))
                    .rounded(px(14.))
                    .border_2()
                    .border_dashed()
                    .border_color(t::border_strong())
                    .bg(t::surface())
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(14.))
                    .drag_over::<ExternalPaths>(|s, _, _, _| s.border_color(t::seal()).bg(t::seal_soft()))
                    .child(
                        div()
                            .size(px(56.))
                            .rounded(px(14.))
                            .bg(t::seal_soft())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon("shield", 26., t::seal())),
                    )
                    .child(
                        div().text_size(px(20.)).font_weight(FontWeight::SEMIBOLD).child("Kéo thả tệp đã ký vào đây"),
                    )
                    .child(div().text_color(t::ink2()).max_w(px(520.)).text_center().child(
                        "PDF có chữ ký số (PAdES, PKCS#7), hoặc chữ ký rời .p7s — đặt cạnh tệp gốc cùng tên. \
                         Thả tệp gốc cũng được nếu có .p7s đi kèm.",
                    ))
                    .child(
                        button("verify-pick-empty", "Chọn tệp")
                            .icon("plus")
                            .build()
                            .on_click(cx.listener(|this, _, window, cx| this.pick_verify_files(window, cx))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(24.))
                    .px(px(4.))
                    .child(level(
                        Verdict::Valid,
                        "Hợp lệ",
                        "Nội dung nguyên vẹn, chứng thư do CA tin cậy cấp, còn hạn và chưa bị thu hồi lúc ký.",
                    ))
                    .child(level(
                        Verdict::Indeterminate,
                        "Chưa xác định",
                        "Chữ ký đúng nhưng thiếu căn cứ: không dựng được chuỗi tới CA gốc hoặc chưa kiểm được thu hồi.",
                    ))
                    .child(level(
                        Verdict::Invalid,
                        "Không hợp lệ",
                        "Tài liệu bị sửa sau khi ký, chữ ký sai, hoặc chứng thư hết hạn / bị thu hồi trước lúc ký.",
                    )),
            )
    }

    fn render_verify_item(&mut self, idx: usize, cx: &mut Context<Self>) -> impl IntoElement {
        let item: &VerifyItem = &self.verify_items[idx];
        let path = item.path.clone();
        let path2 = item.path.clone();
        let expanded = item.expanded;
        let dir = item.path.parent().map(|p| p.display().to_string()).unwrap_or_default();

        let status: AnyElement = match &item.status {
            VerifyStatus::Checking => {
                div().text_size(px(12.5)).text_color(t::ink3()).child("Đang kiểm…").into_any_element()
            }
            VerifyStatus::Failed(_) => ui::badge("Lỗi", t::danger(), t::seal_soft()).into_any_element(),
            VerifyStatus::Locked(_) => ui::badge("Cần mật khẩu", t::warn(), t::warn_soft()).into_any_element(),
            VerifyStatus::Done(r) => match r.verdict() {
                None => ui::badge("Không có chữ ký", t::ink2(), t::surface_sunken()).into_any_element(),
                Some(v) => {
                    let (fg, bg) = verdict_colors(v);
                    let n = r.signatures.len();
                    let label = if n > 1 { format!("{} · {n} chữ ký", v.label()) } else { v.label().to_string() };
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .px(px(8.))
                        .h(px(22.))
                        .rounded(px(5.))
                        .bg(bg)
                        .text_color(fg)
                        .text_size(px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(icon(verdict_icon(v), 12., fg))
                        .child(label)
                        .into_any_element()
                }
            },
        };

        let header = div()
            .id(("verify-head", idx))
            .group("verify-head")
            .flex()
            .items_center()
            .gap(px(12.))
            .px(px(18.))
            .py(px(12.))
            .cursor_pointer()
            .hover(|s| s.bg(t::app_bg()))
            .on_click(cx.listener(move |this, _, _, cx| this.toggle_verify_item(idx, cx)))
            .child(icon(if expanded { "chevron-down" } else { "chevron-right" }, 14., t::ink3()))
            .child(icon("file", 18., t::ink2()))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(div().font_weight(FontWeight::MEDIUM).truncate().child(item.name.clone()))
                    .child(div().text_size(px(12.)).text_color(t::ink3()).truncate().child(dir)),
            )
            .child(status)
            .child(
                div()
                    .flex()
                    .gap(px(2.))
                    .opacity(0.)
                    .group_hover("verify-head", |s| s.opacity(1.))
                    .child(
                        icon_button(("verify-again", idx), "refresh")
                            .build()
                            .tooltip(ui::tooltip("Kiểm lại"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.run_verify(idx, cx)
                            })),
                    )
                    .child(
                        icon_button(("verify-open", idx), "external").build().tooltip(ui::tooltip("Mở tệp")).on_click(
                            move |_, _, cx| {
                                cx.stop_propagation();
                                open_path(&path, cx)
                            },
                        ),
                    )
                    .child(
                        icon_button(("verify-reveal", idx), "folder")
                            .build()
                            .tooltip(ui::tooltip("Mở thư mục"))
                            .on_click(move |_, _, cx| {
                                cx.stop_propagation();
                                cx.reveal_path(&path2)
                            }),
                    )
                    .child(
                        icon_button(("verify-remove", idx), "x")
                            .build()
                            .tooltip(ui::tooltip("Bỏ khỏi danh sách"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.remove_verify_item(idx, cx)
                            })),
                    ),
            );

        let body: Option<AnyElement> =
            expanded.then(|| match &item.status {
                VerifyStatus::Checking => div()
                    .px(px(18.))
                    .py(px(16.))
                    .text_color(t::ink2())
                    .child(if self.settings.verify_online {
                        "Đang kiểm chữ ký, dựng chuỗi chứng thư và hỏi trạng thái thu hồi…"
                    } else {
                        "Đang kiểm chữ ký…"
                    })
                    .into_any_element(),
                VerifyStatus::Failed(e) => div()
                    .px(px(18.))
                    .py(px(16.))
                    .flex()
                    .gap(px(8.))
                    .text_color(t::danger())
                    .child(icon("alert", 15., t::danger()))
                    .child(div().flex_1().child(e.clone()))
                    .into_any_element(),
                VerifyStatus::Locked(pe) => {
                    div()
                        .px(px(18.))
                        .py(px(16.))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .child(icon("lock", 16., t::warn()))
                        .child(div().flex_1().text_color(t::ink2()).child(match pe {
                            PasswordError::Incorrect => "Mật khẩu chưa đúng — nhập lại để kiểm chữ ký.",
                            _ => "Tệp PDF có mật khẩu — nhập mật khẩu mở tệp để kiểm chữ ký.",
                        }))
                        .child(
                            button(("verify-unlock", idx), "Nhập mật khẩu").small().icon("key").build().on_click(
                                cx.listener(move |this, _, window, cx| this.unlock_verify_item(idx, window, cx)),
                            ),
                        )
                        .into_any_element()
                }
                VerifyStatus::Done(r) => div()
                    .flex()
                    .flex_col()
                    .children(r.notes.iter().map(|n| {
                        div().px(px(18.)).pt(px(12.)).text_size(px(12.5)).text_color(t::ink2()).child(n.clone())
                    }))
                    .children(r.signatures.iter().enumerate().map(|(i, s)| signature_view(idx, i, s)))
                    .into_any_element(),
            });

        ui::card()
            .overflow_hidden()
            .child(header)
            .children(body.map(|b| div().border_t_1().border_color(t::border()).child(b)))
    }
}

fn signature_view(item: usize, n: usize, s: &SignatureReport) -> impl IntoElement {
    let (fg, bg) = verdict_colors(s.verdict);
    let meta = |k: &str, v: String| {
        div()
            .flex()
            .gap(px(10.))
            .min_w(px(260.))
            .flex_1()
            .child(div().w(px(96.)).flex_none().text_color(t::ink3()).child(k.to_string()))
            .child(div().flex_1().min_w_0().child(v))
    };
    let mut rows: Vec<(&str, String)> = Vec::new();
    if let Some(c) = &s.signer {
        rows.push(("Cấp bởi", c.issuer_cn.clone()));
        if let Some(o) = &c.subject_o {
            rows.push(("Tổ chức", o.clone()));
        }
        if let Some(id) = &c.subject_id {
            rows.push(("Định danh", id.clone()));
        }
    }
    match (&s.timestamp, s.claimed_time) {
        (Some(ts), _) if ts.trusted => rows.push(("Thời điểm ký", format!("{} (dấu thời gian)", local(ts.time)))),
        (_, Some(t)) => rows.push(("Thời điểm ký", format!("{} (giờ máy người ký)", local(t)))),
        _ => {}
    }
    if let Some(r) = &s.reason {
        rows.push(("Lý do", r.clone()));
    }
    if let Some(l) = &s.location {
        rows.push(("Nơi ký", l.clone()));
    }
    let place = match (&s.field, s.page) {
        (Some(f), Some(p)) => Some(format!("{f} · trang {p}")),
        (Some(f), None) => Some(format!("{f} · chữ ký ẩn")),
        (None, Some(p)) => Some(format!("Trang {p}")),
        _ => None,
    };
    if let Some(p) = place {
        rows.push(("Vị trí", p));
    }
    let kind = match &s.algorithm {
        Some(a) => format!("{} · {a}", s.format),
        None => s.format.clone(),
    };
    rows.push(("Kiểu chữ ký", kind));

    let checks = s.checks.iter().map(|c| {
        let (ic, color) = match c.state {
            CheckState::Pass => ("check", t::ok()),
            CheckState::Info => ("clock", t::ink3()),
            CheckState::Warn => ("alert", t::warn()),
            CheckState::Fail => ("x", t::danger()),
        };
        div()
            .flex()
            .gap(px(10.))
            .py(px(5.))
            .child(div().pt(px(2.)).child(icon(ic, 14., color)))
            .child(div().w(px(104.)).flex_none().font_weight(FontWeight::MEDIUM).child(c.label))
            .child(div().flex_1().min_w_0().text_color(t::ink2()).child(c.detail.clone()))
    });

    let chain = (s.chain.len() > 1).then(|| {
        div().text_size(px(12.)).text_color(t::ink3()).child(format!(
            "Chuỗi chứng thư: {}",
            s.chain.iter().map(|c| c.subject_cn.as_str()).collect::<Vec<_>>().join("  →  ")
        ))
    });

    div()
        .id(("sig", item * 1000 + n))
        .px(px(18.))
        .py(px(16.))
        .when(n > 0, |d| d.border_t_1().border_color(t::border()))
        .flex()
        .flex_col()
        .gap(px(12.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .child(
                    div()
                        .size(px(26.))
                        .flex_none()
                        .rounded_full()
                        .bg(bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(verdict_icon(s.verdict), 14., fg)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .truncate()
                                        .child(s.signer_name()),
                                )
                                .when(s.kind == SignatureKind::DocTimestamp, |d| {
                                    d.child(ui::badge("Dấu thời gian tài liệu", t::ink2(), t::surface_sunken()))
                                }),
                        )
                        .child(div().text_size(px(12.5)).text_color(fg).child(s.summary.clone())),
                )
                .child(ui::badge(s.verdict.label(), fg, bg)),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap_x(px(24.))
                .gap_y(px(6.))
                .text_size(px(12.5))
                .children(rows.into_iter().map(|(k, v)| meta(k, v))),
        )
        .child(
            div()
                .rounded(px(8.))
                .bg(t::app_bg())
                .px(px(12.))
                .py(px(6.))
                .text_size(px(12.5))
                .flex()
                .flex_col()
                .children(checks),
        )
        .children(chain)
}
