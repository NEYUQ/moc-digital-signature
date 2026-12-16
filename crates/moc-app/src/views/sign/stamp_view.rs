//! Hình con dấu (khung, vạch đỏ son, ảnh, chữ) theo bố cục của lõi
//! (`moc_core::pdf::stamp`). Dùng chung cho lớp phủ trên trang, ảnh xem nhanh ở
//! bảng tuỳ chọn và bản xem trước trong hộp thoại Mẫu con dấu — nên cả ba khớp
//! với hình vẽ trong PDF.

use crate::state::MocApp;
use crate::theme as t;
use gpui::{AnyElement, Context, Div, FontWeight, div, img, prelude::*, px};
use moc_core::pdf::stamp::{Rect, StampField, StampInfo, StampLine, stamp_lines};

/// Các phần của con dấu, đặt trong một khung `relative` cùng cỡ.
pub(crate) struct StampPaint {
    /// Kiểu chỉ chữ: có nền giấy và viền.
    pub frame: bool,
    pub parts: Vec<AnyElement>,
}

impl StampPaint {
    /// Khung `relative` cỡ `w × h` px chứa các phần; `frame` thì có nền giấy và viền.
    pub fn into_box(self, w: f32, h: f32) -> Div {
        div()
            .relative()
            .flex_none()
            .w(px(w))
            .h(px(h))
            .when(self.frame, |d| d.bg(gpui::rgb(0xFDFBF7)).border_1().border_color(gpui::rgb(0xCCC4B8)))
            .children(self.parts)
    }
}

impl MocApp {
    /// Thông tin in lên con dấu nếu ký lúc này.
    pub(crate) fn stamp_info_now(&self, cx: &Context<Self>) -> Option<StampInfo> {
        let id = self.current_identity()?;
        Some(StampInfo::new(
            &id.cert,
            chrono::Local::now(),
            &self.reason.read(cx).text(),
            &self.location.read(cx).text(),
        ))
    }

    pub(crate) fn stamp_lines_now(&self, cx: &Context<Self>) -> Vec<StampLine> {
        match self.stamp_info_now(cx) {
            Some(info) => stamp_lines(&self.settings.stamp_style, &info),
            None => {
                vec![StampLine { label: "Ký bởi: ".into(), value: "Chưa chọn chứng thư".into(), bold: true }]
            }
        }
    }

    /// Giá trị mẫu của một dòng thông tin với chứng thư đang chọn (None: không có dữ liệu).
    pub(crate) fn stamp_field_sample(&self, f: StampField, cx: &Context<Self>) -> Option<String> {
        let info = self.stamp_info_now(cx)?;
        let mut style = self.settings.stamp_style.clone();
        style.fields = vec![f];
        stamp_lines(&style, &info).into_iter().next().map(|l| l.value)
    }

    /// Con dấu cỡ `vw × vh` pt vẽ ở `scale` px/pt.
    pub(crate) fn stamp_paint(&mut self, vw: f32, vh: f32, scale: f32, cx: &Context<Self>) -> StampPaint {
        self.sync_stamp_assets();
        let lines = self.stamp_lines_now(cx);
        let ap = self.stamp_appearance();
        let boxes = ap.boxes(lines.len(), vw, vh);
        let at = |r: &Rect| {
            div().absolute().left(px(r.x * scale)).top(px(r.y * scale)).w(px(r.w * scale)).h(px(r.h * scale))
        };
        let mut parts: Vec<AnyElement> = Vec::new();
        if let Some(r) = boxes.bar {
            parts.push(at(&r).bg(t::seal()).into_any_element());
        }
        // Chữ ký vẽ trước, con dấu đè lên (như trong PDF).
        if let (Some(r), Some(i)) = (boxes.signature, self.stamp_assets.signature.as_ref()) {
            parts.push(at(&r).child(img(i.view.clone()).size_full()).into_any_element());
        }
        if let (Some(r), Some(i)) = (boxes.seal, self.stamp_assets.seal.as_ref()) {
            parts.push(at(&r).child(img(i.view.clone()).size_full()).into_any_element());
        }
        if let Some(r) = boxes.text.filter(|r| r.w > 0.) {
            let (fs, lead) = (boxes.font_size * scale, boxes.lead * scale);
            parts.push(
                at(&r)
                    .flex()
                    .flex_col()
                    .justify_center()
                    .text_size(px(fs))
                    .line_height(px(lead))
                    .overflow_hidden()
                    .children(lines.into_iter().map(|l| {
                        div()
                            .flex()
                            .whitespace_nowrap()
                            .overflow_hidden()
                            .child(div().flex_none().text_color(gpui::rgb(0x6B665E)).child(l.label))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(t::ink())
                                    .when(l.bold, |d| d.font_weight(FontWeight::BOLD))
                                    .child(l.value),
                            )
                    }))
                    .into_any_element(),
            );
        }
        StampPaint { frame: boxes.frame, parts }
    }
}
