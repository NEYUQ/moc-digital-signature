//! Vị trí con dấu trên trang.

use super::*;
use gpui::Context;

impl MocApp {
    /// Kích thước trang đang xem như người dùng thấy (pt), đã tính xoay.
    pub fn view_page_size(&self) -> Option<(f32, f32)> {
        let doc = self.current_doc()?;
        let g = doc.info.as_ref()?.pages.get(doc.view_page)?;
        Some(if g.rotate % 180 == 90 { (g.height(), g.width()) } else { (g.width(), g.height()) })
    }

    pub fn stamp_frac(&self) -> (f32, f32) {
        let (w, h) = self.view_page_size().unwrap_or((595., 842.));
        ((STAMP_W_PT / w).min(0.9), (STAMP_H_PT / h).min(0.5))
    }

    pub fn preset_pos(&self, c: Corner, size: Option<(f32, f32)>) -> (f32, f32) {
        let (fw, fh) = size.unwrap_or_else(|| self.stamp_frac());
        let (mx, my) = (0.06, 0.05);
        match c {
            Corner::TopLeft => (mx, my),
            Corner::TopRight => (1. - fw - mx, my),
            Corner::BottomLeft => (mx, 1. - fh - my),
            Corner::BottomRight => (1. - fw - mx, 1. - fh - my),
        }
    }

    pub fn place_corner(&mut self, c: Corner, cx: &mut Context<Self>) {
        self.stamp_pos = self.preset_pos(c, None);
        cx.notify();
    }

    pub fn clamp_stamp(&mut self) {
        let (fw, fh) = self.stamp_frac();
        self.stamp_pos.0 = self.stamp_pos.0.clamp(0., (1. - fw).max(0.));
        self.stamp_pos.1 = self.stamp_pos.1.clamp(0., (1. - fh).max(0.));
    }

    pub fn stamp_on_view_page(&self) -> bool {
        self.current_doc().is_some_and(|d| self.stamp_page.resolve(d.page_count()) == d.view_page)
    }

    pub fn set_stamp_page(&mut self, p: StampPage, cx: &mut Context<Self>) {
        self.stamp_page = p;
        if let Some(d) = self.current_doc() {
            let target = p.resolve(d.page_count());
            self.set_view_page(target, cx);
        }
        cx.notify();
    }
}
