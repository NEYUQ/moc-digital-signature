//! Thu phóng bản xem trước PDF: Ctrl + lăn chuột (giữ nguyên điểm dưới con trỏ),
//! chụm hai ngón trên touchpad, Ctrl + = / − / 0 và các nút trên thanh trang.
//! Khi trang lớn hơn khung nhìn thì cuộn bằng chuột hoặc kéo nền để di chuyển.

use super::*;
use gpui::{Bounds, Context, Pixels, Point, ScrollDelta, point, px};

/// Số px ứng với 1 pt ở mức 100% (1 pt = 1/72 inch, màn hình chuẩn 96 px/inch).
pub const PX_PER_PT: f32 = 96. / 72.;

pub const ZOOM_MIN: f32 = 0.25;

pub const ZOOM_MAX: f32 = 4.0;

/// Các mức dừng của nút +/− và phím tắt.
const ZOOM_STEPS: [f32; 15] = [0.25, 0.33, 0.5, 0.67, 0.75, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0];

/// Khoảng trống quanh trang trong vùng xem trước — bằng padding của bảng tuỳ chọn.
pub const PREVIEW_PAD: f32 = 20.;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Zoom {
    /// Vừa khít khung nhìn (mặc định), tự co giãn theo cửa sổ.
    Fit,
    /// Tỉ lệ cố định, 1.0 = 100%.
    Ratio(f32),
}

impl Zoom {
    /// Số px cho mỗi pt của trang.
    pub fn scale(self, fit: f32) -> f32 {
        match self {
            Zoom::Fit => fit,
            Zoom::Ratio(r) => r * PX_PER_PT,
        }
    }
}

/// Điểm neo khi thu phóng: vị trí con trỏ trên màn hình và điểm tương ứng trên trang (0..1).
#[derive(Clone, Copy, Debug)]
pub struct ZoomAnchor {
    pub mouse: Point<Pixels>,
    pub frac: (f32, f32),
}

/// Đang kéo nền để di chuyển trang.
pub struct Pan {
    pub start_mouse: Point<Pixels>,
    pub start_offset: Point<Pixels>,
}

/// Mức kế tiếp theo hướng `dir` (+1 phóng to, −1 thu nhỏ) trong các mức dừng.
pub fn zoom_step(current: f32, dir: i32) -> f32 {
    const EPS: f32 = 0.005;
    if dir > 0 {
        ZOOM_STEPS.iter().copied().find(|s| *s > current + EPS).unwrap_or(ZOOM_MAX)
    } else {
        ZOOM_STEPS.iter().rev().copied().find(|s| *s < current - EPS).unwrap_or(ZOOM_MIN)
    }
}

/// Hệ số nhân cho một lần lăn chuột/vuốt touchpad (lăn lên = phóng to).
pub fn wheel_factor(delta: ScrollDelta) -> f32 {
    match delta {
        // Windows báo theo "dòng": một nấc ≈ 3 dòng (mặc định hệ thống).
        ScrollDelta::Lines(d) => 1.15f32.powf((d.y / 3.).clamp(-4., 4.)),
        ScrollDelta::Pixels(d) => (f32::from(d.y) * 0.0025).clamp(-0.7, 0.7).exp(),
    }
}

/// Vị trí cuộn (≤ 0) sao cho điểm `frac` của trang (bề dài `sheet`) nằm dưới con trỏ `mouse`,
/// trong khung nhìn bắt đầu ở `vp_start`, dài `vp_len`. Trang được căn giữa khi nhỏ hơn khung.
pub fn anchored_offset(mouse: f32, vp_start: f32, vp_len: f32, sheet: f32, frac: f32) -> f32 {
    let content = vp_len.max(sheet + 2. * PREVIEW_PAD);
    let off = mouse - vp_start - (content - sheet) / 2. - frac * sheet;
    off.clamp((vp_len - content).min(0.), 0.)
}

impl MocApp {
    /// Tỉ lệ đang hiển thị (1.0 = 100%).
    pub fn zoom_ratio(&self) -> f32 {
        self.zoom.scale(self.fit_scale) / PX_PER_PT
    }

    /// Góc trên-trái của trang trên màn hình (theo khung nhìn và vị trí cuộn của khung hình trước).
    fn sheet_origin(&self, vp: Bounds<Pixels>) -> Point<Pixels> {
        let off = self.preview_scroll.offset();
        let (bw, bh) = self.page_box;
        let cw = f32::from(vp.size.width).max(bw + 2. * PREVIEW_PAD);
        let ch = f32::from(vp.size.height).max(bh + 2. * PREVIEW_PAD);
        point(vp.origin.x + off.x + px((cw - bw) / 2.), vp.origin.y + off.y + px((ch - bh) / 2.))
    }

    /// Đổi mức thu phóng, giữ nguyên điểm dưới `anchor` (mặc định: giữa khung nhìn).
    pub fn set_zoom(&mut self, zoom: Zoom, anchor: Option<Point<Pixels>>, cx: &mut Context<Self>) {
        let zoom = match zoom {
            Zoom::Ratio(r) => Zoom::Ratio(r.clamp(ZOOM_MIN, ZOOM_MAX)),
            z => z,
        };
        if zoom == self.zoom {
            return;
        }
        let vp = self.preview_scroll.bounds();
        if f32::from(vp.size.width) > 0. {
            let mouse = anchor.unwrap_or_else(|| vp.center());
            let o = self.sheet_origin(vp);
            let (bw, bh) = self.page_box;
            let frac = ((f32::from(mouse.x - o.x) / bw).clamp(0., 1.), (f32::from(mouse.y - o.y) / bh).clamp(0., 1.));
            self.zoom_anchor = Some(ZoomAnchor { mouse, frac });
        }
        self.zoom = zoom;
        cx.notify();
    }

    /// Nhân mức hiện tại với `factor` (lăn chuột, chụm ngón tay).
    pub fn zoom_by(&mut self, factor: f32, anchor: Option<Point<Pixels>>, cx: &mut Context<Self>) {
        let r = self.zoom_ratio() * factor;
        self.set_zoom(Zoom::Ratio(r), anchor, cx);
    }

    /// Lên/xuống một mức dừng (nút +/−, Ctrl + = / −).
    pub fn zoom_step(&mut self, dir: i32, cx: &mut Context<Self>) {
        let r = zoom_step(self.zoom_ratio(), dir);
        self.set_zoom(Zoom::Ratio(r), None, cx);
    }

    /// Gọi trong lúc vẽ, khi đã biết kích thước trang mới: cuộn để điểm neo đứng yên.
    pub(crate) fn apply_zoom_anchor(&mut self, bw: f32, bh: f32) {
        let Some(a) = self.zoom_anchor.take() else { return };
        let vp = self.preview_scroll.bounds();
        let x = anchored_offset(f32::from(a.mouse.x), f32::from(vp.origin.x), f32::from(vp.size.width), bw, a.frac.0);
        let y = anchored_offset(f32::from(a.mouse.y), f32::from(vp.origin.y), f32::from(vp.size.height), bh, a.frac.1);
        self.preview_scroll.set_offset(point(px(x), px(y)));
    }

    /// Về đầu trang (giữ vị trí ngang) khi chuyển trang hay tài liệu.
    pub(crate) fn scroll_preview_top(&self) {
        let off = self.preview_scroll.offset();
        self.preview_scroll.set_offset(point(off.x, px(0.)));
    }

    pub fn pan_to(&mut self, mouse: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(p) = self.pan.as_ref() else { return };
        let max = self.preview_scroll.max_offset();
        let target = p.start_offset + (mouse - p.start_mouse);
        self.preview_scroll.set_offset(point(target.x.clamp(-max.x, px(0.)), target.y.clamp(-max.y, px(0.))));
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_move_to_next_stop() {
        assert_eq!(zoom_step(1.0, 1), 1.1);
        assert_eq!(zoom_step(1.0, -1), 0.9);
        assert_eq!(zoom_step(1.03, 1), 1.1);
        assert_eq!(zoom_step(1.03, -1), 1.0);
        assert_eq!(zoom_step(ZOOM_MAX, 1), ZOOM_MAX);
        assert_eq!(zoom_step(ZOOM_MIN, -1), ZOOM_MIN);
    }

    #[test]
    fn wheel_up_zooms_in() {
        let up = wheel_factor(ScrollDelta::Lines(point(0., 3.)));
        let down = wheel_factor(ScrollDelta::Lines(point(0., -3.)));
        assert!(up > 1. && down < 1.);
        assert!((up * down - 1.).abs() < 1e-5);
        assert!(wheel_factor(ScrollDelta::Pixels(point(px(0.), px(40.)))) > 1.);
    }

    #[test]
    fn anchor_keeps_point_under_cursor() {
        // Khung 500 px bắt đầu ở 100; trang 1000 px, con trỏ ở 350, giữ điểm giữa trang.
        let off = anchored_offset(350., 100., 500., 1000., 0.5);
        let sheet_start = 100. + off + PREVIEW_PAD;
        assert!((sheet_start + 0.5 * 1000. - 350.).abs() < 1e-3);
        // Trang nhỏ hơn khung: luôn căn giữa, không cuộn.
        assert_eq!(anchored_offset(350., 100., 500., 200., 0.9), 0.);
        // Mép trái trang dưới con trỏ ở mép khung: cuộn qua phần lề.
        assert_eq!(anchored_offset(100., 100., 500., 1000., 0.0), -PREVIEW_PAD);
        // Không cuộn quá mép.
        assert_eq!(anchored_offset(150., 100., 500., 1000., 0.0), 0.);
        assert_eq!(anchored_offset(600., 100., 500., 1000., 1.0), -520.);
        assert_eq!(anchored_offset(560., 100., 500., 1000., 1.0), 500. - 1040.);
    }
}
