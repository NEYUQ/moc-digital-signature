//! Con dấu hiển thị: vị trí trên trang và luồng vẽ.

use super::StampPlacement;
use super::font::FontUse;
use super::inspect::PageGeom;
use super::serialize::fmt_num;
use super::stamp::{Rect, StampBoxes, StampLine};

/// Đổi vị trí tỉ lệ trên màn hình sang hình chữ nhật trong không gian trang,
/// có tính tới góc xoay /Rotate của trang.
pub(crate) fn placement_rect(g: &PageGeom, p: &StampPlacement) -> ([f32; 4], i32) {
    let [llx, lly, _, _] = g.bbox;
    let (w, h) = (g.width(), g.height());
    // Toạ độ trên trang "đã xoay" như người dùng nhìn thấy (gốc dưới-trái).
    let (vw, vh) = if g.rotate % 180 == 90 { (h, w) } else { (w, h) };
    let vx0 = p.x * vw;
    let vy0 = (1.0 - p.y - p.h) * vh;
    let vx1 = vx0 + p.w * vw;
    let vy1 = vy0 + p.h * vh;
    // Quay ngược về không gian trang chưa xoay.
    let map = |x: f32, y: f32| -> (f32, f32) {
        match g.rotate {
            90 => (y, w - x),
            180 => (w - x, h - y),
            270 => (h - y, x),
            _ => (x, y),
        }
    };
    let (ax, ay) = map(vx0, vy0);
    let (bx, by) = map(vx1, vy1);
    ([llx + ax.min(bx), lly + ay.min(by), llx + ax.max(bx), lly + ay.max(by)], g.rotate)
}

/// Luồng vẽ con dấu trong hệ toạ độ đã xoay (vw × vh, gốc dưới-trái).
/// `boxes` dùng gốc trên-trái nên các toạ độ y được lật lại ở đây.
/// Ảnh chữ ký/con dấu được gọi bằng tên /ImS và /ImC trong /Resources.
pub(crate) fn stamp_content(
    lines: &[StampLine],
    boxes: &StampBoxes,
    vw: f32,
    vh: f32,
    reg: &mut FontUse<'_>,
    bold: &mut FontUse<'_>,
) -> String {
    let ink = "0.106 0.102 0.094";
    let muted = "0.42 0.40 0.37";
    let seal = "0.706 0.137 0.094";
    let flip = |r: &Rect| vh - r.y - r.h;

    let mut s = String::new();
    if boxes.frame {
        // Nền giấy rất nhạt + viền mảnh.
        s.push_str(&format!("q 0.992 0.984 0.969 rg 0 0 {} {} re f Q\n", fmt_num(vw), fmt_num(vh)));
        s.push_str(&format!("q 0.6 w 0.80 0.77 0.72 RG 0.3 0.3 {} {} re S Q\n", fmt_num(vw - 0.6), fmt_num(vh - 0.6)));
    }
    if let Some(b) = &boxes.bar {
        s.push_str(&format!(
            "q {seal} rg {} {} {} {} re f Q\n",
            fmt_num(b.x),
            fmt_num(flip(b)),
            fmt_num(b.w),
            fmt_num(b.h)
        ));
    }
    // Chữ ký vẽ trước, con dấu đè lên.
    for (r, name) in [(&boxes.signature, "/ImS"), (&boxes.seal, "/ImC")] {
        if let Some(r) = r {
            s.push_str(&format!(
                "q {} 0 0 {} {} {} cm {name} Do Q\n",
                fmt_num(r.w),
                fmt_num(r.h),
                fmt_num(r.x),
                fmt_num(flip(r))
            ));
        }
    }

    let Some(t) = boxes.text.filter(|t| t.w > 0.) else { return s };
    if lines.is_empty() {
        return s;
    }
    let (size, lead) = (boxes.font_size, boxes.lead);
    let n = lines.len() as f32;
    let block_h = lead * n - (lead - size);
    // Đường chân chữ dòng đầu, căn giữa theo chiều dọc của vùng chữ.
    let mut y = vh - (t.y + (t.h - block_h) / 2.) - size * 0.8;
    s.push_str("BT\n");
    for line in lines {
        let lw = reg.width(&line.label, size);
        let max_w = (t.w - lw).max(0.);
        let (font, enc) = if line.bold {
            let v = bold.fit(&line.value, size, max_w);
            ("/F2", bold.encode(&v))
        } else {
            let v = reg.fit(&line.value, size, max_w);
            ("/F1", reg.encode(&v))
        };
        s.push_str(&format!(
            "{muted} rg /F1 {} Tf 1 0 0 1 {} {} Tm {} Tj\n",
            fmt_num(size),
            fmt_num(t.x),
            fmt_num(y),
            reg.encode(&line.label)
        ));
        s.push_str(&format!(
            "{ink} rg {font} {} Tf 1 0 0 1 {} {} Tm {enc} Tj\n",
            fmt_num(size),
            fmt_num(t.x + lw),
            fmt_num(y)
        ));
        y -= lead;
    }
    s.push_str("ET\n");
    s
}
