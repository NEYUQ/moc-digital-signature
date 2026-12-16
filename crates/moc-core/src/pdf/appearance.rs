//! Con dấu hiển thị: vị trí trên trang và luồng vẽ.

use super::StampPlacement;
use super::font::FontUse;
use super::inspect::PageGeom;
use super::serialize::fmt_num;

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

pub(crate) struct StampText {
    pub(crate) name: String,
    pub(crate) org: Option<String>,
    pub(crate) time: String,
    pub(crate) reason: Option<String>,
}

/// Nội dung luồng vẽ con dấu trong hệ toạ độ đã xoay (vw × vh).
pub(crate) fn stamp_content(t: &StampText, vw: f32, vh: f32, reg: &mut FontUse, bold: &mut FontUse) -> String {
    let ink = "0.106 0.102 0.094";
    let muted = "0.42 0.40 0.37";
    let seal = "0.706 0.137 0.094";
    let pad = 6.0_f32.min(vw * 0.06);
    let bar = 2.2;
    let x = pad + bar + 6.0;
    let avail = vw - x - pad;

    let mut lines: Vec<(bool, String, String)> = vec![(true, "Ký bởi: ".into(), t.name.clone())];
    if let Some(o) = &t.org {
        lines.push((false, "Tổ chức: ".into(), o.clone()));
    }
    lines.push((false, "Ngày ký: ".into(), t.time.clone()));
    if let Some(r) = &t.reason {
        lines.push((false, "Lý do: ".into(), r.clone()));
    }

    // Cỡ chữ tự co theo chiều cao khung.
    let n = lines.len() as f32;
    let size = ((vh - 2.0 * pad) / (n * 1.32)).clamp(4.0, 11.0);
    let lead = size * 1.32;

    let mut s = String::new();
    // Nền giấy rất nhạt + viền mảnh + vạch đỏ son bên trái.
    s.push_str(&format!("q 0.992 0.984 0.969 rg 0 0 {} {} re f Q\n", fmt_num(vw), fmt_num(vh)));
    s.push_str(&format!("q 0.6 w 0.80 0.77 0.72 RG 0.3 0.3 {} {} re S Q\n", fmt_num(vw - 0.6), fmt_num(vh - 0.6)));
    s.push_str(&format!("q {seal} rg {} {} {} {} re f Q\n", fmt_num(pad), fmt_num(pad), bar, fmt_num(vh - 2.0 * pad)));

    let block_h = lead * n - (lead - size);
    let mut y = (vh + block_h) / 2.0 - size * 0.8;
    s.push_str("BT\n");
    for (is_name, label, value) in &lines {
        let lw = reg.width(label, size);
        let value_font_bold = *is_name;
        let vfit = if value_font_bold { bold.fit(value, size, avail - lw) } else { reg.fit(value, size, avail - lw) };
        s.push_str(&format!(
            "{muted} rg /F1 {} Tf 1 0 0 1 {} {} Tm {} Tj\n",
            fmt_num(size),
            fmt_num(x),
            fmt_num(y),
            reg.encode(label)
        ));
        let enc = if value_font_bold { bold.encode(&vfit) } else { reg.encode(&vfit) };
        let font = if value_font_bold { "/F2" } else { "/F1" };
        s.push_str(&format!(
            "{ink} rg {font} {} Tf 1 0 0 1 {} {} Tm {enc} Tj\n",
            fmt_num(size),
            fmt_num(x + lw),
            fmt_num(y)
        ));
        y -= lead;
    }
    s.push_str("ET\n");
    s
}
