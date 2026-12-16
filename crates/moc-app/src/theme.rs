//! Bảng màu "giấy – mực – son": nền giấy ấm, chữ mực đậm, và một màu
//! nhấn duy nhất là đỏ son của con dấu, dùng tiết chế.

use gpui::{Hsla, Rgba, rgb, rgba};

pub const FONT: &str = "Segoe UI";

pub fn app_bg() -> Rgba {
    rgb(0xF5F3EF)
}
pub fn sidebar_bg() -> Rgba {
    rgb(0xEDEAE4)
}
pub fn surface() -> Rgba {
    rgb(0xFFFFFF)
}
pub fn surface_sunken() -> Rgba {
    rgb(0xF0EDE7)
}
pub fn canvas() -> Rgba {
    rgb(0xE6E2DA)
}
pub fn border() -> Rgba {
    rgb(0xE1DDD5)
}
pub fn border_strong() -> Rgba {
    rgb(0xCBC5BA)
}
pub fn hover() -> Rgba {
    rgba(0x1B1A1810)
}

pub fn ink() -> Rgba {
    rgb(0x1B1A18)
}
pub fn ink2() -> Rgba {
    rgb(0x55514A)
}
pub fn ink3() -> Rgba {
    rgb(0x8C877D)
}
pub fn ink_on_accent() -> Rgba {
    rgb(0xFFFBF7)
}

pub fn seal() -> Rgba {
    rgb(0xB42318)
}
pub fn seal_hover() -> Rgba {
    rgb(0x9C1E14)
}
pub fn seal_soft() -> Rgba {
    rgb(0xF7E7E3)
}
pub fn seal_ring() -> Rgba {
    rgba(0xB4231840)
}

pub fn ok() -> Rgba {
    rgb(0x2E6B3B)
}
pub fn ok_soft() -> Rgba {
    rgb(0xE5EFE3)
}
pub fn warn() -> Rgba {
    rgb(0x8F6200)
}
pub fn warn_soft() -> Rgba {
    rgb(0xF6EDD7)
}
pub fn danger() -> Rgba {
    rgb(0xB42318)
}

pub fn scrim() -> Hsla {
    gpui::hsla(30. / 360., 0.08, 0.10, 0.38)
}

pub fn tint(hex: u32) -> Rgba {
    rgb(hex)
}
