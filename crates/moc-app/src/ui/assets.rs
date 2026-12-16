//! Biểu tượng SVG nhúng sẵn trong tệp chạy.

use gpui::{AssetSource, Hsla, SharedString, Svg, prelude::*, px, svg};
use std::borrow::Cow;

/// Nhúng các tệp `assets/icons/*.svg` vào tệp chạy.
macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        const ICON_LIST: &[&str] = &[$(concat!("icons/", $name, ".svg")),*];

        fn icon_bytes(path: &str) -> Option<&'static [u8]> {
            match path {
                $(concat!("icons/", $name, ".svg") => {
                    Some(include_bytes!(concat!("../../assets/icons/", $name, ".svg")))
                })*
                _ => None,
            }
        }
    };
}

/// Nguồn tài nguyên của ứng dụng (chỉ gồm biểu tượng).
pub struct Assets;

icons!(
    "file",
    "pen",
    "cert",
    "clock",
    "sliders",
    "plus",
    "x",
    "check",
    "folder",
    "usb",
    "refresh",
    "chevron-left",
    "chevron-right",
    "chevron-down",
    "upload",
    "key",
    "alert",
    "lock",
    "external",
    "trash",
    "stamp",
    "eye-off",
    "win-min",
    "win-max",
    "win-restore",
    "win-close",
    "book",
    "shield",
    "terminal",
    "minus",
    "fit",
);

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        Ok(icon_bytes(path).map(Cow::Borrowed))
    }
    fn list(&self, path: &str) -> anyhow::Result<Vec<SharedString>> {
        Ok(ICON_LIST.iter().filter(|p| p.starts_with(path)).map(|p| SharedString::from(*p)).collect())
    }
}

pub fn icon(name: &'static str, size: f32, color: impl Into<Hsla>) -> Svg {
    svg().path(SharedString::from(format!("icons/{name}.svg"))).size(px(size)).flex_none().text_color(color.into())
}
