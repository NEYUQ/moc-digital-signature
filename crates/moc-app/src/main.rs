//! Mộc — ứng dụng ký số tài liệu cho Windows, viết bằng Rust + GPUI.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod state;
mod store;
mod theme;
mod ui;
mod views;

use gpui::{App, Bounds, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
use gpui_platform::application;

fn main() {
    // Tiến trình con chỉ để vẽ trang PDF (xem moc_core::pdf::preview).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = moc_core::pdf::preview::run_worker(&args) {
        std::process::exit(code);
    }

    application().with_assets(ui::Assets).with_quit_mode(QuitMode::LastWindowClosed).run(|cx: &mut App| {
        ui::bind_keys(cx);
        let bounds = Bounds::centered(None, size(px(1320.), px(820.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Mộc — Ký số tài liệu".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                window_min_size: Some(size(px(1100.), px(680.))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| state::MocApp::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
