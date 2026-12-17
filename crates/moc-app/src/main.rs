//! Mộc — ứng dụng ký số tài liệu cho Windows, viết bằng Rust + GPUI.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod state;
mod store;
mod theme;
mod ui;
mod views;

use gpui::{App, Bounds, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
use gpui_platform::application;

/// Cửa sổ nhỏ nhất (px logic) — bố cục co giãn theo `views::Layout`.
pub const MIN_WINDOW_W: f32 = 900.;

pub const MIN_WINDOW_H: f32 = 600.;

fn main() {
    // Tiến trình con chỉ để vẽ trang PDF (xem moc_core::pdf::preview).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = moc_core::pdf::preview::run_worker(&args) {
        std::process::exit(code);
    }
    // Tiến trình con giữ thư viện PKCS#11 của token (xem keystore::pkcs11_host).
    if let Some(code) = moc_core::keystore::pkcs11_host::run_host(&args) {
        std::process::exit(code);
    }
    moc_core::keystore::pkcs11_host::enable_isolation();

    application().with_assets(ui::Assets).with_quit_mode(QuitMode::LastWindowClosed).run(|cx: &mut App| {
        ui::bind_keys(cx);
        // Mở vừa màn hình: tối đa 1320×820, không vượt quá 92% vùng hiển thị.
        let (w, h) = cx
            .primary_display()
            .map(|d| {
                let s = d.bounds().size;
                (f32::from(s.width) * 0.92, f32::from(s.height) * 0.88)
            })
            .unwrap_or((1320., 820.));
        let (w, h) = (w.clamp(MIN_WINDOW_W, 1320.), h.clamp(MIN_WINDOW_H, 820.));
        let bounds = Bounds::centered(None, size(px(w), px(h)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Mộc — Ký số tài liệu".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                window_min_size: Some(size(px(MIN_WINDOW_W), px(MIN_WINDOW_H))),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| state::MocApp::new(window, cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
