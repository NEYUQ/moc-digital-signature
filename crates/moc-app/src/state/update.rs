//! Kiểm tra và cài bản cập nhật qua Microsoft Store.
//!
//! Bản bắt buộc: chặn ký tệp mới (vẫn xem lịch sử, chứng thư, cài đặt), không
//! cắt ngang lô đang ký. Cờ bắt buộc được nhớ trong cài đặt theo phiên bản app
//! để mất mạng cũng không né được.

use super::*;
use crate::store::{self, Installed};
use gpui::{Context, Window};
use std::time::Duration;

/// Hỏi lại Store mỗi 6 giờ khi app mở lâu.
const RECHECK: Duration = Duration::from_secs(6 * 60 * 60);

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpdateState {
    /// Chưa biết / không có bản mới.
    #[default]
    None,
    /// Có bản mới, không bắt buộc.
    Optional,
    /// Có bản bắt buộc: chặn ký.
    Mandatory,
}

impl MocApp {
    /// Trạng thái ban đầu từ cài đặt (chạy trước lần hỏi Store đầu tiên).
    pub(crate) fn initial_update_state(settings: &Settings) -> UpdateState {
        if store::enabled() && settings.update_required_for.as_deref() == Some(APP_VERSION) {
            UpdateState::Mandatory
        } else {
            UpdateState::None
        }
    }

    pub fn update_blocks_signing(&self) -> bool {
        self.update == UpdateState::Mandatory
    }

    /// Bắt đầu vòng kiểm tra định kỳ (gọi một lần khi mở app).
    pub(crate) fn start_update_checks(&mut self, cx: &mut Context<Self>) {
        if !store::enabled() {
            return;
        }
        cx.spawn(async move |this, cx| {
            loop {
                let res = cx.background_executor().spawn(async move { store::check() }).await;
                let alive = this.update(cx, |this, cx| this.apply_check(res, cx)).is_ok();
                if !alive {
                    break;
                }
                cx.background_executor().timer(RECHECK).await;
            }
        })
        .detach();
    }

    fn apply_check(&mut self, res: anyhow::Result<store::Pending>, cx: &mut Context<Self>) {
        let Ok(p) = res else {
            // Mất mạng / Store lỗi: giữ nguyên trạng thái (kể cả cờ bắt buộc đã nhớ).
            return;
        };
        // Giả lập (MOC_FAKE_UPDATE) không được ghi vào cài đặt thật.
        let persist = !store::is_fake();
        let remembered = self.settings.update_required_for.clone();
        if p.mandatory {
            self.update = UpdateState::Mandatory;
            if persist && remembered.as_deref() != Some(APP_VERSION) {
                self.settings.update_required_for = Some(APP_VERSION.into());
                self.settings.save();
            }
        } else {
            self.update = if p.count > 0 { UpdateState::Optional } else { UpdateState::None };
            if persist && remembered.is_some() {
                self.settings.update_required_for = None;
                self.settings.save();
            }
            if matches!(self.modal, Some(Modal::UpdateRequired)) {
                self.modal = None;
            }
        }
        cx.notify();
    }

    pub fn dismiss_update(&mut self, cx: &mut Context<Self>) {
        if self.update == UpdateState::Optional {
            self.update_dismissed = true;
            cx.notify();
        }
    }

    /// Mở hộp thoại tải và cài của Microsoft Store.
    pub fn install_update(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.update_installing {
            return;
        }
        if self.signing {
            self.toast(
                ToastKind::Error,
                "Đang ký — chờ xong lô này rồi cập nhật",
                Some("Cập nhật sẽ đóng Mộc để thay tệp.".into()),
                None,
                cx,
            );
            return;
        }
        let Some(hwnd) = hwnd(window) else {
            self.toast(ToastKind::Error, "Không mở được Microsoft Store", None, None, cx);
            return;
        };
        self.update_installing = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { store::install(hwnd) }).await;
            let _ = this.update(cx, |this, cx| {
                this.update_installing = false;
                match res {
                    Ok(Installed::Completed) => this.toast(
                        ToastKind::Ok,
                        "Đã cài bản cập nhật",
                        Some("Đóng và mở lại Mộc để dùng bản mới.".into()),
                        None,
                        cx,
                    ),
                    Ok(Installed::Canceled) => {}
                    Ok(Installed::Failed(msg)) => {
                        this.toast(ToastKind::Error, "Chưa cập nhật được", Some(msg.into()), None, cx)
                    }
                    Err(e) => this.toast(ToastKind::Error, "Chưa cập nhật được", Some(e.to_string().into()), None, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

/// HWND của cửa sổ GPUI — Store cần để gắn hộp thoại.
fn hwnd(window: &Window) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match HasWindowHandle::window_handle(window).ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}
