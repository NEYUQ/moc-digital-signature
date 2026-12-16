//! Cập nhật qua Microsoft Store (`Windows.Services.Store`).
//!
//! Mộc chỉ phát hành trên Store nên mọi bản cập nhật đi qua Store; app không tự
//! tải bộ cài. Bản nào bắt buộc do nhà phát hành đánh dấu trong Partner Center
//! ("Make this update mandatory") — Store trả về qua `StorePackageUpdate::Mandatory`.
//!
//! Chỉ chạy được khi app cài từ gói MSIX (có danh tính gói). Chạy bằng
//! `cargo run` thì `is_packaged()` = false và không kiểm tra gì.
//!
//! Thử giao diện khi không có Store: đặt biến môi trường
//! `MOC_FAKE_UPDATE=mandatory` hoặc `optional`.

use anyhow::{Context as _, Result, anyhow};

/// Kết quả kiểm tra: có bản mới không, có bản bắt buộc không.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub count: usize,
    pub mandatory: bool,
}

/// Kết quả cài đặt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Installed {
    /// Đã cài xong (Windows thường đóng app ngay sau đó để thay tệp).
    Completed,
    /// Người dùng huỷ trong hộp thoại của Store.
    Canceled,
    /// Store báo lỗi (thông điệp tiếng Việt).
    Failed(String),
}

/// Đang giả lập bằng `MOC_FAKE_UPDATE` (không ghi gì xuống cài đặt).
pub fn is_fake() -> bool {
    fake().is_some()
}

fn fake() -> Option<Pending> {
    match std::env::var("MOC_FAKE_UPDATE").ok()?.as_str() {
        "mandatory" => Some(Pending { count: 1, mandatory: true }),
        "optional" => Some(Pending { count: 1, mandatory: false }),
        _ => None,
    }
}

/// App đang chạy từ gói MSIX (cài qua Store hoặc sideload)?
#[cfg(windows)]
pub fn is_packaged() -> bool {
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;
    let mut len = 0u32;
    // Không có gói → APPMODEL_ERROR_NO_PACKAGE; có gói → báo thiếu bộ đệm.
    unsafe { GetCurrentPackageFullName(&mut len, None) == ERROR_INSUFFICIENT_BUFFER }
}

#[cfg(not(windows))]
pub fn is_packaged() -> bool {
    false
}

/// Có nên kiểm tra cập nhật không (có gói, hoặc đang giả lập).
pub fn enabled() -> bool {
    fake().is_some() || is_packaged()
}

/// Hỏi Store các bản cập nhật đang chờ. Gọi chặn — chạy ở luồng nền.
pub fn check() -> Result<Pending> {
    if let Some(p) = fake() {
        return Ok(p);
    }
    imp::check()
}

/// Mở hộp thoại tải và cài của Store, gắn với cửa sổ `hwnd`. Gọi chặn.
pub fn install(hwnd: isize) -> Result<Installed> {
    if fake().is_some() {
        std::thread::sleep(std::time::Duration::from_secs(2));
        return Ok(Installed::Failed("Đang giả lập (MOC_FAKE_UPDATE) — không có gì để cài.".into()));
    }
    imp::install(hwnd)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows::Services::Store::{StoreContext, StorePackageUpdate, StorePackageUpdateState};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
    use windows::Win32::UI::Shell::IInitializeWithWindow;
    use windows::core::Interface;
    use windows_collections::IVectorView;

    fn updates(ctx: &StoreContext) -> Result<IVectorView<StorePackageUpdate>> {
        ctx.GetAppAndOptionalStorePackageUpdatesAsync()
            .and_then(|op| op.join())
            .map_err(|e| anyhow!("Không hỏi được Microsoft Store: {}", e.message()))
    }

    fn context() -> Result<StoreContext> {
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
        StoreContext::GetDefault().context("Không mở được Microsoft Store")
    }

    pub fn check() -> Result<Pending> {
        let ctx = context()?;
        let list = updates(&ctx)?;
        let mut p = Pending { count: 0, mandatory: false };
        for u in list {
            p.count += 1;
            p.mandatory |= u.Mandatory().unwrap_or(false);
        }
        Ok(p)
    }

    pub fn install(hwnd: isize) -> Result<Installed> {
        let ctx = context()?;
        // App desktop phải gắn StoreContext với cửa sổ thì hộp thoại của Store mới hiện.
        let init: IInitializeWithWindow = ctx.cast().context("StoreContext không nhận cửa sổ")?;
        unsafe { init.Initialize(HWND(hwnd as *mut _)) }.context("Không gắn được cửa sổ cho Store")?;
        let list = updates(&ctx)?;
        if list.Size().unwrap_or(0) == 0 {
            return Ok(Installed::Completed);
        }
        let res = ctx
            .RequestDownloadAndInstallStorePackageUpdatesAsync(&list)
            .and_then(|op| op.join())
            .map_err(|e| anyhow!("Microsoft Store không cài được: {}", e.message()))?;
        let state = res.OverallState().unwrap_or(StorePackageUpdateState::OtherError);
        Ok(match state {
            StorePackageUpdateState::Completed => Installed::Completed,
            StorePackageUpdateState::Canceled => Installed::Canceled,
            StorePackageUpdateState::ErrorLowBattery => Installed::Failed("Pin yếu — cắm sạc rồi thử lại.".into()),
            StorePackageUpdateState::ErrorWiFiRecommended | StorePackageUpdateState::ErrorWiFiRequired => {
                Installed::Failed("Store yêu cầu kết nối Wi-Fi (mạng đang tính phí theo dung lượng).".into())
            }
            _ => Installed::Failed("Microsoft Store báo lỗi khi tải hoặc cài.".into()),
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn check() -> Result<Pending> {
        Err(anyhow!("Chỉ hỗ trợ Windows"))
    }
    pub fn install(_: isize) -> Result<Installed> {
        Err(anyhow!("Chỉ hỗ trợ Windows"))
    }
}
