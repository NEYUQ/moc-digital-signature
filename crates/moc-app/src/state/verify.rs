//! Trang "Kiểm tra chữ ký": danh sách tệp, chạy kiểm ở luồng nền.

use super::*;
use gpui::{Context, PathPromptOptions, SharedString, Window};
use moc_core::PasswordError;
use moc_core::verify::{VerifyOptions, verify_path};
use std::path::PathBuf;
use std::sync::Arc;

/// Tệp kiểm được: PDF hoặc chữ ký CMS.
pub fn verifiable(path: &Path) -> bool {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "pdf" | "p7s" | "p7m" | "sig")
}

impl MocApp {
    pub fn pick_verify_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Chọn tệp PDF đã ký hoặc chữ ký .p7s".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            this.update(cx, |this, cx| this.add_verify_files(paths, cx)).ok();
        })
        .detach();
    }

    /// Thêm tệp vào danh sách kiểm (tệp đã có thì kiểm lại) và chuyển sang trang Kiểm tra.
    pub fn add_verify_files(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let mut skipped = Vec::new();
        for path in paths {
            if path.is_dir() {
                continue;
            }
            // Thả tệp gốc của chữ ký rời: kiểm chữ ký `.p7s` nằm cạnh nó.
            let sidecar = PathBuf::from(format!("{}.p7s", path.display()));
            let path = if !verifiable(&path) && sidecar.is_file() { sidecar } else { path };
            if !verifiable(&path) {
                skipped.push(path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
                continue;
            }
            for item in &mut self.verify_items {
                item.expanded = false;
            }
            match self.verify_items.iter().position(|i| i.path == path) {
                Some(i) => {
                    let item = self.verify_items.remove(i);
                    self.verify_items.insert(0, item);
                }
                None => {
                    let name: SharedString =
                        path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().into();
                    self.verify_items.insert(
                        0,
                        VerifyItem { path, name, status: VerifyStatus::Checking, expanded: true, password: None },
                    );
                }
            }
            self.verify_items[0].expanded = true;
            self.run_verify(0, cx);
        }
        if !skipped.is_empty() {
            self.toast(
                ToastKind::Error,
                "Có tệp không kiểm được",
                Some(
                    format!("{} — Mộc kiểm tệp PDF đã ký và chữ ký rời .p7s (đặt cạnh tệp gốc).", skipped.join(", "))
                        .into(),
                ),
                None,
                cx,
            );
        }
        self.page = Page::Verify;
        cx.notify();
    }

    /// Kiểm (lại) tệp thứ `idx`.
    pub fn run_verify(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(item) = self.verify_items.get_mut(idx) else { return };
        item.status = VerifyStatus::Checking;
        let path = item.path.clone();
        let opts = VerifyOptions {
            online: self.settings.verify_online,
            extra_roots: Vec::new(),
            password: item.password.clone(),
        };
        cx.spawn(async move |this, cx| {
            let p = path.clone();
            let res = cx.background_executor().spawn(async move { verify_path(&p, &opts) }).await;
            this.update(cx, |this, cx| {
                let Some(item) = this.verify_items.iter_mut().find(|i| i.path == path) else { return };
                item.status = match res {
                    Ok(r) => VerifyStatus::Done(Arc::new(r)),
                    Err(e) => match e.downcast_ref::<PasswordError>() {
                        Some(pe) => VerifyStatus::Locked(*pe),
                        None => VerifyStatus::Failed(format!("{e:#}")),
                    },
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub fn recheck_all(&mut self, cx: &mut Context<Self>) {
        for i in 0..self.verify_items.len() {
            if !matches!(self.verify_items[i].status, VerifyStatus::Locked(_)) {
                self.run_verify(i, cx);
            }
        }
    }

    pub fn toggle_verify_item(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(item) = self.verify_items.get_mut(idx) {
            item.expanded = !item.expanded;
        }
        cx.notify();
    }

    pub fn remove_verify_item(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < self.verify_items.len() {
            self.verify_items.remove(idx);
        }
        cx.notify();
    }

    pub fn clear_verify_items(&mut self, cx: &mut Context<Self>) {
        self.verify_items.clear();
        cx.notify();
    }

    pub fn set_verify_online(&mut self, on: bool, cx: &mut Context<Self>) {
        self.settings.verify_online = on;
        self.settings.save();
        self.recheck_all(cx);
    }

    /// Hỏi mật khẩu cho PDF thứ `idx` trong danh sách kiểm.
    pub fn unlock_verify_item(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.verify_items.get(idx) else { return };
        let error = matches!(item.status, VerifyStatus::Locked(PasswordError::Incorrect))
            .then(|| "Mật khẩu không đúng, hãy thử lại.".to_string());
        let path = item.path.clone();
        self.open_secret(SecretPurpose::VerifyPassword(path), error, window, cx);
    }

    pub(crate) fn set_verify_password(&mut self, path: PathBuf, password: String, cx: &mut Context<Self>) {
        if let Some(i) = self.verify_items.iter().position(|i| i.path == path) {
            self.verify_items[i].password = Some(password);
            self.run_verify(i, cx);
        }
    }
}
