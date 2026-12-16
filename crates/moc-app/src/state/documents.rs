//! Danh sách tài liệu cần ký và bản xem trước trang.

use super::*;
use gpui::{Context, Image, ImageFormat, PathPromptOptions, SharedString, Window};
use moc_core::PasswordError;
use std::path::PathBuf;
use std::sync::Arc;

impl MocApp {
    pub fn pick_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some("Chọn tài liệu cần ký".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            this.update(cx, |this, cx| this.add_files(paths, cx)).ok();
        })
        .detach();
    }

    pub fn add_files(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let mut first_new = None;
        for path in paths {
            if path.is_dir() || self.docs.iter().any(|d| d.path == path) {
                continue;
            }
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let is_pdf = moc_core::is_pdf(&path);
            let name: SharedString =
                path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default().into();
            self.docs.push(Doc {
                path: path.clone(),
                name,
                size,
                is_pdf,
                info: None,
                error: None,
                status: DocStatus::Pending,
                view_page: 0,
                password: None,
                lock: None,
            });
            let idx = self.docs.len() - 1;
            first_new.get_or_insert(idx);
            if is_pdf {
                self.inspect(path, cx);
            }
        }
        if let Some(i) = first_new {
            self.select_doc(i, cx);
        }
        cx.notify();
    }

    pub(crate) fn inspect(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let password = self.docs.iter().find(|d| d.path == path).and_then(|d| d.password.clone());
        cx.spawn(async move |this, cx| {
            let p = path.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    std::fs::read(&p)
                        .map_err(anyhow::Error::from)
                        .and_then(|b| moc_core::pdf::inspect_with_password(&b, password.as_deref()))
                })
                .await;
            this.update(cx, |this, cx| {
                let Some(doc) = this.docs.iter_mut().find(|d| d.path == path) else { return };
                doc.lock = None;
                doc.error = None;
                match res {
                    Ok(info) => {
                        if this.stamp_page == StampPage::Last {
                            doc.view_page = info.pages.len().saturating_sub(1);
                        }
                        if info.restricted {
                            doc.lock = Some(PasswordError::Restricted);
                        }
                        doc.info = Some(info);
                    }
                    Err(e) => match e.downcast_ref::<PasswordError>() {
                        Some(kind) => {
                            doc.info = None;
                            doc.lock = Some(*kind);
                        }
                        None => doc.error = Some(format!("{e:#}")),
                    },
                }
                this.clamp_stamp();
                this.ensure_preview(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn select_doc(&mut self, idx: usize, cx: &mut Context<Self>) {
        if self.selected_doc != Some(idx) {
            self.scroll_preview_top();
        }
        self.selected_doc = Some(idx);
        self.clamp_stamp();
        self.ensure_preview(cx);
        cx.notify();
    }

    pub fn remove_doc(&mut self, idx: usize, cx: &mut Context<Self>) {
        if self.signing || idx >= self.docs.len() {
            return;
        }
        self.docs.remove(idx);
        self.selected_doc = match self.selected_doc {
            _ if self.docs.is_empty() => None,
            Some(s) if s > idx => Some(s - 1),
            Some(s) => Some(s.min(self.docs.len() - 1)),
            None => None,
        };
        self.ensure_preview(cx);
        cx.notify();
    }

    pub fn clear_docs(&mut self, cx: &mut Context<Self>) {
        if self.signing {
            return;
        }
        self.docs.clear();
        self.selected_doc = None;
        cx.notify();
    }

    /// Hỏi mật khẩu cho tài liệu thứ `idx`.
    pub fn unlock_doc(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(d) = self.docs.get(idx) else { return };
        let error = match d.lock {
            Some(PasswordError::Incorrect) => Some("Mật khẩu không đúng, hãy thử lại.".to_string()),
            Some(PasswordError::Restricted) => {
                Some("Chủ sở hữu tệp cấm thêm chữ ký. Nhập mật khẩu chủ sở hữu (owner) để ký.".to_string())
            }
            _ => None,
        };
        let path = d.path.clone();
        self.open_secret(SecretPurpose::PdfPassword(path), error, window, cx);
    }

    /// Nhận mật khẩu PDF người dùng vừa nhập rồi đọc lại tệp.
    pub(crate) fn set_doc_password(&mut self, path: PathBuf, password: String, cx: &mut Context<Self>) {
        if let Some(d) = self.docs.iter_mut().find(|d| d.path == path) {
            d.password = Some(password);
            d.error = None;
        }
        self.previews.retain(|(p, _), _| *p != path);
        self.inspect(path, cx);
    }

    pub fn current_doc(&self) -> Option<&Doc> {
        self.docs.get(self.selected_doc?)
    }

    pub fn set_view_page(&mut self, page: usize, cx: &mut Context<Self>) {
        if let Some(i) = self.selected_doc
            && let Some(d) = self.docs.get_mut(i)
        {
            let page = page.min(d.page_count().saturating_sub(1));
            if d.view_page != page {
                d.view_page = page;
                let off = self.preview_scroll.offset();
                self.preview_scroll.set_offset(gpui::point(off.x, gpui::px(0.)));
            }
        }
        self.clamp_stamp();
        self.ensure_preview(cx);
        cx.notify();
    }

    pub fn ensure_preview(&mut self, cx: &mut Context<Self>) {
        let Some(doc) = self.current_doc() else { return };
        if !doc.is_pdf || doc.info.is_none() {
            return;
        }
        let key = (doc.path.clone(), doc.view_page);
        let width = self.preview_px;
        let sharp_enough = self.previews.get(&key).is_some_and(|p| p.width_px >= width);
        if sharp_enough || self.preview_loading.contains(&key) {
            return;
        }
        let password = doc.password.clone();
        self.preview_loading.insert(key.clone());
        cx.spawn(async move |this, cx| {
            let (path, page) = key.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    // Vẽ ở tiến trình con: Windows.Data.Pdf không được nạp vào tiến trình GPUI.
                    let exe = std::env::current_exe()?;
                    moc_core::pdf::preview::render_page_isolated(&exe, &path, page as u32, width, password.as_deref())
                })
                .await;
            this.update(cx, |this, cx| {
                this.preview_loading.remove(&key);
                match res {
                    Ok(r) => {
                        let image = Arc::new(Image::from_bytes(ImageFormat::Png, r.png));
                        this.previews.insert(key, PreviewImage { image, width_px: width });
                        // Trong lúc dựng, người dùng có thể đã phóng to thêm.
                        this.ensure_preview(cx);
                    }
                    Err(_) if this.previews.contains_key(&key) => {
                        // Ảnh cũ vẫn dùng được; chỉ bản nét hơn không dựng được.
                    }
                    Err(e) => {
                        if let Some(d) = this.docs.iter_mut().find(|d| d.path == key.0) {
                            d.error = Some(format!("Không xem trước được: {e:#}"));
                        }
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}
