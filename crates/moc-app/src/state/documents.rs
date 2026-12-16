//! Danh sách tài liệu cần ký và bản xem trước trang.

use super::*;
use gpui::{Context, Image, ImageFormat, PathPromptOptions, SharedString, Window};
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
        cx.spawn(async move |this, cx| {
            let p = path.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| moc_core::pdf::inspect(&b))
                })
                .await;
            this.update(cx, |this, cx| {
                let Some(doc) = this.docs.iter_mut().find(|d| d.path == path) else { return };
                match res {
                    Ok(info) => {
                        if this.stamp_page == StampPage::Last {
                            doc.view_page = info.pages.len().saturating_sub(1);
                        }
                        doc.info = Some(info);
                    }
                    Err(e) => doc.error = Some(format!("{e:#}")),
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

    pub fn current_doc(&self) -> Option<&Doc> {
        self.docs.get(self.selected_doc?)
    }

    pub fn set_view_page(&mut self, page: usize, cx: &mut Context<Self>) {
        if let Some(i) = self.selected_doc
            && let Some(d) = self.docs.get_mut(i)
        {
            d.view_page = page.min(d.page_count().saturating_sub(1));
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
        if self.previews.contains_key(&key) || self.preview_loading.contains(&key) {
            return;
        }
        self.preview_loading.insert(key.clone());
        cx.spawn(async move |this, cx| {
            let (path, page) = key.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    // Vẽ ở tiến trình con: Windows.Data.Pdf không được nạp vào tiến trình GPUI.
                    let exe = std::env::current_exe()?;
                    moc_core::pdf::preview::render_page_isolated(&exe, &path, page as u32, 1100)
                })
                .await;
            this.update(cx, |this, cx| {
                this.preview_loading.remove(&key);
                match res {
                    Ok(r) => {
                        let image = Arc::new(Image::from_bytes(ImageFormat::Png, r.png));
                        this.previews.insert(key, PreviewImage { image });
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
