//! Thông báo nổi (toast).

use super::*;
use gpui::{Context, SharedString};
use std::path::PathBuf;
use std::time::Duration;

impl MocApp {
    pub fn toast(
        &mut self,
        kind: ToastKind,
        title: impl Into<SharedString>,
        body: Option<SharedString>,
        reveal: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        let id = self.next_toast;
        self.next_toast += 1;
        self.toasts.push(Toast { id, kind, title: title.into(), body, reveal });
        if self.toasts.len() > 3 {
            self.toasts.remove(0);
        }
        cx.notify();
        let secs = if kind == ToastKind::Error { 9 } else { 6 };
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(secs)).await;
            this.update(cx, |this, cx| {
                this.toasts.retain(|t| t.id != id);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn dismiss_toast(&mut self, id: u64, cx: &mut Context<Self>) {
        self.toasts.retain(|t| t.id != id);
        cx.notify();
    }
}
