//! Trang "Ký tài liệu".

mod doc_list;
mod dropzone;
mod panel;
mod preview;
mod stamp_view;

use crate::state::MocApp;
use gpui::{AnyElement, Context, ExternalPaths, IntoElement, Window, div, prelude::*};

impl MocApp {
    pub fn render_sign(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let root = div()
            .id("sign-page")
            .size_full()
            .flex()
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| this.add_files(paths.paths().to_vec(), cx)));
        if self.docs.is_empty() {
            return root.child(self.render_dropzone(cx)).into_any_element();
        }
        let layout = crate::views::Layout::of(window);
        root.child(self.render_doc_list(layout.list_w, cx))
            .child(self.render_preview(layout, window, cx))
            .child(self.render_panel(layout.panel_w, cx))
            .into_any_element()
    }
}
