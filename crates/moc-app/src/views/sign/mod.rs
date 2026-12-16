//! Trang "Ký tài liệu".

mod doc_list;
mod dropzone;
mod panel;
mod preview;

use crate::state::MocApp;
use gpui::{AnyElement, Context, ExternalPaths, IntoElement, Window, div, prelude::*};

const LIST_W: f32 = 272.;

const PANEL_W: f32 = 324.;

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
        root.child(self.render_doc_list(cx))
            .child(self.render_preview(window, cx))
            .child(self.render_panel(cx))
            .into_any_element()
    }
}
