//! Luồng ký: hỏi PIN/mật khẩu, ký lần lượt từng tệp, ghi lịch sử.

use super::*;
use gpui::{Context, Focusable, Window};
use moc_core::config::{self};
use moc_core::{HistoryEntry, Identity, PdfSignOptions, RawSigner, StampPlacement};
use std::path::PathBuf;

impl MocApp {
    pub fn pending_count(&self) -> usize {
        self.docs.iter().filter(|d| !matches!(d.status, DocStatus::Done(_))).count()
    }

    pub fn start_sign(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.signing || self.pending_count() == 0 {
            return;
        }
        let Some(identity) = self.current_identity().cloned() else {
            self.modal = Some(Modal::PickCert);
            cx.notify();
            return;
        };
        if !identity.cert.is_valid_now() {
            self.toast(
                ToastKind::Error,
                "Chứng thư đã hết hạn hoặc chưa có hiệu lực",
                Some("Hãy chọn chứng thư khác hoặc gia hạn với nhà cung cấp.".into()),
                None,
                cx,
            );
            return;
        }
        self.sync_settings(cx);
        if identity.source.secret_prompt().is_some() {
            self.open_secret(SecretPurpose::Sign, None, window, cx);
        } else {
            self.run_sign(identity, None, cx);
        }
    }

    pub fn open_secret(
        &mut self,
        purpose: SecretPurpose,
        error: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.secret.update(cx, |s, cx| s.set_text("", cx));
        self.modal = Some(Modal::Secret { purpose, error });
        let fh = self.secret.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub fn submit_secret(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(Modal::Secret { purpose, .. }) = self.modal.take() else { return };
        let secret = self.secret.read(cx).text();
        self.secret.update(cx, |s, cx| s.set_text("", cx));
        match purpose {
            SecretPurpose::Sign => {
                if let Some(identity) = self.current_identity().cloned() {
                    self.run_sign(identity, Some(secret), cx);
                }
            }
            SecretPurpose::AddPfx(path) => self.finish_add_pfx(path, secret, window, cx),
        }
        cx.notify();
    }

    pub fn close_modal(&mut self, cx: &mut Context<Self>) {
        self.modal = None;
        self.secret.update(cx, |s, cx| s.set_text("", cx));
        cx.notify();
    }

    pub(crate) fn run_sign(&mut self, identity: Identity, secret: Option<String>, cx: &mut Context<Self>) {
        let targets: Vec<usize> = self
            .docs
            .iter()
            .enumerate()
            .filter(|(_, d)| !matches!(d.status, DocStatus::Done(_)))
            .map(|(i, _)| i)
            .collect();
        self.signing = true;
        self.sign_progress = (0, targets.len());
        cx.notify();

        let settings = self.settings.clone();
        let stamp = self.visible_stamp;
        let (sw, sh) = self.stamp_frac();
        let pos = self.stamp_pos;
        let stamp_page = self.stamp_page;

        cx.spawn(async move |this, cx| {
            // Tải CA trung gian/gốc còn thiếu (vd. gốc VGCA) để chữ ký mang đủ chuỗi.
            let identity = cx
                .background_executor()
                .spawn(async move {
                    let mut id = identity;
                    let _ = id.complete_chain();
                    id
                })
                .await;
            let mut session: Option<Box<dyn RawSigner>> = None;
            let mut done = Vec::new();
            let mut failed = 0usize;
            let mut auth_error: Option<String> = None;

            for (n, idx) in targets.iter().copied().enumerate() {
                let Ok(Some((path, page_count))) = this.update(cx, |this, cx| {
                    let d = this.docs.get_mut(idx)?;
                    d.status = DocStatus::Signing;
                    this.sign_progress.0 = n;
                    cx.notify();
                    Some((d.path.clone(), d.page_count()))
                }) else {
                    continue;
                };

                let opts = PdfSignOptions {
                    reason: settings.reason.clone(),
                    location: settings.location.clone(),
                    contact: settings.contact.clone(),
                    stamp: stamp.then(|| StampPlacement {
                        page: stamp_page.resolve(page_count),
                        x: pos.0,
                        y: pos.1,
                        w: sw,
                        h: sh,
                    }),
                    time: chrono::Local::now(),
                    tsa_url: settings.tsa().map(str::to_owned),
                    format: settings.pdf_format,
                };
                let id = identity.clone();
                let st = settings.clone();
                let sec = secret.clone();
                let sess = session.take();
                let (sess, result) = cx
                    .background_executor()
                    .spawn(async move {
                        let mut s = match sess {
                            Some(s) => s,
                            None => match moc_core::keystore::open(&id, sec.as_deref()) {
                                Ok(s) => s,
                                Err(e) => return (None, Err((true, format!("{e:#}")))),
                            },
                        };
                        let r = moc_core::sign_file(&path, &id, s.as_mut(), &opts, &st)
                            .map_err(|e| (false, format!("{e:#}")));
                        (Some(s), r)
                    })
                    .await;
                session = sess;

                match result {
                    Err((true, e)) => {
                        // Không mở được phiên ký (sai PIN, rút token…) → dừng cả lô.
                        auth_error = Some(e);
                        this.update(cx, |this, cx| {
                            if let Some(d) = this.docs.get_mut(idx) {
                                d.status = DocStatus::Pending;
                            }
                            cx.notify();
                        })
                        .ok();
                        break;
                    }
                    Err((false, e)) => {
                        failed += 1;
                        this.update(cx, |this, cx| {
                            if let Some(d) = this.docs.get_mut(idx) {
                                d.status = DocStatus::Failed(e);
                            }
                            cx.notify();
                        })
                        .ok();
                    }
                    Ok(out) => {
                        let entry = HistoryEntry {
                            time: chrono::Local::now(),
                            input: PathBuf::new(),
                            output: out.output.clone(),
                            signer: identity.cert.subject_cn.clone(),
                            vendor: identity.cert.vendor,
                            source: identity.source.kind_label().into(),
                            timestamp: out.timestamp,
                        };
                        this.update(cx, |this, cx| {
                            if let Some(d) = this.docs.get_mut(idx) {
                                let mut e = entry.clone();
                                e.input = d.path.clone();
                                done.push(e);
                                d.status = DocStatus::Done(out.output);
                            }
                            cx.notify();
                        })
                        .ok();
                    }
                }
            }
            drop(session);

            this.update(cx, |this, cx| {
                this.signing = false;
                if !done.is_empty() {
                    config::append_history(&done);
                    this.history = config::load_history();
                }
                if let Some(e) = auth_error {
                    let needs_secret = identity.source.secret_prompt().is_some();
                    this.toast(ToastKind::Error, "Chưa ký được", Some(e.into()), None, cx);
                    let _ = needs_secret;
                } else if failed == 0 {
                    let reveal = done.last().map(|e| e.output.clone());
                    let title = if done.len() == 1 {
                        "Đã ký 1 tài liệu".to_string()
                    } else {
                        format!("Đã ký {} tài liệu", done.len())
                    };
                    this.toast(
                        ToastKind::Ok,
                        title,
                        Some(format!("Người ký: {}", identity.cert.subject_cn).into()),
                        reveal,
                        cx,
                    );
                } else {
                    this.toast(
                        ToastKind::Error,
                        format!("{} tệp ký lỗi, {} tệp thành công", failed, done.len()),
                        Some("Xem chi tiết lỗi trong danh sách tài liệu.".into()),
                        None,
                        cx,
                    );
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}
