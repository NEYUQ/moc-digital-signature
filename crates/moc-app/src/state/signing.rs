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
        if self.update_blocks_signing() {
            self.modal = Some(Modal::UpdateRequired);
            cx.notify();
            return;
        }
        if self.scanning {
            self.toast(
                ToastKind::Error,
                "Đang kiểm tra chứng thư",
                Some("Vui lòng đợi kiểm tra xong rồi ký lại.".into()),
                None,
                cx,
            );
            return;
        }
        let Some(identity) = self.current_identity().cloned() else {
            // Chưa có chứng thư: dò lại (có thể vừa cắm token) và mở hộp chọn.
            self.rescan(cx);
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
        self.remember_reason();
        // PDF còn khoá (chưa nhập / sai mật khẩu, hoặc cần mật khẩu chủ sở hữu):
        // hỏi trước, đừng để cả lô dừng giữa chừng.
        if let Some(idx) = self.docs.iter().position(|d| !matches!(d.status, DocStatus::Done(_)) && d.lock.is_some()) {
            self.select_doc(idx, cx);
            self.unlock_doc(idx, window, cx);
            return;
        }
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
            SecretPurpose::PdfPassword(path) => self.set_doc_password(path, secret, cx),
            SecretPurpose::VerifyPassword(path) => self.set_verify_password(path, secret, cx),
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
        self.sync_stamp_assets();
        let appearance = self.stamp_appearance();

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
            let mut ltv_incomplete = 0usize;

            for (n, idx) in targets.iter().copied().enumerate() {
                let Ok(Some((path, page_count, password))) = this.update(cx, |this, cx| {
                    let d = this.docs.get_mut(idx)?;
                    d.status = DocStatus::Signing;
                    this.sign_progress.0 = n;
                    cx.notify();
                    Some((d.path.clone(), d.page_count(), d.password.clone()))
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
                    appearance: appearance.clone(),
                    time: chrono::Local::now(),
                    tsa_url: settings.tsa_for(&identity.cert),
                    format: settings.pdf_format,
                    ltv: settings.ltv,
                    password,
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
                        if out.ltv.as_ref().is_some_and(|l| !l.complete()) {
                            ltv_incomplete += 1;
                        }
                        let entry = HistoryEntry {
                            time: chrono::Local::now(),
                            input: PathBuf::new(),
                            output: out.output.clone(),
                            signer: identity.cert.subject_cn.clone(),
                            vendor: identity.cert.vendor,
                            source: identity.source.kind_label().into(),
                            timestamp: out.timestamp,
                            ltv: out.ltv.as_ref().map(|l| l.complete()),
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
                // Không tự dò lại sau lỗi: chỉ nhắc người dùng kiểm tra token rồi bấm Làm mới.
                let retry_scan = this.rescan_pending;
                if !done.is_empty() {
                    config::append_history(&done);
                    this.history = config::load_history();
                }
                if let Some(e) = auth_error {
                    let body = if is_pin_problem(&e) { e } else { format!("{e}\n{}", identities::CHECK_TOKEN_HINT) };
                    this.toast(ToastKind::Error, "Chưa ký được", Some(body.into()), None, cx);
                } else if failed == 0 {
                    let reveal = done.last().map(|e| e.output.clone());
                    let title = if done.len() == 1 {
                        "Đã ký 1 tài liệu".to_string()
                    } else {
                        format!("Đã ký {} tài liệu", done.len())
                    };
                    let mut body = format!("Người ký: {}", identity.cert.subject_cn);
                    if settings.ltv && ltv_incomplete > 0 {
                        body.push_str(&format!(
                            "\nB-LT: {ltv_incomplete} tệp thiếu dữ liệu thu hồi (máy chủ OCSP/CRL của CA không trả lời) — chữ ký vẫn hợp lệ."
                        ));
                    } else if settings.ltv {
                        body.push_str("\nĐã nhúng dữ liệu kiểm tra dài hạn (B-LT).");
                    }
                    this.toast(ToastKind::Ok, title, Some(body.into()), reveal, cx);
                } else {
                    this.toast(
                        ToastKind::Error,
                        format!("{} tệp ký lỗi, {} tệp thành công", failed, done.len()),
                        Some(
                            format!(
                                "Xem chi tiết lỗi trong danh sách tài liệu. Nếu lỗi do token: {}",
                                identities::CHECK_TOKEN_HINT
                            )
                            .into(),
                        ),
                        None,
                        cx,
                    );
                }
                if retry_scan {
                    this.rescan(cx);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

/// Lỗi do PIN (sai, bị khoá, người dùng huỷ) — khi đó không cần nhắc kiểm tra USB.
fn is_pin_problem(e: &str) -> bool {
    let e = e.to_lowercase();
    ["pin không đúng", "bị khoá", "bị khóa", "đã huỷ", "đã hủy", "huỷ bỏ", "cancel"].iter().any(|k| e.contains(k))
}
