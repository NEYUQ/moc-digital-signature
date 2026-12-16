//! Chứng thư: dò, chọn, thêm/bớt PFX và thư viện PKCS#11.

use super::*;
use gpui::{Context, PathPromptOptions, Window};
use moc_core::Identity;
use moc_core::config::PfxEntry;
use std::path::{Path, PathBuf};
use std::time::Duration;

const RESCAN_INTERVAL: Duration = Duration::from_secs(10);

impl MocApp {
    pub(crate) fn start_identity_checks(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(RESCAN_INTERVAL).await;
                if this
                    .update(cx, |this, cx| {
                        if !this.scanning && !this.signing && !matches!(this.modal, Some(Modal::Secret { .. })) {
                            this.rescan(cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    pub fn rescan(&mut self, cx: &mut Context<Self>) {
        if self.scanning || self.signing {
            self.rescan_pending = true;
            return;
        }
        self.rescan_pending = false;
        self.scanning = true;
        cx.notify();
        let settings = self.settings.clone();
        cx.spawn(async move |this, cx| {
            let (disc, libs) = cx
                .background_executor()
                .spawn(async move {
                    let libs = moc_core::keystore::pkcs11::discover_libraries();
                    (moc_core::keystore::discover(&settings), libs)
                })
                .await;
            this.update(cx, |this, cx| {
                this.scanning = false;
                this.identities = disc.identities;
                this.warnings = disc.warnings;
                this.detected_libs = libs;
                let still_there =
                    this.selected_identity.as_ref().is_some_and(|id| this.identities.iter().any(|i| &i.id() == id));
                if !still_there {
                    this.selected_identity = this
                        .identities
                        .iter()
                        .find(|i| i.cert.is_valid_now())
                        .or(this.identities.first())
                        .map(|i| i.id());
                }
                if this.rescan_pending {
                    this.rescan(cx);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn current_identity(&self) -> Option<&Identity> {
        let id = self.selected_identity.as_ref()?;
        self.identities.iter().find(|i| &i.id() == id)
    }

    pub fn select_identity(&mut self, id: String, cx: &mut Context<Self>) {
        self.selected_identity = Some(id.clone());
        self.settings.last_identity = Some(id);
        self.settings.save();
        self.modal = None;
        cx.notify();
    }

    pub fn add_pfx(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Chọn tệp PFX".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            this.update_in(cx, |this, window, cx| {
                this.open_secret(SecretPurpose::AddPfx(path), None, window, cx);
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn finish_add_pfx(
        &mut self,
        path: PathBuf,
        password: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            let p = path.clone();
            let res =
                cx.background_executor().spawn(async move { moc_core::keystore::pfx::load_pfx(&p, &password) }).await;
            this.update_in(cx, |this, window, cx| match res {
                Ok(id) => {
                    this.settings.pfx_files.retain(|e| e.path != path);
                    this.settings.pfx_files.push(PfxEntry::from_identity(&id, path.clone()));
                    this.settings.save();
                    this.selected_identity = Some(id.id());
                    this.toast(ToastKind::Ok, "Đã thêm chứng thư", Some(id.cert.subject_cn.clone().into()), None, cx);
                    this.rescan(cx);
                }
                Err(e) => {
                    this.open_secret(SecretPurpose::AddPfx(path), Some(format!("{e:#}")), window, cx);
                }
            })
            .ok();
        })
        .detach();
    }

    pub fn remove_pfx(&mut self, path: &Path, cx: &mut Context<Self>) {
        self.settings.pfx_files.retain(|e| e.path != path);
        self.settings.save();
        self.rescan(cx);
    }

    pub fn add_pkcs11_library(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Chọn thư viện PKCS#11 (.dll)".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            this.update(cx, |this, cx| {
                if !moc_core::keystore::pkcs11::is_pkcs11_module(&path) {
                    this.toast(
                        ToastKind::Error,
                        "Không phải thư viện PKCS#11",
                        Some("Tệp không có hàm C_GetFunctionList. Hãy chọn đúng .dll của hãng token.".into()),
                        None,
                        cx,
                    );
                    return;
                }
                if !this.settings.pkcs11_libraries.contains(&path) {
                    this.settings.pkcs11_libraries.push(path);
                    this.settings.save();
                }
                this.rescan(cx);
            })
            .ok();
        })
        .detach();
    }

    pub fn remove_pkcs11_library(&mut self, path: &Path, cx: &mut Context<Self>) {
        self.settings.pkcs11_libraries.retain(|p| p != path);
        self.settings.save();
        self.rescan(cx);
    }

    /// Chọn đường ký (kho Windows / PKCS#11) cho một chứng thư và ghi nhớ.
    pub fn set_source(&mut self, thumbprint: &str, kind: moc_core::SourceKind, cx: &mut Context<Self>) {
        if let Some(id) = self.identities.iter_mut().find(|i| i.cert.thumbprint == thumbprint)
            && id.use_source(kind)
        {
            self.settings.preferred_source.insert(thumbprint.to_string(), kind);
            self.settings.save();
        }
        cx.notify();
    }
}
