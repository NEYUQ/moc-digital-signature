//! Chứng thư mềm dạng tệp .pfx/.p12, nạp qua CNG của Windows (khoá chỉ nằm
//! trong bộ nhớ, không ghi vào kho của người dùng).

use super::windows::{Ctx, Store, cert_der, chain_of, key_provider, sign_with_context};
use super::{Identity, KeySource, RawSigner};
use crate::x509::{CertInfo, KeyAlgorithm};
use anyhow::{Context, Result, anyhow, bail};
use std::path::Path;
use windows::Win32::Security::Cryptography::*;
use windows::core::HSTRING;

fn import_pfx(path: &Path, password: &str) -> Result<Store> {
    let bytes = std::fs::read(path).with_context(|| format!("không đọc được {}", path.display()))?;
    let blob = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 };
    let pw = HSTRING::from(password);
    let h =
        unsafe { PFXImportCertStore(&blob, &pw, CRYPT_KEY_FLAGS(PKCS12_NO_PERSIST_KEY.0 | PKCS12_ALWAYS_CNG_KSP.0)) }
            .map_err(|_| anyhow!("sai mật khẩu hoặc tệp PFX hỏng"))?;
    Ok(Store(h))
}

fn has_property(ctx: *const CERT_CONTEXT, prop: u32) -> bool {
    let mut size = 0u32;
    unsafe { CertGetCertificateContextProperty(ctx, prop, None, &mut size).is_ok() }
}

fn pfx_leaf(store: &Store) -> Result<Ctx> {
    let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
    loop {
        prev = unsafe { CertEnumCertificatesInStore(store.0, Some(prev)) };
        if prev.is_null() {
            bail!("tệp PFX không chứa khoá bí mật");
        }
        // PFX nhập kiểu "không lưu khoá" gắn khoá CNG trực tiếp vào chứng thư.
        if key_provider(prev).is_some()
            || has_property(prev, CERT_NCRYPT_KEY_HANDLE_PROP_ID)
            || has_property(prev, CERT_KEY_CONTEXT_PROP_ID)
        {
            return Ok(Ctx(unsafe { CertDuplicateCertificateContext(Some(prev)) }));
        }
    }
}

/// Đọc tệp PFX để lấy danh tính (cần mật khẩu).
pub fn load_pfx(path: &Path, password: &str) -> Result<Identity> {
    let store = import_pfx(path, password)?;
    let leaf = pfx_leaf(&store)?;
    let der = cert_der(leaf.0);
    let cert = CertInfo::parse(&der)?;
    let mut chain = chain_of(leaf.0, Some(store.0));
    if chain.is_empty() {
        // Lấy các chứng thư khác đi kèm trong PFX.
        let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
        loop {
            prev = unsafe { CertEnumCertificatesInStore(store.0, Some(prev)) };
            if prev.is_null() {
                break;
            }
            let d = cert_der(prev);
            if d != der {
                chain.push(d);
            }
        }
    }
    Ok(Identity::new(cert, chain, KeySource::Pfx { path: path.to_path_buf() }))
}

// SAFETY: kho và ngữ cảnh chứng thư chỉ được dùng từ một luồng tại một thời điểm.
unsafe impl Send for PfxSigner {}

pub struct PfxSigner {
    store: Store,
    leaf: Ctx,
    alg: KeyAlgorithm,
}

impl PfxSigner {
    pub fn open(path: &Path, password: &str, alg: KeyAlgorithm) -> Result<Self> {
        let store = import_pfx(path, password)?;
        let leaf = pfx_leaf(&store)?;
        Ok(Self { store, leaf, alg })
    }
}

impl RawSigner for PfxSigner {
    fn algorithm(&self) -> KeyAlgorithm {
        self.alg
    }
    fn sign_sha256(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let _keep = &self.store;
        sign_with_context(self.leaf.0, self.alg, digest)
    }
}
