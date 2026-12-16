//! Kho chứng thư Windows (CryptoAPI / CNG).
//!
//! Đây là con đường "phổ thông" nhất cho USB token tại Việt Nam: driver của
//! VNPT-CA, Viettel-CA, BKAV-CA, FPT-CA, MISA, CA2, NewCA… đều đăng ký chứng
//! thư vào kho Windows và cung cấp CSP/KSP riêng. Khi ký, Windows gọi sang
//! driver của hãng — hộp thoại nhập PIN là của hãng, ứng dụng không chạm vào PIN.

use super::{Identity, KeySource, RawSigner, ecdsa_raw_to_der};
use crate::x509::{CertInfo, KeyAlgorithm};
use anyhow::{Context, Result, anyhow, bail};
use windows::Win32::Foundation::{
    NTE_BAD_KEYSET, NTE_SILENT_CONTEXT, NTE_UI_REQUIRED, SCARD_E_NO_READERS_AVAILABLE, SCARD_E_NO_SMARTCARD,
    SCARD_E_READER_UNAVAILABLE, SCARD_W_REMOVED_CARD, STATUS_NOT_FOUND,
};
use windows::Win32::Security::Cryptography::*;
use windows::core::{BOOL, HRESULT, PCWSTR, w};

pub(super) const ENCODING: CERT_QUERY_ENCODING_TYPE =
    CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);

pub(super) struct Store(pub(super) HCERTSTORE);

unsafe impl Send for Ctx {}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let _ = CertCloseStore(Some(self.0), 0);
        }
    }
}

pub(super) struct Ctx(pub(super) *const CERT_CONTEXT);

impl Drop for Ctx {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
}

pub(super) fn open_my() -> Result<Store> {
    let h = unsafe { CertOpenSystemStoreW(None, w!("MY")) }.context("không mở được kho chứng thư Windows")?;
    Ok(Store(h))
}

pub(super) fn cert_der(ctx: *const CERT_CONTEXT) -> Vec<u8> {
    unsafe {
        let c = &*ctx;
        std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
    }
}

/// Tên CSP/KSP giữ khoá, hoặc None nếu chứng thư không có khoá bí mật.
pub(super) fn key_provider(ctx: *const CERT_CONTEXT) -> Option<String> {
    unsafe {
        let mut size = 0u32;
        CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, None, &mut size).ok()?;
        let mut buf = vec![0u8; size as usize];
        CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, Some(buf.as_mut_ptr() as *mut _), &mut size)
            .ok()?;
        let info = &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO);
        if info.pwszProvName.is_null() {
            return Some(String::new());
        }
        Some(info.pwszProvName.to_string().unwrap_or_default())
    }
}

fn is_hardware_provider(name: &str) -> bool {
    let n = name.to_lowercase();
    let software = [
        "microsoft software key storage",
        "microsoft enhanced",
        "microsoft strong",
        "microsoft base cryptographic",
        "microsoft rsa schannel",
        "microsoft dh schannel",
        "microsoft enhanced dss",
        "microsoft platform crypto", // TPM của máy, không phải USB token
    ];
    !n.is_empty() && !software.iter().any(|s| n.contains(s))
}

fn key_is_missing(code: HRESULT) -> bool {
    code == NTE_BAD_KEYSET
        || code == SCARD_E_NO_SMARTCARD
        || code == SCARD_E_READER_UNAVAILABLE
        || code == SCARD_E_NO_READERS_AVAILABLE
        || code == SCARD_W_REMOVED_CARD
        || code.0 == STATUS_NOT_FOUND.0
}

/// Chỉ loại khóa khi driver báo rõ không tìm thấy; lỗi yêu cầu PIN không
/// chứng tỏ token đã rút. Không dùng handle được Windows lưu đệm.
fn hardware_key_missing(ctx: *const CERT_CONTEXT) -> windows::core::Result<bool> {
    unsafe {
        let mut handle = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE::default();
        let mut spec = CERT_KEY_SPEC::default();
        let mut must_free = BOOL::default();
        match CryptAcquireCertificatePrivateKey(
            ctx,
            CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
            None,
            &mut handle,
            Some(&mut spec),
            Some(&mut must_free),
        ) {
            Ok(()) => {
                if must_free.as_bool() {
                    if spec == CERT_NCRYPT_KEY_SPEC {
                        let _ = NCryptFreeObject(NCRYPT_HANDLE(handle.0));
                    } else {
                        let _ = CryptReleaseContext(handle.0, 0);
                    }
                }
                Ok(false)
            }
            Err(e) if key_is_missing(e.code()) => Ok(true),
            Err(e) if e.code() == NTE_SILENT_CONTEXT || e.code() == NTE_UI_REQUIRED => Ok(false),
            Err(e) => Err(e),
        }
    }
}

pub(super) fn chain_of(ctx: *const CERT_CONTEXT, extra: Option<HCERTSTORE>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    unsafe {
        let para = CERT_CHAIN_PARA { cbSize: size_of::<CERT_CHAIN_PARA>() as u32, ..Default::default() };
        let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        if CertGetCertificateChain(None, ctx, None, extra, &para, 0, None, &mut chain).is_ok() && !chain.is_null() {
            let c = &*chain;
            if c.cChain > 0 {
                let simple = &**c.rgpChain;
                for i in 1..simple.cElement as usize {
                    let el = &**simple.rgpElement.add(i);
                    out.push(cert_der(el.pCertContext));
                }
            }
            CertFreeCertificateChain(chain);
        }
    }
    out
}

/// Liệt kê các chứng thư có khoá bí mật trong kho Windows của người dùng.
pub fn list_identities() -> Result<(Vec<Identity>, Vec<String>)> {
    let store = open_my()?;
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let mut prev: *mut CERT_CONTEXT = std::ptr::null_mut();
    loop {
        prev = unsafe { CertEnumCertificatesInStore(store.0, Some(prev)) };
        if prev.is_null() {
            break;
        }
        let Some(provider) = key_provider(prev) else { continue };
        // Khoá TPM của máy (chứng thư thiết bị Entra ID/Intune), không phải
        // chứng thư ký văn bản.
        if provider.to_lowercase().contains("platform crypto") {
            continue;
        }
        let der = cert_der(prev);
        let Ok(info) = CertInfo::parse(&der) else { continue };
        // Bỏ chứng thư tự ký (Windows Hello, Entra ID, localhost…) — không
        // có giá trị pháp lý khi ký văn bản.
        if !info.can_sign || info.self_signed {
            continue;
        }
        let hardware = is_hardware_provider(&provider);
        if hardware {
            match hardware_key_missing(prev) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    let warning = format!("Không kiểm tra được trạng thái khóa của {provider}: {e}");
                    if !warnings.contains(&warning) {
                        warnings.push(warning);
                    }
                }
            }
        }
        let source = KeySource::WindowsStore { thumbprint: info.thumbprint.clone(), hardware, provider };
        out.push(Identity::new(info, chain_of(prev, None), source));
    }

    Ok((out, warnings))
}

fn find_by_thumbprint(store: &Store, thumbprint: &str) -> Result<Ctx> {
    let hash: Vec<u8> = (0..thumbprint.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&thumbprint[i..i + 2], 16))
        .collect::<Result<_, _>>()?;
    let blob = CRYPT_INTEGER_BLOB { cbData: hash.len() as u32, pbData: hash.as_ptr() as *mut u8 };
    let ctx = unsafe {
        CertFindCertificateInStore(store.0, ENCODING, 0, CERT_FIND_SHA1_HASH, Some(&blob as *const _ as *const _), None)
    };
    if ctx.is_null() {
        bail!("không tìm thấy chứng thư (token đã rút ra?)");
    }
    Ok(Ctx(ctx))
}

/// Ký bằng khoá gắn với một CERT_CONTEXT, tự chọn CNG hoặc CryptoAPI cũ.
pub(super) fn sign_with_context(ctx: *const CERT_CONTEXT, alg: KeyAlgorithm, digest: &[u8; 32]) -> Result<Vec<u8>> {
    unsafe {
        let mut handle = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE::default();
        let mut spec = CERT_KEY_SPEC::default();
        let mut must_free = BOOL::default();
        CryptAcquireCertificatePrivateKey(
            ctx,
            CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_CACHE_FLAG,
            None,
            &mut handle,
            Some(&mut spec),
            Some(&mut must_free),
        )
        .context("không truy cập được khoá bí mật — kiểm tra USB Token đã cắm và driver của hãng")?;

        if spec == CERT_NCRYPT_KEY_SPEC {
            let key = NCRYPT_KEY_HANDLE(handle.0);
            let r = ncrypt_sign(key, alg, digest);
            if must_free.as_bool() {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            }
            r
        } else {
            let r = capi_sign(handle.0, spec.0, alg, digest);
            if must_free.as_bool() {
                let _ = CryptReleaseContext(handle.0, 0);
            }
            r
        }
    }
}

unsafe fn ncrypt_sign(key: NCRYPT_KEY_HANDLE, alg: KeyAlgorithm, digest: &[u8; 32]) -> Result<Vec<u8>> {
    let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
    let (pinfo, flags) = if alg.is_rsa() {
        (Some(&pad as *const _ as *const core::ffi::c_void), NCRYPT_PAD_PKCS1_FLAG)
    } else {
        (None, NCRYPT_FLAGS(0))
    };
    let mut len = 0u32;
    unsafe {
        NCryptSignHash(key, pinfo, digest, None, &mut len, flags).context("NCryptSignHash (độ dài)")?;
        let mut sig = vec![0u8; len as usize];
        NCryptSignHash(key, pinfo, digest, Some(&mut sig), &mut len, flags)
            .map_err(|e| anyhow!("ký thất bại: {} (sai PIN hoặc đã huỷ?)", e.message()))?;
        sig.truncate(len as usize);
        Ok(if alg.is_rsa() { sig } else { ecdsa_raw_to_der(&sig) })
    }
}

unsafe fn capi_sign(prov: usize, spec: u32, alg: KeyAlgorithm, digest: &[u8; 32]) -> Result<Vec<u8>> {
    if !alg.is_rsa() {
        bail!("CSP cũ không hỗ trợ ECDSA");
    }
    unsafe {
        let mut hash = 0usize;
        CryptCreateHash(prov, CALG_SHA_256, 0, 0, &mut hash)
            .context("CSP của token không hỗ trợ SHA-256 — hãy dùng chế độ PKCS#11 trong Cài đặt")?;
        let r = (|| {
            CryptSetHashParam(hash, HP_HASHVAL, digest.as_ptr(), 0)?;
            let mut len = 0u32;
            CryptSignHashW(hash, spec, PCWSTR::null(), 0, None, &mut len)?;
            let mut sig = vec![0u8; len as usize];
            CryptSignHashW(hash, spec, PCWSTR::null(), 0, Some(sig.as_mut_ptr()), &mut len)?;
            sig.truncate(len as usize);
            sig.reverse(); // CryptoAPI trả little-endian
            windows::core::Result::Ok(sig)
        })();
        let _ = CryptDestroyHash(hash);
        r.map_err(|e| anyhow!("ký thất bại: {}", e.message()))
    }
}

pub struct StoreSigner {
    thumbprint: String,
    alg: KeyAlgorithm,
}

impl StoreSigner {
    pub fn new(thumbprint: &str, alg: KeyAlgorithm) -> Result<Self> {
        Ok(Self { thumbprint: thumbprint.to_string(), alg })
    }
}

impl RawSigner for StoreSigner {
    fn algorithm(&self) -> KeyAlgorithm {
        self.alg
    }

    fn sign_sha256(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let store = open_my()?;
        let ctx = find_by_thumbprint(&store, &self.thumbprint)?;
        sign_with_context(ctx.0, self.alg, digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_errors_do_not_confuse_pin_prompts_with_removal() {
        assert!(key_is_missing(HRESULT(STATUS_NOT_FOUND.0)));
        assert!(key_is_missing(SCARD_E_NO_SMARTCARD));
        assert!(key_is_missing(SCARD_W_REMOVED_CARD));
        assert!(key_is_missing(NTE_BAD_KEYSET));
        assert!(!key_is_missing(NTE_SILENT_CONTEXT));
        assert!(!key_is_missing(NTE_UI_REQUIRED));
    }
}
