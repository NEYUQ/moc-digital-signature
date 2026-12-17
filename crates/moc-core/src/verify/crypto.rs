//! Băm và kiểm chữ ký số bằng CNG của Windows (bcrypt.dll) — không cần
//! thêm thư viện mật mã ngoài. Hỗ trợ RSA PKCS#1 v1.5, RSA-PSS và ECDSA
//! (P-256/384/521) với SHA-1/256/384/512.

use crate::asn1::{self, Tlv, tag};
use crate::x509::{KeyAlgorithm, RawCert};
use anyhow::{Result, anyhow, bail};
use sha2::Digest;
use windows::Win32::Security::Cryptography::*;
use windows::core::{PCWSTR, w};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn from_oid(oid: &str) -> Option<Self> {
        Some(match oid {
            "1.3.14.3.2.26" => HashAlg::Sha1,
            "2.16.840.1.101.3.4.2.1" => HashAlg::Sha256,
            "2.16.840.1.101.3.4.2.2" => HashAlg::Sha384,
            "2.16.840.1.101.3.4.2.3" => HashAlg::Sha512,
            _ => return None,
        })
    }

    /// Thuật toán băm trong `AlgorithmIdentifier` (SEQUENCE { oid, params? }).
    pub fn from_alg_id(alg: &Tlv) -> Result<Self> {
        let oid = alg.children()?.first().map(|o| o.oid_string()).unwrap_or_default();
        Self::from_oid(&oid).ok_or_else(|| anyhow!("thuật toán băm chưa hỗ trợ ({oid})"))
    }

    pub fn label(&self) -> &'static str {
        match self {
            HashAlg::Sha1 => "SHA-1",
            HashAlg::Sha256 => "SHA-256",
            HashAlg::Sha384 => "SHA-384",
            HashAlg::Sha512 => "SHA-512",
        }
    }

    fn cng(&self) -> PCWSTR {
        match self {
            HashAlg::Sha1 => w!("SHA1"),
            HashAlg::Sha256 => w!("SHA256"),
            HashAlg::Sha384 => w!("SHA384"),
            HashAlg::Sha512 => w!("SHA512"),
        }
    }

    /// Băm nối tiếp các đoạn (vd. hai đoạn ByteRange của PDF).
    pub fn digest(&self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            HashAlg::Sha1 => run::<sha1::Sha1>(parts),
            HashAlg::Sha256 => run::<sha2::Sha256>(parts),
            HashAlg::Sha384 => run::<sha2::Sha384>(parts),
            HashAlg::Sha512 => run::<sha2::Sha512>(parts),
        }
    }
}

/// Cách ký: thuật toán khoá + băm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Pkcs1(HashAlg),
    Pss { hash: HashAlg, salt: u32 },
    Ecdsa(HashAlg),
}

impl Scheme {
    pub fn hash(&self) -> HashAlg {
        match *self {
            Scheme::Pkcs1(h) | Scheme::Ecdsa(h) | Scheme::Pss { hash: h, .. } => h,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Scheme::Pkcs1(h) => format!("RSA {}", h.label()),
            Scheme::Pss { hash, .. } => format!("RSA-PSS {}", hash.label()),
            Scheme::Ecdsa(h) => format!("ECDSA {}", h.label()),
        }
    }

    /// Từ `signatureAlgorithm`. `digest` là thuật toán băm khai riêng (CMS
    /// cho phép ghi `rsaEncryption` / `ecPublicKey` rồi lấy băm ở chỗ khác).
    pub fn from_alg_id(alg: &Tlv, digest: Option<HashAlg>) -> Result<Self> {
        let c = alg.children()?;
        let oid = c.first().map(|o| o.oid_string()).unwrap_or_default();
        let need = |h: Option<HashAlg>| h.ok_or_else(|| anyhow!("thiếu thuật toán băm"));
        Ok(match oid.as_str() {
            "1.2.840.113549.1.1.1" => Scheme::Pkcs1(need(digest)?),
            "1.2.840.113549.1.1.5" => Scheme::Pkcs1(HashAlg::Sha1),
            "1.2.840.113549.1.1.11" => Scheme::Pkcs1(HashAlg::Sha256),
            "1.2.840.113549.1.1.12" => Scheme::Pkcs1(HashAlg::Sha384),
            "1.2.840.113549.1.1.13" => Scheme::Pkcs1(HashAlg::Sha512),
            "1.2.840.113549.1.1.10" => pss_params(c.get(1))?,
            "1.2.840.10045.2.1" => Scheme::Ecdsa(need(digest)?),
            "1.2.840.10045.4.1" => Scheme::Ecdsa(HashAlg::Sha1),
            "1.2.840.10045.4.3.2" => Scheme::Ecdsa(HashAlg::Sha256),
            "1.2.840.10045.4.3.3" => Scheme::Ecdsa(HashAlg::Sha384),
            "1.2.840.10045.4.3.4" => Scheme::Ecdsa(HashAlg::Sha512),
            other => bail!("thuật toán chữ ký chưa hỗ trợ ({other})"),
        })
    }
}

/// RSASSA-PSS-params: [0] hashAlgorithm (mặc định SHA-1), [2] saltLength (mặc định 20).
fn pss_params(params: Option<&Tlv>) -> Result<Scheme> {
    let mut hash = HashAlg::Sha1;
    let mut salt = 20u32;
    if let Some(p) = params.filter(|p| p.tag == tag::SEQUENCE) {
        for f in p.children()? {
            match f.tag {
                0xA0 => hash = HashAlg::from_alg_id(&asn1::parse(f.value)?)?,
                0xA2 => {
                    let n = asn1::parse(f.value)?;
                    salt = n.value.iter().fold(0u32, |a, b| (a << 8) | *b as u32);
                }
                _ => {}
            }
        }
    }
    Ok(Scheme::Pss { hash, salt })
}

struct CertCtx(*const CERT_CONTEXT);

impl Drop for CertCtx {
    fn drop(&mut self) {
        unsafe {
            let _ = CertFreeCertificateContext(Some(self.0));
        }
    }
}

struct Key(BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = BCryptDestroyKey(self.0);
        }
    }
}

const STATUS_INVALID_SIGNATURE: i32 = 0xC000_A000_u32 as i32;

/// Kiểm `signature` trên giá trị băm `hash` bằng khoá công khai của chứng
/// thư `cert_der`. `Ok(false)` = chữ ký sai; `Err` = không kiểm được.
pub fn verify_hash(cert_der: &[u8], scheme: Scheme, hash: &[u8], signature: &[u8]) -> Result<bool> {
    let raw = RawCert::parse(cert_der)?;
    let enc = CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);
    let ctx = CertCtx(unsafe { CertCreateCertificateContext(enc, cert_der) });
    if ctx.0.is_null() {
        bail!("Windows không đọc được chứng thư");
    }
    let mut handle = BCRYPT_KEY_HANDLE::default();
    unsafe {
        let info = &(*(*ctx.0).pCertInfo).SubjectPublicKeyInfo;
        CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, info, CRYPT_IMPORT_PUBLIC_KEY_FLAGS(0), None, &mut handle)
            .map_err(|e| anyhow!("không nạp được khoá công khai: {e}"))?;
    }
    let key = Key(handle);
    let status = unsafe {
        match scheme {
            Scheme::Pkcs1(h) => {
                let pad = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: h.cng() };
                BCryptVerifySignature(key.0, Some(&pad as *const _ as *const _), hash, signature, BCRYPT_PAD_PKCS1)
            }
            Scheme::Pss { hash: h, salt } => {
                let pad = BCRYPT_PSS_PADDING_INFO { pszAlgId: h.cng(), cbSalt: salt };
                BCryptVerifySignature(key.0, Some(&pad as *const _ as *const _), hash, signature, BCRYPT_PAD_PSS)
            }
            Scheme::Ecdsa(_) => {
                let size = match raw.key {
                    KeyAlgorithm::EcP256 => 32,
                    KeyAlgorithm::EcP384 => 48,
                    KeyAlgorithm::EcOther => 66,
                    KeyAlgorithm::Rsa { .. } => bail!("chứng thư RSA nhưng chữ ký ghi ECDSA"),
                };
                let Some(rs) = ecdsa_der_to_raw(signature, size) else { return Ok(false) };
                BCryptVerifySignature(key.0, None, hash, &rs, BCRYPT_FLAGS(0))
            }
        }
    };
    match status.0 {
        0 => Ok(true),
        STATUS_INVALID_SIGNATURE => Ok(false),
        s => bail!("Windows không kiểm được chữ ký (mã {:#010x})", s as u32),
    }
}

/// Kiểm một cấu trúc "được ký" kiểu X.509 (chứng thư, CRL, phản hồi OCSP):
/// `tbs` nguyên byte, `alg` là AlgorithmIdentifier, `signature` là nội dung
/// BIT STRING đã bỏ byte số bit thừa.
pub fn verify_signed(tbs: &[u8], alg: &[u8], signature: &[u8], signer_der: &[u8]) -> Result<bool> {
    let scheme = Scheme::from_alg_id(&asn1::parse(alg)?, None)?;
    verify_hash(signer_der, scheme, &scheme.hash().digest(&[tbs]), signature)
}

/// Chứng thư `child` có do `issuer` ký không.
pub fn issued_by(child: &RawCert, issuer_der: &[u8]) -> bool {
    !child.sig_alg.is_empty()
        && verify_signed(&child.tbs, &child.sig_alg, &child.signature, issuer_der).unwrap_or(false)
}

/// ECDSA-Sig-Value (DER) → r‖s, mỗi số đủ `size` byte (khuôn CNG cần).
fn ecdsa_der_to_raw(der: &[u8], size: usize) -> Option<Vec<u8>> {
    let t = asn1::parse(der).ok()?;
    let c = t.children().ok()?;
    let mut out = Vec::with_capacity(size * 2);
    for n in c.get(..2)? {
        let mut v = n.value;
        while v.len() > size && v[0] == 0 {
            v = &v[1..];
        }
        if v.len() > size {
            return None;
        }
        out.extend(std::iter::repeat_n(0, size - v.len()));
        out.extend_from_slice(v);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_signature_conversion() {
        let der = asn1::seq(&[&asn1::unsigned_int(&[0x80, 1]), &asn1::unsigned_int(&[5])]);
        let raw = ecdsa_der_to_raw(&der, 4).unwrap();
        assert_eq!(raw, [0, 0, 0x80, 1, 0, 0, 0, 5]);
        assert!(ecdsa_der_to_raw(&der, 1).is_none());
    }

    #[test]
    fn hashes_in_parts() {
        let whole = HashAlg::Sha256.digest(&[b"abcdef"]);
        assert_eq!(HashAlg::Sha256.digest(&[b"abc", b"def"]), whole);
        assert_eq!(HashAlg::Sha384.digest(&[b""]).len(), 48);
        assert_eq!(HashAlg::from_oid("2.16.840.1.101.3.4.2.3"), Some(HashAlg::Sha512));
    }

    #[test]
    fn verifies_root_self_signature() {
        // Gốc VGCA G2 và Vietnam National Root CA tự ký: chữ ký phải đúng.
        for der in super::super::trust::VN_ROOTS {
            let c = RawCert::parse(der).unwrap();
            assert!(verify_signed(&c.tbs, &c.sig_alg, &c.signature, der).unwrap());
            let mut bad = c.signature.clone();
            bad[10] ^= 1;
            assert!(!verify_signed(&c.tbs, &c.sig_alg, &bad, der).unwrap());
        }
    }
}
