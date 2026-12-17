//! Dò mọi chứng thư có thể dùng để ký trên máy.

use super::{Identity, pkcs11};
use crate::config::Settings;
use std::path::PathBuf;

pub struct Discovery {
    pub identities: Vec<Identity>,
    /// Lỗi không chặn (một thư viện token không nạp được…), để hiển thị nhẹ.
    pub warnings: Vec<String>,
}

/// Dò mọi chứng thư có thể dùng để ký.
pub fn discover(settings: &Settings) -> Discovery {
    let mut identities: Vec<Identity> = Vec::new();
    let mut warnings = Vec::new();

    #[cfg(windows)]
    match super::windows::list_identities() {
        Ok((mut v, mut w)) => {
            identities.append(&mut v);
            warnings.append(&mut w);
        }
        Err(e) => warnings.push(format!("Kho Windows: {e:#}")),
    }

    let mut libs: Vec<PathBuf> = settings.pkcs11_libraries.clone();
    if settings.auto_detect_pkcs11 {
        for l in pkcs11::discover_libraries() {
            if !libs.contains(&l.path) {
                libs.push(l.path);
            }
        }
    }
    // Mỗi thư viện một tiến trình con, dò song song: một driver treo chỉ
    // làm chậm phần của nó tới hết hạn giờ, không chặn các token khác.
    let results: Vec<_> = std::thread::scope(|s| {
        let jobs: Vec<_> = libs.iter().map(|lib| s.spawn(move || pkcs11::list_identities(lib))).collect();
        jobs.into_iter().map(|j| j.join().unwrap_or_else(|_| Err(anyhow::anyhow!("lỗi khi dò token")))).collect()
    });
    for (lib, res) in libs.iter().zip(results) {
        match res {
            Ok(v) => identities.extend(v),
            Err(e) => {
                if settings.pkcs11_libraries.contains(lib) {
                    warnings.push(format!("{}: {e:#}", lib.display()));
                }
            }
        }
    }

    for pfx in &settings.pfx_files {
        if let Some(id) = pfx.identity() {
            identities.push(id);
        }
    }

    let mut identities = merge(identities);
    for id in &mut identities {
        if let Some(kind) = settings.preferred_source.get(&id.cert.thumbprint) {
            id.use_source(*kind);
        }
    }
    identities.sort_by(|a, b| {
        b.cert.is_valid_now().cmp(&a.cert.is_valid_now()).then(b.cert.not_after.cmp(&a.cert.not_after))
    });
    Discovery { identities, warnings }
}

/// Gộp các mục cùng chứng thư (cùng thumbprint): mục thấy trước — kho
/// Windows, rồi PKCS#11, rồi PFX — làm nguồn chính, các mục sau thành
/// nguồn phụ. Giữ chuỗi chứng thư dài nhất.
fn merge(found: Vec<Identity>) -> Vec<Identity> {
    let mut out: Vec<Identity> = Vec::new();
    for id in found {
        match out.iter_mut().find(|o| o.cert.thumbprint == id.cert.thumbprint) {
            Some(o) => {
                if !o.sources().any(|s| *s == id.source) {
                    o.alternates.push(id.source);
                }
                if id.chain.len() > o.chain.len() {
                    o.chain = id.chain;
                }
            }
            None => out.push(id),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{KeySource, SourceKind};
    use crate::x509::{CertInfo, KeyAlgorithm, Vendor};

    fn cert(thumb: &str) -> CertInfo {
        CertInfo {
            der: Vec::new(),
            subject_cn: "Test".into(),
            subject_o: None,
            subject_id: None,
            subject_email: None,
            subject_title: None,
            issuer_cn: "CA".into(),
            serial_hex: "01".into(),
            not_before: chrono::Utc::now(),
            not_after: chrono::Utc::now(),
            key: KeyAlgorithm::Rsa { bits: 2048 },
            can_sign: true,
            thumbprint: thumb.into(),
            vendor: Vendor::Vnpt,
            self_signed: false,
        }
    }

    fn store(t: &str) -> KeySource {
        KeySource::WindowsStore { thumbprint: t.into(), provider: "CSP".into(), hardware: true }
    }

    fn p11() -> KeySource {
        KeySource::Pkcs11 { library: "x.dll".into(), slot: 1, token_label: "T".into(), key_id: vec![1] }
    }

    #[test]
    fn merges_same_certificate() {
        let found = vec![
            Identity::new(cert("AA"), vec![vec![1]], store("AA")),
            Identity::new(cert("BB"), vec![], store("BB")),
            Identity::new(cert("AA"), vec![vec![1], vec![2]], p11()),
        ];
        let merged = merge(found);
        assert_eq!(merged.len(), 2);
        let a = &merged[0];
        assert_eq!(a.source.kind(), SourceKind::Store);
        assert_eq!(a.alternates.len(), 1);
        assert_eq!(a.chain.len(), 2, "giữ chuỗi dài nhất");
    }

    #[test]
    fn switches_source() {
        let mut id = Identity::new(cert("AA"), vec![], store("AA"));
        id.alternates.push(p11());
        assert!(id.use_source(SourceKind::Pkcs11));
        assert_eq!(id.source.kind(), SourceKind::Pkcs11);
        assert_eq!(id.alternates[0].kind(), SourceKind::Store);
        assert!(!id.use_source(SourceKind::Pfx));
    }
}
