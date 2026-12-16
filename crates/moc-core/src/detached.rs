//! Chữ ký rời (.p7s, CAdES) cho tệp không phải PDF.

use crate::cms::{self, CmsParams};
use crate::keystore::{Identity, RawSigner};
use anyhow::Result;
use chrono::Utc;
use sha2::{Digest, Sha256};

/// Ký một tệp bất kỳ (không phải PDF): tạo chữ ký rời .p7s (CAdES-BES).
pub fn sign_detached(
    content: &[u8],
    identity: &Identity,
    signer: &mut dyn RawSigner,
    tsa_url: Option<&str>,
) -> Result<(Vec<u8>, Option<cms::TimeStamp>)> {
    let digest: [u8; 32] = Sha256::digest(content).into();
    cms::build_detached(
        identity,
        signer,
        &CmsParams { content_digest: digest, signing_time: Some(Utc::now()), tsa_url },
    )
}
