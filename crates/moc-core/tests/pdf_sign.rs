//! Kiểm cấu trúc PDF sau khi ký (không kiểm mật mã: chữ ký giả).

use moc_core::keystore::{Identity, KeySource, RawSigner};
use moc_core::{CertInfo, KeyAlgorithm, PdfFormat, PdfSignOptions, StampPlacement};

struct FakeSigner;

impl RawSigner for FakeSigner {
    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa { bits: 2048 }
    }
    fn sign_sha256(&mut self, _digest: &[u8; 32]) -> anyhow::Result<Vec<u8>> {
        Ok(vec![0x5A; 256])
    }
}

fn identity() -> Identity {
    let der = include_bytes!("fixtures/test-signer.der");
    Identity::new(CertInfo::parse(der).unwrap(), Vec::new(), KeySource::Pfx { path: "test.pfx".into() })
}

fn options(stamp: bool) -> PdfSignOptions {
    PdfSignOptions {
        reason: "Kiểm thử".into(),
        location: "Hà Nội".into(),
        contact: String::new(),
        stamp: stamp.then_some(StampPlacement { page: 0, x: 0.5, y: 0.8, w: 0.4, h: 0.1 }),
        appearance: Default::default(),
        time: chrono::Local::now(),
        tsa_url: None,
        format: PdfFormat::Pades,
        ltv: false,
        password: None,
    }
}

/// PDF một trang tối giản với bảng xref dạng bảng, vị trí tính từ đầu tệp.
fn minimal_pdf() -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
    ];
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offs = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offs.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(b"xref\n0 4\n0000000000 65535 f\r\n");
    for o in offs {
        out.extend_from_slice(format!("{o:010} 00000 n\r\n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
    out
}

/// Thêm byte thừa trước `%PDF-` mà KHÔNG sửa vị trí — giống tệp xuất từ một số
/// trang web: mọi vị trí trong tệp khi đó tính từ tiêu đề.
fn with_junk(pdf: &[u8]) -> Vec<u8> {
    let mut v = b"\n".to_vec();
    v.extend_from_slice(pdf);
    v
}

fn sign(bytes: &[u8]) -> Vec<u8> {
    moc_core::pdf::sign_pdf(bytes, &identity(), &mut FakeSigner, &options(true)).expect("ký được").bytes
}

#[test]
fn signs_plain_pdf() {
    let out = sign(&minimal_pdf());
    let info = moc_core::pdf::inspect(&out).unwrap();
    assert_eq!(info.pages.len(), 1);
    assert_eq!(info.signature_count, 1);
}

#[test]
fn strips_junk_before_header_when_unsigned() {
    let out = sign(&with_junk(&minimal_pdf()));
    assert!(out.starts_with(b"%PDF-"), "byte thừa phải được bỏ");
    assert_eq!(moc_core::pdf::inspect(&out).unwrap().signature_count, 1);
}

#[test]
fn keeps_junk_and_relative_offsets_when_already_signed() {
    let signed_once = sign(&minimal_pdf());
    let junky = with_junk(&signed_once);
    let out = sign(&junky);
    assert!(out.starts_with(&junky), "không được sửa phần đã ký trước đó");
    assert_eq!(moc_core::pdf::inspect(&out).unwrap().signature_count, 2);
}

#[test]
fn signs_twice_incrementally() {
    let once = sign(&minimal_pdf());
    let twice = sign(&once);
    assert!(twice.starts_with(&once));
    assert_eq!(moc_core::pdf::inspect(&twice).unwrap().signature_count, 2);
}

// ------------------------------------------------------------ con dấu có ảnh

/// Ảnh chữ ký giả (nét xanh đậm trên nền trắng) và con dấu giả (vòng đỏ).
fn stamp_images() -> (moc_core::StampImage, moc_core::StampImage) {
    use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
    let png = |img: RgbImage| {
        let mut c = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img).write_to(&mut c, ImageFormat::Png).unwrap();
        c.into_inner()
    };
    let mut sig = RgbImage::from_pixel(300, 120, Rgb([255, 255, 255]));
    for x in 20..280u32 {
        let y = 60. + 30. * ((x as f32) / 25.).sin();
        for dy in 0..5 {
            sig.put_pixel(x, (y as u32 + dy).min(119), Rgb([20, 30, 110]));
        }
    }
    let mut seal = RgbImage::from_pixel(200, 200, Rgb([255, 255, 255]));
    for (x, y, p) in seal.enumerate_pixels_mut() {
        let d = ((x as f32 - 100.).powi(2) + (y as f32 - 100.).powi(2)).sqrt();
        if (80. ..92.).contains(&d) || (55. ..60.).contains(&d) {
            *p = Rgb([200, 30, 30]);
        }
    }
    (moc_core::StampImage::from_bytes(&png(sig)).unwrap(), moc_core::StampImage::from_bytes(&png(seal)).unwrap())
}

fn image_options(layout: moc_core::StampLayout) -> PdfSignOptions {
    let (sig, seal) = stamp_images();
    let mut o = options(true);
    o.stamp = Some(StampPlacement { page: 0, x: 0.45, y: 0.8, w: 0.47, h: 0.1 });
    o.appearance = moc_core::StampAppearance {
        style: moc_core::StampStyle { layout, ..Default::default() },
        signature: Some(std::sync::Arc::new(sig)),
        seal: Some(std::sync::Arc::new(seal)),
    };
    o
}

/// Tên các ảnh trong /Resources của hình con dấu.
fn appearance_images(pdf: &[u8]) -> Vec<String> {
    let doc = lopdf::Document::load_mem(pdf).unwrap();
    let mut names = Vec::new();
    for obj in doc.objects.values() {
        let Ok(st) = obj.as_stream() else { continue };
        if st.dict.get(b"Subtype").and_then(|s| s.as_name()).ok() != Some(b"Form".as_slice()) {
            continue;
        }
        let Ok(res) = st.dict.get(b"Resources").and_then(|r| r.as_dict()) else { continue };
        if let Ok(x) = res.get(b"XObject").and_then(|x| x.as_dict()) {
            for (k, v) in x.iter() {
                let img = doc.get_object(v.as_reference().unwrap()).unwrap().as_stream().unwrap();
                assert_eq!(img.dict.get(b"Subtype").unwrap().as_name().unwrap(), b"Image");
                assert!(img.dict.get(b"SMask").is_ok(), "ảnh phải có mặt nạ trong suốt");
                names.push(String::from_utf8_lossy(k).into_owned());
            }
        }
    }
    names.sort();
    names
}

#[test]
fn signs_with_signature_and_seal_images() {
    use moc_core::StampLayout::*;
    for (layout, expect) in [
        (Text, vec![]),
        (SignatureText, vec!["ImS"]),
        (SealSignatureText, vec!["ImC", "ImS"]),
        (ImageOnly, vec!["ImC", "ImS"]),
    ] {
        let out = moc_core::pdf::sign_pdf(&minimal_pdf(), &identity(), &mut FakeSigner, &image_options(layout))
            .unwrap_or_else(|e| panic!("{layout:?}: {e:#}"))
            .bytes;
        assert_eq!(moc_core::pdf::inspect(&out).unwrap().signature_count, 1);
        assert_eq!(appearance_images(&out), expect, "{layout:?}");
        if let Ok(dir) = std::env::var("MOC_TEST_OUT") {
            std::fs::write(format!("{dir}/stamp-{layout:?}.pdf"), &out).unwrap();
        }
    }
}

// ------------------------------------------------------------ PDF có mật khẩu

mod encrypted {
    use super::*;
    use lopdf::encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter};
    use lopdf::{Document, EncryptionState, EncryptionVersion, Permissions, dictionary};
    use moc_core::PasswordError;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[derive(Clone, Copy, Debug)]
    enum Algo {
        Rc4,
        Aes128,
        Aes256,
    }

    /// PDF một trang có chữ và /Info (để có chuỗi + stream được mã hoá).
    fn base_doc() -> Document {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let content =
            doc.add_object(lopdf::Stream::new(dictionary! {}, b"BT /F1 12 Tf 72 720 Td (Xin chao) Tj ET".to_vec()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages_id, "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
            "Contents" => content,
        });
        doc.objects
            .insert(pages_id, dictionary! { "Type" => "Pages", "Kids" => vec![page_id.into()], "Count" => 1 }.into());
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        let info = doc.add_object(dictionary! { "Title" => lopdf::Object::string_literal("Tài liệu thử") });
        doc.trailer.set("Root", catalog);
        doc.trailer.set("Info", info);
        doc.trailer.set(
            "ID",
            vec![
                lopdf::Object::string_literal(b"0123456789abcdef".to_vec()),
                lopdf::Object::string_literal(b"0123456789abcdef".to_vec()),
            ],
        );
        doc
    }

    fn encrypted_pdf(algo: Algo, user: &str, owner: &str, perms: Permissions) -> Vec<u8> {
        let mut doc = base_doc();
        let state = {
            let version = match algo {
                Algo::Rc4 => EncryptionVersion::V2 {
                    document: &doc,
                    owner_password: owner,
                    user_password: user,
                    key_length: 128,
                    permissions: perms,
                },
                Algo::Aes128 => {
                    let f: Arc<dyn CryptFilter> = Arc::new(Aes128CryptFilter);
                    EncryptionVersion::V4 {
                        document: &doc,
                        encrypt_metadata: true,
                        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), f)]),
                        stream_filter: b"StdCF".to_vec(),
                        string_filter: b"StdCF".to_vec(),
                        owner_password: owner,
                        user_password: user,
                        permissions: perms,
                    }
                }
                Algo::Aes256 => {
                    let f: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
                    EncryptionVersion::V5 {
                        encrypt_metadata: true,
                        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), f)]),
                        file_encryption_key: &[7u8; 32],
                        stream_filter: b"StdCF".to_vec(),
                        string_filter: b"StdCF".to_vec(),
                        owner_password: owner,
                        user_password: user,
                        permissions: perms,
                    }
                }
            };
            EncryptionState::try_from(version).unwrap()
        };
        doc.encrypt(&state).unwrap();
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    fn sign_with(bytes: &[u8], password: Option<&str>) -> anyhow::Result<Vec<u8>> {
        let mut o = options(true);
        o.password = password.map(str::to_owned);
        Ok(moc_core::pdf::sign_pdf(bytes, &identity(), &mut FakeSigner, &o)?.bytes)
    }

    fn password_error(e: &anyhow::Error) -> Option<PasswordError> {
        e.downcast_ref::<PasswordError>().copied()
    }

    #[test]
    fn asks_for_password_then_signs_every_algorithm() {
        for algo in [Algo::Rc4, Algo::Aes128, Algo::Aes256] {
            let pdf = encrypted_pdf(algo, "user", "owner", Permissions::all());
            let e = moc_core::pdf::inspect(&pdf).unwrap_err();
            assert_eq!(password_error(&e), Some(PasswordError::Required), "{algo:?}");
            let e = moc_core::pdf::inspect_with_password(&pdf, Some("sai")).unwrap_err();
            assert_eq!(password_error(&e), Some(PasswordError::Incorrect), "{algo:?}");

            let out = sign_with(&pdf, Some("user")).unwrap_or_else(|e| panic!("{algo:?}: {e:#}"));
            assert!(out.starts_with(&pdf), "{algo:?}: phải là cập nhật tăng dần");
            let info = moc_core::pdf::inspect_with_password(&out, Some("user")).unwrap();
            assert!(info.encrypted);
            assert_eq!(info.signature_count, 1, "{algo:?}");
            // Vẫn được bảo vệ: không mật khẩu thì không mở được.
            assert!(moc_core::pdf::inspect(&out).is_err());
            // Ký thêm lần nữa (bằng mật khẩu chủ sở hữu).
            let twice = sign_with(&out, Some("owner")).unwrap();
            assert_eq!(moc_core::pdf::inspect_with_password(&twice, Some("user")).unwrap().signature_count, 2);
            #[cfg(windows)]
            check_verifier_reads_encrypted(&twice, algo);

            if let Ok(dir) = std::env::var("MOC_TEST_OUT") {
                std::fs::write(format!("{dir}/enc-{algo:?}.pdf"), &twice).unwrap();
                std::fs::write(format!("{dir}/orig-{algo:?}.pdf"), &pdf).unwrap();
            }
        }
    }

    /// Bộ kiểm tra đọc được chữ ký trong tệp mã hoá: trường chữ được giải mã,
    /// giá trị băm khớp (chỉ giá trị chữ ký là giả nên sai).
    #[cfg(windows)]
    fn check_verifier_reads_encrypted(pdf: &[u8], algo: Algo) {
        use moc_core::verify::{CheckState, VerifyOptions, verify_pdf};
        let opts = VerifyOptions { password: Some("user".into()), ..Default::default() };
        let rep = verify_pdf(pdf, &opts).unwrap_or_else(|e| panic!("{algo:?}: {e:#}"));
        assert_eq!(rep.signatures.len(), 2, "{algo:?}");
        for s in &rep.signatures {
            assert_eq!(s.reason.as_deref(), Some("Kiểm thử"), "{algo:?}");
            assert_eq!(s.location.as_deref(), Some("Hà Nội"), "{algo:?}");
            let integrity = s.checks.iter().find(|c| c.label == "Toàn vẹn").unwrap();
            assert_eq!(integrity.state, CheckState::Fail);
            assert!(integrity.detail.contains("không khớp với chứng thư"), "{algo:?}: {}", integrity.detail);
        }
        let scope = rep.signatures[0].checks.iter().find(|c| c.label == "Phạm vi").unwrap();
        assert_eq!(scope.state, CheckState::Pass, "{algo:?}: {}", scope.detail);
    }

    #[test]
    fn signs_encrypted_pdf_with_images() {
        for algo in [Algo::Rc4, Algo::Aes256] {
            let pdf = encrypted_pdf(algo, "user", "owner", Permissions::all());
            let mut o = image_options(moc_core::StampLayout::SealSignatureText);
            o.password = Some("user".into());
            let out = moc_core::pdf::sign_pdf(&pdf, &identity(), &mut FakeSigner, &o).unwrap().bytes;
            assert_eq!(moc_core::pdf::inspect_with_password(&out, Some("user")).unwrap().signature_count, 1);
            if let Ok(dir) = std::env::var("MOC_TEST_OUT") {
                std::fs::write(format!("{dir}/stamp-enc-{algo:?}.pdf"), &out).unwrap();
            }
        }
    }

    #[test]
    fn restricted_file_needs_owner_password() {
        let pdf = encrypted_pdf(Algo::Aes128, "", "owner", Permissions::PRINTABLE);
        // Mật khẩu người dùng rỗng: mở được không cần hỏi…
        assert!(moc_core::pdf::inspect(&pdf).unwrap().encrypted);
        // …nhưng chủ sở hữu cấm chú thích/điền biểu mẫu → phải có mật khẩu owner.
        let e = sign_with(&pdf, None).unwrap_err();
        assert_eq!(password_error(&e), Some(PasswordError::Restricted));
        let out = sign_with(&pdf, Some("owner")).unwrap();
        assert_eq!(moc_core::pdf::inspect(&out).unwrap().signature_count, 1);
    }

    #[test]
    fn empty_user_password_signs_without_prompt() {
        let pdf = encrypted_pdf(Algo::Rc4, "", "owner", Permissions::all());
        let out = sign_with(&pdf, None).unwrap();
        assert_eq!(moc_core::pdf::inspect(&out).unwrap().signature_count, 1);
    }
}
