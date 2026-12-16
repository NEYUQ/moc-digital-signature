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
        time: chrono::Local::now(),
        tsa_url: None,
        format: PdfFormat::Pades,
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
