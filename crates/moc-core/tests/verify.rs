//! Kiểm tra chữ ký trên tệp thật do Mộc ký bằng chứng thư thử (CA "Moc Test
//! Root CA"; khoá không nằm trong kho mã). Không dùng mạng.
#![cfg(windows)]

use moc_core::verify::{CheckState, SignatureKind, SignatureReport, Verdict, VerifyOptions, verify_cms, verify_pdf};

const CA: &[u8] = include_bytes!("fixtures/verify/ca.der");
const PADES_RSA: &[u8] = include_bytes!("fixtures/verify/pades-rsa.pdf");
const PADES_EC_TSA: &[u8] = include_bytes!("fixtures/verify/pades-ec-tsa.pdf");
const PKCS7: &[u8] = include_bytes!("fixtures/verify/pkcs7-rsa.pdf");
const TWO: &[u8] = include_bytes!("fixtures/verify/two-signatures.pdf");
const TXT: &[u8] = include_bytes!("fixtures/verify/ghi-chu.txt");
const P7S: &[u8] = include_bytes!("fixtures/verify/ghi-chu.txt.p7s");

fn trusting_test_ca() -> VerifyOptions {
    VerifyOptions { online: false, extra_roots: vec![CA.to_vec()], password: None }
}

fn state(r: &SignatureReport, label: &str) -> CheckState {
    r.checks.iter().find(|c| c.label == label).unwrap_or_else(|| panic!("thiếu mục {label}: {:#?}", r.checks)).state
}

#[test]
fn pades_signature_is_intact_and_trusted() {
    let rep = verify_pdf(PADES_RSA, &trusting_test_ca()).unwrap();
    assert_eq!(rep.signatures.len(), 1);
    let s = &rep.signatures[0];
    assert_eq!(s.kind, SignatureKind::Pdf);
    assert_eq!(s.signer.as_ref().unwrap().subject_cn, "Người Ký Thử RSA");
    assert_eq!(s.format, "PAdES B-B");
    assert_eq!(s.algorithm.as_deref(), Some("RSA SHA-256"));
    assert_eq!(s.reason.as_deref(), Some("Phê duyệt"));
    assert_eq!(s.location.as_deref(), Some("Hà Nội"));
    assert_eq!(s.page, Some(1), "con dấu ở trang 1");
    assert!(s.claimed_time.is_some());
    for label in ["Toàn vẹn", "Phạm vi", "Chứng thư", "Thời hạn"] {
        assert_eq!(state(s, label), CheckState::Pass, "{label}: {:#?}", s.checks);
    }
    assert_eq!(state(s, "Dấu thời gian"), CheckState::Info);
    // Không mạng, tài liệu không kèm CRL/OCSP → chưa kiểm được thu hồi.
    assert_eq!(state(s, "Thu hồi"), CheckState::Warn);
    assert_eq!(s.verdict, Verdict::Indeterminate);
    assert_eq!(s.chain.len(), 2, "người ký → CA thử");
}

#[test]
fn untrusted_root_is_indeterminate() {
    let rep = verify_pdf(PADES_RSA, &VerifyOptions::default()).unwrap();
    let s = &rep.signatures[0];
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
    assert_eq!(state(s, "Chứng thư"), CheckState::Warn);
    assert!(s.checks.iter().any(|c| c.detail.contains("Moc Test Root CA")), "{:#?}", s.checks);
    assert_eq!(s.verdict, Verdict::Indeterminate);
}

#[test]
fn tampered_content_is_invalid() {
    let mut pdf = PADES_RSA.to_vec();
    let at = pdf.windows(8).position(|w| w == b"Hop dong").expect("chữ trong trang");
    pdf[at] = b'X';
    let s = &verify_pdf(&pdf, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Fail);
    assert_eq!(s.verdict, Verdict::Invalid);
    assert!(s.summary.contains("thay đổi"), "{}", s.summary);
}

#[test]
fn tampered_signature_value_is_invalid() {
    let mut pdf = PADES_RSA.to_vec();
    // Giá trị /Contents: chuỗi hex bắt đầu bằng SEQUENCE độ dài 2 byte ("3082").
    let at = pdf.windows(5).position(|w| w == b"<3082").unwrap() + 1;
    // Đổi một chữ số hex trong phần giá trị chữ ký (cuối CMS).
    let end = at + pdf[at..].iter().position(|c| *c == b'>').unwrap();
    let digits = pdf[at..end].iter().rposition(|c| *c != b'0').unwrap() + at - 4;
    pdf[digits] = if pdf[digits] == b'1' { b'2' } else { b'1' };
    let s = &verify_pdf(&pdf, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(s.verdict, Verdict::Invalid, "{:#?}", s.checks);
}

#[test]
fn edits_after_signing_are_flagged() {
    let pdf = append_page_edit(PADES_RSA);
    let s = &verify_pdf(&pdf, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
    assert_eq!(state(s, "Phạm vi"), CheckState::Warn);
}

#[test]
fn rewritten_content_stream_is_not_mistaken_for_validation_data() {
    // Kẻ tấn công ghi đè luồng nội dung của trang và nhét chữ "/DSS" vào ghi chú
    // để lần cập nhật trông như dữ liệu kiểm tra dài hạn.
    let pdf = append_content_edit(PADES_RSA);
    let s = &verify_pdf(&pdf, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass, "phần được ký không đổi");
    assert_eq!(state(s, "Phạm vi"), CheckState::Warn, "{:#?}", s.checks);
}

#[test]
fn second_signature_does_not_count_as_edit() {
    let rep = verify_pdf(TWO, &trusting_test_ca()).unwrap();
    assert_eq!(rep.signatures.len(), 2);
    let (first, second) = (&rep.signatures[0], &rep.signatures[1]);
    assert_eq!(first.signer.as_ref().unwrap().subject_cn, "Người Ký Thử RSA");
    assert_eq!(second.signer.as_ref().unwrap().subject_cn, "Người Ký Thử ECDSA");
    assert_eq!(state(first, "Phạm vi"), CheckState::Pass);
    assert!(first.checks.iter().any(|c| c.detail.contains("1 chữ ký")), "{:#?}", first.checks);
    assert!(second.checks.iter().any(|c| c.detail == "Chữ ký phủ toàn bộ tài liệu"));
    assert_eq!(second.algorithm.as_deref(), Some("ECDSA SHA-256"));
    for s in &rep.signatures {
        assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
    }
}

#[test]
fn ecdsa_with_timestamp() {
    let s = &verify_pdf(PADES_EC_TSA, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
    assert_eq!(s.format, "PAdES B-T");
    let ts = s.timestamp.as_ref().expect("có dấu thời gian");
    assert!(ts.problem.as_deref().is_none_or(|p| !p.contains("không khớp")), "{ts:?}");
    assert!(ts.tsa.contains("DigiCert"), "{}", ts.tsa);
}

#[test]
fn pkcs7_compatible_format() {
    let s = &verify_pdf(PKCS7, &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(s.format, "PKCS#7");
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
}

#[test]
fn detached_p7s_with_vgca_timestamp() {
    let rep = verify_cms(P7S, Some(TXT), &trusting_test_ca()).unwrap();
    let s = &rep.signatures[0];
    assert_eq!(s.kind, SignatureKind::Cms);
    assert_eq!(state(s, "Toàn vẹn"), CheckState::Pass);
    assert_eq!(s.format, "CAdES-T");
    let ts = s.timestamp.as_ref().expect("dấu thời gian VGCA");
    // TSA của Ban Cơ yếu: chuỗi tới RootCA chuyên dùng Chính phủ G2 — gốc Mộc tin cậy sẵn.
    assert!(ts.trusted, "{ts:?}");
    assert_eq!(state(s, "Dấu thời gian"), CheckState::Pass);

    let mut other = TXT.to_vec();
    other.push(b'!');
    let bad = &verify_cms(P7S, Some(&other), &trusting_test_ca()).unwrap().signatures[0];
    assert_eq!(bad.verdict, Verdict::Invalid);
    assert!(verify_cms(P7S, None, &trusting_test_ca()).is_err(), "chữ ký rời cần tệp gốc");
}

/// Cập nhật tăng dần ghi lại trang 1 (như khi ai đó sửa nội dung sau khi ký).
fn append_page_edit(pdf: &[u8]) -> Vec<u8> {
    let doc = lopdf::Document::load_mem(pdf).unwrap();
    let page = *doc.get_pages().get(&1).unwrap();
    let size = doc.trailer.get(b"Size").unwrap().as_i64().unwrap();
    let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let text = String::from_utf8_lossy(pdf);
    let prev: usize = text.rsplit("startxref").next().unwrap().split_whitespace().next().unwrap().parse().unwrap();
    let mut out = pdf.to_vec();
    let obj_at = out.len();
    out.extend_from_slice(
        format!("{} {} obj\n<</Type /Page /Parent 2 0 R /MediaBox [0 0 100 100]>>\nendobj\n", page.0, page.1)
            .as_bytes(),
    );
    let xref_at = out.len();
    out.extend_from_slice(
        format!(
            "xref\n{} 1\n{obj_at:010} {:05} n \ntrailer\n<</Size {size} /Root {} {} R /Prev {prev}>>\nstartxref\n{xref_at}\n%%EOF\n",
            page.0, page.1, root.0, root.1
        )
        .as_bytes(),
    );
    out
}

/// Cập nhật tăng dần ghi đè luồng nội dung của trang 1 (đối tượng Page không đổi)
/// kèm một ghi chú chứa "/DSS".
fn append_content_edit(pdf: &[u8]) -> Vec<u8> {
    let doc = lopdf::Document::load_mem(pdf).unwrap();
    let page = *doc.get_pages().get(&1).unwrap();
    let content = doc.get_page_contents(page)[0];
    let size = doc.trailer.get(b"Size").unwrap().as_i64().unwrap();
    let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let text = String::from_utf8_lossy(pdf);
    let prev: usize = text.rsplit("startxref").next().unwrap().split_whitespace().next().unwrap().parse().unwrap();
    let data = "1 0 0 rg 0 0 600 800 re f";
    let mut out = pdf.to_vec();
    let obj_at = out.len();
    out.extend_from_slice(
        format!(
            "{} {} obj\n<</Length {}>>\nstream\n{data}\nendstream\nendobj\n% /DSS\n",
            content.0,
            content.1,
            data.len()
        )
        .as_bytes(),
    );
    let xref_at = out.len();
    out.extend_from_slice(
        format!(
            "xref\n{} 1\n{obj_at:010} {:05} n \ntrailer\n<</Size {size} /Root {} {} R /Prev {prev}>>\nstartxref\n{xref_at}\n%%EOF\n",
            content.0, content.1, root.0, root.1
        )
        .as_bytes(),
    );
    out
}

#[test]
fn pdf_without_signature() {
    let mut doc = lopdf::Document::with_version("1.7");
    let pages = doc.new_object_id();
    doc.objects.insert(pages, lopdf::dictionary! { "Type" => "Pages", "Kids" => vec![], "Count" => 0 }.into());
    let catalog = doc.add_object(lopdf::dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    let mut plain = Vec::new();
    doc.save_to(&mut plain).unwrap();
    let rep = verify_pdf(&plain, &VerifyOptions::default()).unwrap();
    assert!(rep.signatures.is_empty());
    assert_eq!(rep.verdict(), None);
    assert!(!rep.notes.is_empty());
}
