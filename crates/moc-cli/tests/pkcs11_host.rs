//! Tiến trình con giữ thư viện PKCS#11: nói đúng giao thức, lỗi của thư
//! viện quay về thành lời nhắn thay vì làm sập tiến trình cha.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn frame(json: &str) -> Vec<u8> {
    let mut v = (json.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(json.as_bytes());
    v
}

#[test]
fn host_reports_bad_library_and_exits_when_stdin_closes() {
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    let not_pkcs11 = std::path::Path::new(&windir).join("System32").join("kernel32.dll");
    let mut child = Command::new(env!("CARGO_BIN_EXE_moc-cli"))
        .arg("--pkcs11-host")
        .arg(&not_pkcs11)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&frame("\"List\"")).unwrap();
    stdin
        .write_all(&frame(r#"{"Sign":{"digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}}"#))
        .unwrap();
    drop(stdin);
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(child.wait().unwrap().success());

    let mut replies = Vec::new();
    let mut rest = out.as_slice();
    while rest.len() >= 4 {
        let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        replies.push(String::from_utf8(rest[4..4 + n].to_vec()).unwrap());
        rest = &rest[4 + n..];
    }
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(replies[0].contains("Error") && replies[0].contains("PKCS#11"), "{}", replies[0]);
    assert!(replies[1].contains("chưa mở phiên ký"), "{}", replies[1]);
}
