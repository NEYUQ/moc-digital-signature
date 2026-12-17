//! Chạy thư viện PKCS#11 của token trong tiến trình con.
//!
//! Driver token của các hãng hay lỗi: treo trong `C_Initialize`, quay vô
//! hạn khi rút token, hoặc làm sập tiến trình. Nạp thẳng vào Mộc thì một
//! DLL hỏng kéo theo cả ứng dụng. Vì vậy mỗi thư viện được nạp trong một
//! tiến trình con riêng (`exe --pkcs11-host <thư viện>`), nói chuyện qua
//! stdin/stdout; mỗi yêu cầu có hạn giờ — quá hạn thì giết tiến trình con
//! và báo lỗi, Mộc vẫn chạy bình thường.
//!
//! Tệp chạy (moc.exe, moc-cli.exe) phải gọi [`run_host`] ở đầu `main` và
//! [`enable_isolation`] trước khi dò token. Không bật (test, thư viện dùng
//! lại) thì PKCS#11 chạy ngay trong tiến trình như trước.
//!
//! Khuôn tin nhắn: độ dài u32 little-endian + JSON. Mã PIN đi qua ống
//! stdin, không lộ trên dòng lệnh.

use super::RawSigner;
use super::pkcs11::{Pkcs11Signer, TokenCert, list_local};
use crate::x509::KeyAlgorithm;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// Tham số dòng lệnh đánh dấu tiến trình con giữ thư viện PKCS#11.
pub const HOST_FLAG: &str = "--pkcs11-host";

/// Hạn giờ: dò chứng thư (gồm `C_Initialize` — chỗ driver hay treo nhất).
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// Đăng nhập PIN: một số token xử lý chậm.
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
const SIGN_TIMEOUT: Duration = Duration::from_secs(60);
/// Tin nhắn lớn nhất nhận (danh sách chứng thư trên token).
const MAX_FRAME: usize = 16 << 20;

static HOST_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Bật cô lập: từ giờ mọi lần nạp thư viện PKCS#11 chạy trong tiến trình
/// con là chính tệp chạy hiện tại. Tệp chạy phải xử lý [`run_host`].
pub fn enable_isolation() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = HOST_EXE.set(exe);
    }
}

pub(super) fn host_exe() -> Option<&'static Path> {
    HOST_EXE.get().map(PathBuf::as_path)
}

#[derive(Serialize, Deserialize)]
enum Request {
    List,
    Open { slot: u64, key_id: Vec<u8>, pin: String, alg: KeyAlgorithm },
    Sign { digest: [u8; 32] },
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Listed(Vec<TokenCert>),
    Opened,
    Signed(Vec<u8>),
    Error(String),
}

fn write_frame(w: &mut impl Write, value: &impl Serialize) -> std::io::Result<()> {
    let body = serde_json::to_vec(value)?;
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

/// Đọc một tin nhắn; `Ok(None)` khi đầu kia đã đóng ống.
fn read_frame(r: &mut impl Read) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "tin nhắn quá lớn"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

// ---------------------------------------------------------------- tiến trình con

/// Điểm vào của tiến trình con. Trả về `Some(mã thoát)` nếu `args` (bỏ tên
/// chương trình) là yêu cầu chạy host PKCS#11, `None` nếu không phải.
pub fn run_host(args: &[String]) -> Option<i32> {
    let [flag, library] = args else { return None };
    if flag != HOST_FLAG {
        return None;
    }
    let library = PathBuf::from(library);
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut signer: Option<Pkcs11Signer> = None;
    loop {
        let req = match read_frame(&mut input) {
            Ok(Some(b)) => b,
            Ok(None) => return Some(0), // tiến trình cha đã đóng ống — xong việc
            Err(_) => return Some(1),
        };
        let reply = match serde_json::from_slice::<Request>(&req) {
            Err(e) => Reply::Error(format!("yêu cầu sai khuôn: {e}")),
            Ok(Request::List) => match list_local(&library) {
                Ok(v) => Reply::Listed(v),
                Err(e) => Reply::Error(format!("{e:#}")),
            },
            Ok(Request::Open { slot, key_id, pin, alg }) => {
                signer = None; // đăng xuất phiên cũ trước
                match Pkcs11Signer::open(&library, slot, &key_id, Some(&pin), alg) {
                    Ok(s) => {
                        signer = Some(s);
                        Reply::Opened
                    }
                    Err(e) => Reply::Error(format!("{e:#}")),
                }
            }
            Ok(Request::Sign { digest }) => match signer.as_mut() {
                Some(s) => match s.sign_sha256(&digest) {
                    Ok(sig) => Reply::Signed(sig),
                    Err(e) => Reply::Error(format!("{e:#}")),
                },
                None => Reply::Error("chưa mở phiên ký".into()),
            },
        };
        if write_frame(&mut output, &reply).is_err() {
            return Some(1);
        }
    }
}

// ---------------------------------------------------------------- phía Mộc

/// Một tiến trình con đang giữ thư viện PKCS#11.
pub(super) struct Host {
    child: Child,
    stdin: Option<ChildStdin>,
    replies: Receiver<std::io::Result<Option<Vec<u8>>>>,
    library: String,
}

impl Host {
    pub(super) fn start(exe: &Path, library: &Path) -> Result<Self> {
        let mut cmd = Command::new(exe);
        cmd.arg(HOST_FLAG).arg(library).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().context("không chạy được tiến trình giữ thư viện PKCS#11")?;
        let stdin = child.stdin.take();
        let mut stdout = child.stdout.take().context("thiếu ống stdout của tiến trình con")?;
        let (tx, rx) = channel();
        // Luồng đọc riêng để chờ được có hạn giờ (đọc ống thì không có hạn giờ).
        std::thread::spawn(move || {
            loop {
                let r = read_frame(&mut stdout);
                let stop = !matches!(r, Ok(Some(_)));
                if tx.send(r).is_err() || stop {
                    break;
                }
            }
        });
        let library = library.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        Ok(Self { child, stdin, replies: rx, library })
    }

    fn call(&mut self, req: &Request, timeout: Duration) -> Result<Reply> {
        let stdin = self.stdin.as_mut().ok_or_else(|| anyhow!("tiến trình PKCS#11 đã dừng"))?;
        if write_frame(stdin, req).is_err() {
            return Err(self.died());
        }
        match self.replies.recv_timeout(timeout) {
            Ok(Ok(Some(body))) => match serde_json::from_slice(&body)? {
                Reply::Error(e) => Err(anyhow!(e)),
                r => Ok(r),
            },
            Ok(_) | Err(RecvTimeoutError::Disconnected) => Err(self.died()),
            Err(RecvTimeoutError::Timeout) => {
                self.kill();
                bail!(
                    "thư viện PKCS#11 {} không phản hồi sau {} giây — đã dừng nó (thử rút rồi cắm lại token)",
                    self.library,
                    timeout.as_secs()
                )
            }
        }
    }

    /// Tiến trình con đã thoát bất thường: lấy lời nhắn lỗi của nó nếu có.
    fn died(&mut self) -> anyhow::Error {
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && matches!(self.child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.kill();
        let mut msg = String::new();
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_string(&mut msg);
        }
        let msg = msg.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
        let code = self.child.try_wait().ok().flatten().and_then(|s| s.code());
        match (msg.is_empty(), code) {
            (false, _) => anyhow!("thư viện PKCS#11 {} bị lỗi: {msg}", self.library),
            (true, Some(c)) => anyhow!("thư viện PKCS#11 {} làm tiến trình con thoát (mã {c:#x})", self.library),
            (true, None) => anyhow!("thư viện PKCS#11 {} làm tiến trình con dừng đột ngột", self.library),
        }
    }

    fn kill(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub(super) fn list(mut self) -> Result<Vec<TokenCert>> {
        match self.call(&Request::List, LIST_TIMEOUT)? {
            Reply::Listed(v) => Ok(v),
            _ => bail!("tiến trình PKCS#11 trả lời sai"),
        }
    }

    pub(super) fn open(&mut self, slot: u64, key_id: &[u8], pin: &str, alg: KeyAlgorithm) -> Result<()> {
        let req = Request::Open { slot, key_id: key_id.to_vec(), pin: pin.to_string(), alg };
        match self.call(&req, OPEN_TIMEOUT)? {
            Reply::Opened => Ok(()),
            _ => bail!("tiến trình PKCS#11 trả lời sai"),
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // Đóng stdin → tiến trình con đăng xuất token rồi tự thoát. Chờ một
        // chút cho nó dọn dẹp; còn kẹt thì giết.
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Phiên ký qua tiến trình con.
pub(super) struct RemoteSigner {
    host: Host,
    alg: KeyAlgorithm,
}

impl RemoteSigner {
    pub(super) fn new(host: Host, alg: KeyAlgorithm) -> Self {
        Self { host, alg }
    }
}

impl RawSigner for RemoteSigner {
    fn algorithm(&self) -> KeyAlgorithm {
        self.alg
    }

    fn sign_sha256(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        match self.host.call(&Request::Sign { digest: *digest }, SIGN_TIMEOUT)? {
            Reply::Signed(sig) => Ok(sig),
            _ => bail!("tiến trình PKCS#11 trả lời sai"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &Request::Sign { digest: [7; 32] }).unwrap();
        write_frame(&mut buf, &Reply::Error("Mã PIN không đúng".into())).unwrap();
        let mut r = buf.as_slice();
        let a: Request = serde_json::from_slice(&read_frame(&mut r).unwrap().unwrap()).unwrap();
        assert!(matches!(a, Request::Sign { digest } if digest == [7; 32]));
        let b: Reply = serde_json::from_slice(&read_frame(&mut r).unwrap().unwrap()).unwrap();
        assert!(matches!(b, Reply::Error(e) if e == "Mã PIN không đúng"));
        assert!(read_frame(&mut r).unwrap().is_none(), "hết dữ liệu = đầu kia đóng ống");
        assert!(run_host(&["--khac".into(), "x".into()]).is_none());
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut buf = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(b"{}");
        assert!(read_frame(&mut buf.as_slice()).is_err());
    }
}
