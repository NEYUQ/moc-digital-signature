//! Kết xuất trang PDF thành ảnh PNG bằng bộ dựng PDF có sẵn của Windows
//! (Windows.Data.Pdf) — không cần kèm pdfium.
//!
//! **Chỉ gọi [`render_page`] trong tiến trình riêng.** Windows.Data.Pdf vẽ
//! bằng Direct2D/Direct3D; nạp nó vào cùng tiến trình với một ứng dụng GPU
//! (GPUI) làm tiến trình kẹt trong driver đồ hoạ khi thoát — một luồng quay
//! 100% CPU và không thể tắt kể cả bằng TerminateProcess. Ứng dụng dùng
//! [`render_page_isolated`]: tự gọi lại tệp chạy của mình với
//! [`WORKER_FLAG`], tiến trình con vẽ xong ghi PNG ra stdout rồi thoát.

use anyhow::{Context, Result};
use std::path::Path;
use windows::Data::Pdf::{PdfDocument, PdfPageRenderOptions};
use windows::Storage::StorageFile;
use windows::Storage::Streams::{Buffer, DataReader, InMemoryRandomAccessStream, InputStreamOptions};
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
use windows::core::HSTRING;

pub struct RenderedPage {
    pub png: Vec<u8>,
    pub page_count: u32,
    /// Kích thước trang như người dùng nhìn thấy (đã tính /Rotate), đơn vị DIP.
    pub width: f32,
    pub height: f32,
}

pub fn render_page(path: &Path, page: u32, width_px: u32, password: Option<&str>) -> Result<RenderedPage> {
    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut p = abs.display().to_string();
    if let Some(stripped) = p.strip_prefix(r"\\?\") {
        p = stripped.to_string();
    }
    let file = StorageFile::GetFileFromPathAsync(&HSTRING::from(p))?.join()?;
    let doc = match password.filter(|p| !p.is_empty()) {
        Some(pw) => PdfDocument::LoadFromFileWithPasswordAsync(&file, &HSTRING::from(pw))?.join(),
        None => PdfDocument::LoadFromFileAsync(&file)?.join(),
    }
    .context("Windows không mở được PDF")?;
    let page_count = doc.PageCount()?;
    let pg = doc.GetPage(page.min(page_count.saturating_sub(1)))?;
    let size = pg.Size()?;

    let opts = PdfPageRenderOptions::new()?;
    opts.SetDestinationWidth(width_px)?;
    let stream = InMemoryRandomAccessStream::new()?;
    pg.RenderWithOptionsToStreamAsync(&stream, &opts)?.join()?;

    let len = stream.Size()? as u32;
    let input = stream.GetInputStreamAt(0)?;
    let buf = Buffer::Create(len)?;
    let filled = input.ReadAsync(&buf, len, InputStreamOptions::None)?.join()?;
    let reader = DataReader::FromBuffer(&filled)?;
    let mut png = vec![0u8; filled.Length()? as usize];
    reader.ReadBytes(&mut png)?;

    Ok(RenderedPage { png, page_count, width: size.Width, height: size.Height })
}

/// Tham số dòng lệnh đánh dấu tiến trình con chỉ để vẽ trang.
pub const WORKER_FLAG: &str = "--render-page";

/// Vẽ trang trong tiến trình con `exe WORKER_FLAG <tệp> <trang> <rộng>`.
/// Mật khẩu PDF (nếu có) gửi qua stdin — không lộ trên dòng lệnh.
pub fn render_page_isolated(
    exe: &Path,
    path: &Path,
    page: u32,
    width_px: u32,
    password: Option<&str>,
) -> Result<RenderedPage> {
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = std::process::Command::new(exe)
        .arg(WORKER_FLAG)
        .arg(path)
        .arg(page.to_string())
        .arg(width_px.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("không chạy được tiến trình vẽ trang")?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(password.unwrap_or("").as_bytes());
    } // đóng stdin → tiến trình con đọc hết
    let out = child.wait_with_output().context("tiến trình vẽ trang lỗi")?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("{}", if msg.is_empty() { "tiến trình vẽ trang lỗi".into() } else { msg });
    }
    decode(&out.stdout)
}

/// Điểm vào của tiến trình con. Trả về `Some(mã thoát)` nếu `args` (bỏ tên
/// chương trình) là yêu cầu vẽ trang, `None` nếu không phải.
pub fn run_worker(args: &[String]) -> Option<i32> {
    let [flag, path, page, width] = args else { return None };
    if flag != WORKER_FLAG {
        return None;
    }
    let res = (|| -> Result<Vec<u8>> {
        use std::io::Read;
        let mut password = String::new();
        let _ = std::io::stdin().read_to_string(&mut password);
        let r = render_page(Path::new(path), page.parse()?, width.parse()?, Some(&password))?;
        Ok(encode(&r))
    })();
    Some(match res {
        Ok(bytes) => {
            use std::io::Write;
            let mut o = std::io::stdout().lock();
            if o.write_all(&bytes).and_then(|_| o.flush()).is_ok() { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("{e:#}");
            2
        }
    })
}

// Khuôn dữ liệu: page_count u32 | width f32 | height f32 (little-endian) | PNG.
fn encode(r: &RenderedPage) -> Vec<u8> {
    let mut v = Vec::with_capacity(12 + r.png.len());
    v.extend_from_slice(&r.page_count.to_le_bytes());
    v.extend_from_slice(&r.width.to_le_bytes());
    v.extend_from_slice(&r.height.to_le_bytes());
    v.extend_from_slice(&r.png);
    v
}

fn decode(b: &[u8]) -> Result<RenderedPage> {
    anyhow::ensure!(b.len() > 12 && b[12..].starts_with(b"\x89PNG"), "tiến trình vẽ trang trả dữ liệu sai");
    let n = |i: usize| <[u8; 4]>::try_from(&b[i..i + 4]).unwrap();
    Ok(RenderedPage {
        page_count: u32::from_le_bytes(n(0)),
        width: f32::from_le_bytes(n(4)),
        height: f32::from_le_bytes(n(8)),
        png: b[12..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_protocol_roundtrip() {
        let r = RenderedPage { png: b"\x89PNG....".to_vec(), page_count: 7, width: 595.5, height: 842.0 };
        let d = decode(&encode(&r)).unwrap();
        assert_eq!((d.page_count, d.width, d.height, d.png), (7, 595.5, 842.0, r.png));
        assert!(run_worker(&["--khac".into()]).is_none());
    }
}
