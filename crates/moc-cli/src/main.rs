//! `moc-cli` — ký số tài liệu từ dòng lệnh.
//!
//! ```text
//! moc-cli list
//! moc-cli sign hop-dong.pdf --cert 1 --stamp
//! moc-cli sign bao-cao.docx --pfx chu-ky.pfx
//! moc-cli tsa http://timestamp.digicert.com
//! ```

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use moc_core::cms::{TSA_PRESETS, timestamp};
use moc_core::keystore::{self, Identity};
use moc_core::{PdfFormat, PdfSignOptions, Settings, StampPlacement};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "moc-cli", version, about = "Ký số tài liệu: PDF (PAdES) và tệp bất kỳ (.p7s)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Liệt kê chứng thư ký được trên máy (USB Token, kho Windows, PFX đã thêm).
    List,
    /// Ký một hoặc nhiều tệp.
    Sign(SignArgs),
    /// Thử xin dấu thời gian từ một máy chủ TSA.
    Tsa {
        /// Địa chỉ máy chủ; bỏ trống để thử tất cả máy chủ gợi ý.
        url: Option<String>,
    },
    /// Xem thông tin một tệp PDF (số trang, số chữ ký).
    Inspect { file: PathBuf },
    /// Dựng chuỗi chứng thư (tải CA cấp trên qua AIA) cho một tệp .cer/.crt.
    Chain { cert: PathBuf },
}

#[derive(clap::Args)]
struct SignArgs {
    /// Tệp cần ký.
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Chứng thư: số thứ tự trong `list`, hoặc một phần thumbprint / tên.
    #[arg(long, short)]
    cert: Option<String>,
    /// Đường ký khi một chứng thư truy cập được nhiều cách.
    #[arg(long, value_enum)]
    via: Option<Via>,
    /// Ký bằng tệp PFX thay vì chứng thư trên máy.
    #[arg(long, conflicts_with = "cert")]
    pfx: Option<PathBuf>,
    /// Đọc PIN/mật khẩu từ biến môi trường này thay vì hỏi.
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,
    /// Máy chủ dấu thời gian (mặc định theo cài đặt của ứng dụng).
    #[arg(long, conflicts_with = "no_tsa")]
    tsa: Option<String>,
    /// Không đóng dấu thời gian.
    #[arg(long)]
    no_tsa: bool,
    /// Hiển thị con dấu ở góc dưới phải trang cuối.
    #[arg(long)]
    stamp: bool,
    /// Kiểu chữ ký PDF.
    #[arg(long, value_enum, default_value_t = Format::Pades)]
    format: Format,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    location: Option<String>,
    /// Thư mục ghi tệp đã ký (mặc định: cạnh tệp gốc).
    #[arg(long, short)]
    out_dir: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Via {
    /// Driver đăng ký vào kho Windows (hộp thoại PIN của hãng).
    Store,
    /// Thư viện PKCS#11 của token (PIN nhập trên terminal).
    Pkcs11,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Pades,
    Pkcs7,
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("lỗi: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::List => list(),
        Command::Sign(a) => sign(a),
        Command::Tsa { url } => tsa(url),
        Command::Chain { cert } => chain(cert),
        Command::Inspect { file } => {
            let info = moc_core::pdf::inspect(&std::fs::read(&file)?)?;
            println!("{} trang, {} chữ ký", info.pages.len(), info.signature_count);
            Ok(())
        }
    }
}

fn list() -> Result<()> {
    let d = keystore::discover(&Settings::load());
    if d.identities.is_empty() {
        println!("Không tìm thấy chứng thư nào. Đã cắm USB Token và cài driver của nhà cung cấp chưa?");
    }
    for (i, id) in d.identities.iter().enumerate() {
        let c = &id.cert;
        println!("[{}] {}  ({})", i + 1, c.subject_cn, c.vendor.short());
        if let Some(sid) = &c.subject_id {
            println!("    Mã định danh : {sid}");
        }
        println!("    Nhà cung cấp : {}", c.issuer_cn);
        for (j, s) in id.sources().enumerate() {
            let head = if j == 0 { "Ký qua       " } else { "  hoặc       " };
            println!("    {head}: {} — {}", s.route_label(), s.detail());
        }
        println!("    Khoá         : {}", c.key.label());
        println!(
            "    Hiệu lực     : {} → {}{}",
            c.not_before.format("%d/%m/%Y"),
            c.not_after.format("%d/%m/%Y"),
            if c.is_valid_now() { String::new() } else { "  (HẾT HẠN)".into() }
        );
        println!("    Thumbprint   : {}", c.thumbprint);
    }
    for w in d.warnings {
        println!("! {w}");
    }
    Ok(())
}

fn pick(selector: Option<&str>, ids: Vec<Identity>) -> Result<Identity> {
    let Some(sel) = selector else {
        let valid: Vec<_> = ids.into_iter().filter(|i| i.cert.is_valid_now()).collect();
        return match valid.len() {
            0 => bail!("không có chứng thư còn hiệu lực — chạy `moc-cli list` để xem"),
            1 => Ok(valid.into_iter().next().unwrap()),
            n => bail!("có {n} chứng thư, hãy chọn bằng --cert (xem `moc-cli list`)"),
        };
    };
    if let Ok(n) = sel.parse::<usize>() {
        return ids.into_iter().nth(n.wrapping_sub(1)).ok_or_else(|| anyhow!("không có chứng thư số {n}"));
    }
    let needle = sel.to_lowercase();
    ids.into_iter()
        .find(|i| {
            i.cert.thumbprint.to_lowercase().starts_with(&needle) || i.cert.subject_cn.to_lowercase().contains(&needle)
        })
        .ok_or_else(|| anyhow!("không tìm thấy chứng thư khớp “{sel}”"))
}

fn secret_for(prompt: &str, env: Option<&str>) -> Result<String> {
    if let Some(var) = env {
        return std::env::var(var).with_context(|| format!("biến môi trường {var} chưa đặt"));
    }
    Ok(rpassword::prompt_password(format!("{prompt}: "))?)
}

fn sign(a: SignArgs) -> Result<()> {
    let mut settings = Settings::load();
    if let Some(dir) = &a.out_dir {
        settings.output_dir = Some(dir.clone());
    }

    let (identity, secret) = match &a.pfx {
        Some(pfx) => {
            let pw = secret_for("Mật khẩu tệp PFX", a.secret_env.as_deref())?;
            (keystore::pfx::load_pfx(pfx, &pw)?, Some(pw))
        }
        None => {
            let mut id = pick(a.cert.as_deref(), keystore::discover(&settings).identities)?;
            if let Some(via) = a.via {
                let kind = match via {
                    Via::Store => moc_core::SourceKind::Store,
                    Via::Pkcs11 => moc_core::SourceKind::Pkcs11,
                };
                if !id.use_source(kind) {
                    bail!("chứng thư này không truy cập được qua đường đã chọn");
                }
            }
            let secret = match id.source.secret_prompt() {
                Some(p) => Some(secret_for(p, a.secret_env.as_deref())?),
                None => None, // Kho Windows: driver của hãng tự hỏi PIN.
            };
            (id, secret)
        }
    };
    let mut identity = identity;
    match identity.complete_chain() {
        Ok(0) => {}
        Ok(n) => println!("Đã tải thêm {n} chứng thư CA để nhúng đủ chuỗi"),
        Err(e) => eprintln!("! chưa dựng đủ chuỗi chứng thư: {e:#}"),
    }
    println!("Người ký : {} — {}", identity.cert.subject_cn, identity.cert.issuer_cn);

    let tsa_url = if a.no_tsa { None } else { a.tsa.clone().or_else(|| settings.tsa().map(str::to_owned)) };
    let opts = PdfSignOptions {
        reason: a.reason.clone().unwrap_or_else(|| settings.reason.clone()),
        location: a.location.clone().unwrap_or_else(|| settings.location.clone()),
        contact: settings.contact.clone(),
        stamp: a.stamp.then_some(StampPlacement { page: usize::MAX, x: 0.52, y: 0.84, w: 0.4, h: 0.09 }),
        time: chrono::Local::now(),
        tsa_url,
        format: match a.format {
            Format::Pades => PdfFormat::Pades,
            Format::Pkcs7 => PdfFormat::Pkcs7,
        },
    };

    let mut signer = keystore::open(&identity, secret.as_deref())?;
    let mut failed = 0;
    for file in &a.files {
        let mut o = opts.clone();
        if let Some(s) = &mut o.stamp
            && moc_core::is_pdf(file)
        {
            let n = moc_core::pdf::inspect(&std::fs::read(file)?)?.pages.len();
            s.page = n.saturating_sub(1);
        }
        match moc_core::sign_file(file, &identity, signer.as_mut(), &o, &settings) {
            Ok(r) => {
                let ts = r.timestamp.map(|t| {
                    format!("  · dấu thời gian {}", t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S"))
                });
                println!("✓ {}{}", r.output.display(), ts.unwrap_or_default());
            }
            Err(e) => {
                failed += 1;
                eprintln!("✗ {}: {e:#}", file.display());
            }
        }
    }
    if failed > 0 {
        bail!("{failed}/{} tệp ký không thành công", a.files.len());
    }
    Ok(())
}

fn tsa(url: Option<String>) -> Result<()> {
    let urls: Vec<String> = match url {
        Some(u) => vec![u],
        None => TSA_PRESETS.iter().map(|(_, u)| (*u).to_owned()).collect(),
    };
    let mut ok = 0;
    for u in &urls {
        let t0 = std::time::Instant::now();
        match timestamp::request(u, b"moc-cli tsa probe") {
            Ok(ts) => {
                ok += 1;
                println!(
                    "✓ {u}  {}  ({} byte, {} ms)",
                    ts.time.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S"),
                    ts.token.len(),
                    t0.elapsed().as_millis()
                );
            }
            Err(e) => println!("✗ {u}  {e:#}"),
        }
    }
    if ok == 0 {
        bail!("không máy chủ nào trả lời");
    }
    Ok(())
}

fn chain(path: PathBuf) -> Result<()> {
    let bytes = std::fs::read(&path)?;
    let der = if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8_lossy(&bytes);
        let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        decode_b64(&b64).ok_or_else(|| anyhow!("PEM hỏng"))?
    } else {
        bytes
    };
    let mut chain = Vec::new();
    let res = moc_core::x509::complete_chain(&der, &mut chain);
    for c in std::iter::once(&der).chain(chain.iter()) {
        let info = moc_core::CertInfo::parse(c)?;
        println!("{}  ←  {}  [{}]", info.subject_cn, info.issuer_cn, info.vendor.short());
    }
    res.map(|_| ())
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|c| *c != b'=') {
        buf = buf << 6 | T.iter().position(|t| *t == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}
