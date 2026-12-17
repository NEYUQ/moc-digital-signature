//! `moc-cli` — ký số tài liệu từ dòng lệnh.
//!
//! ```text
//! moc-cli list
//! moc-cli sign hop-dong.pdf --cert 1 --stamp
//! moc-cli sign bao-cao.docx --pfx chu-ky.pfx
//! moc-cli sign hop-dong.pdf --ltv --tsa-auto
//! moc-cli sign mat.pdf --pdf-password-env MAT_KHAU_PDF
//! moc-cli tsa http://timestamp.digicert.com
//! moc-cli revocation chung-thu.cer
//! moc-cli verify hop-dong_signed.pdf bao-cao.docx.p7s
//! ```

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use moc_core::cms::timestamp;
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
    Sign(Box<SignArgs>),
    /// Thử xin dấu thời gian từ một máy chủ TSA.
    Tsa {
        /// Địa chỉ máy chủ; bỏ trống để thử tất cả máy chủ gợi ý.
        url: Option<String>,
    },
    /// Xem thông tin một tệp PDF (số trang, số chữ ký, mã hoá).
    Inspect {
        file: PathBuf,
        /// Đọc mật khẩu PDF từ biến môi trường này.
        #[arg(long, value_name = "VAR")]
        password_env: Option<String>,
    },
    /// Kiểm trạng thái thu hồi (OCSP, CRL) của một chứng thư .cer/.crt.
    Revocation { cert: PathBuf },
    /// Dựng chuỗi chứng thư (tải CA cấp trên qua AIA) cho một tệp .cer/.crt.
    Chain { cert: PathBuf },
    /// Kiểm tra chữ ký: PDF đã ký, chữ ký rời .p7s (tệp gốc cùng tên, bỏ đuôi .p7s).
    ///
    /// Mã thoát: 0 hợp lệ, 2 không hợp lệ, 3 chưa xác định, 1 lỗi.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
struct VerifyArgs {
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Không dùng mạng (không hỏi OCSP/CRL, không tải CA thiếu).
    #[arg(long)]
    offline: bool,
    /// Tin cậy thêm CA gốc này (.cer/.crt/.pem) — CA nội bộ. Dùng nhiều lần được.
    #[arg(long, value_name = "TỆP")]
    ca: Vec<PathBuf>,
    /// Đọc mật khẩu mở PDF từ biến môi trường này.
    #[arg(long, value_name = "VAR")]
    password_env: Option<String>,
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
    /// Tự chọn TSA theo nhà cung cấp chứng thư (VGCA → TSA VGCA).
    #[arg(long, conflicts_with_all = ["tsa", "no_tsa"])]
    tsa_auto: bool,
    /// Nhúng OCSP/CRL vào PDF (PAdES B-LT); mặc định theo cài đặt.
    #[arg(long)]
    ltv: bool,
    /// Không nhúng dữ liệu thu hồi.
    #[arg(long, conflicts_with = "ltv")]
    no_ltv: bool,
    /// Đọc mật khẩu mở PDF (tệp có mật khẩu) từ biến môi trường này.
    #[arg(long, value_name = "VAR")]
    pdf_password_env: Option<String>,
    /// Hiển thị con dấu ở góc dưới phải trang cuối.
    #[arg(long)]
    stamp: bool,
    /// Kiểu con dấu (mặc định: theo cài đặt của ứng dụng).
    #[arg(long, value_enum, requires = "stamp")]
    layout: Option<Layout>,
    /// Ảnh chữ ký tay PNG/JPEG (mặc định: ảnh đã gắn cho chứng thư trong ứng dụng).
    #[arg(long, value_name = "ẢNH", requires = "stamp")]
    signature_image: Option<PathBuf>,
    /// Ảnh con dấu tổ chức PNG/JPEG (mặc định: ảnh đã gắn cho chứng thư).
    #[arg(long, value_name = "ẢNH", requires = "stamp")]
    seal_image: Option<PathBuf>,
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
    // Tiến trình con giữ thư viện PKCS#11 (xem moc_core::keystore::pkcs11_host).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = keystore::pkcs11_host::run_host(&args) {
        std::process::exit(code);
    }
    keystore::pkcs11_host::enable_isolation();
    let cli = Cli::parse();
    if let Command::Verify(a) = cli.command {
        std::process::exit(match verify(a) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("lỗi: {e:#}");
                1
            }
        });
    }
    if let Err(e) = run(cli) {
        eprintln!("lỗi: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::List => list(),
        Command::Sign(a) => sign(*a),
        Command::Tsa { url } => tsa(url),
        Command::Chain { cert } => chain(cert),
        Command::Revocation { cert } => revocation(cert),
        Command::Verify(_) => unreachable!("xử lý trong main"),
        Command::Inspect { file, password_env } => {
            let pw = password_env.map(|v| std::env::var(&v).with_context(|| format!("biến môi trường {v} chưa đặt")));
            let pw = pw.transpose()?;
            let info = moc_core::pdf::inspect_with_password(&std::fs::read(&file)?, pw.as_deref())?;
            println!(
                "{} trang, {} chữ ký{}",
                info.pages.len(),
                info.signature_count,
                if info.encrypted { ", có mã hoá" } else { "" }
            );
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

#[derive(Clone, Copy, ValueEnum)]
enum Layout {
    /// Khung chữ có vạch đỏ son.
    Text,
    /// Ảnh chữ ký tay + thông tin.
    Signature,
    /// Ảnh chữ ký + con dấu trùm 1/3 bên trái + thông tin.
    Seal,
    /// Chỉ ảnh, không có chữ.
    Image,
}

/// Mẫu con dấu: kiểu và dòng thông tin theo cài đặt, ảnh theo tham số hoặc
/// ảnh đã gắn cho chứng thư.
fn appearance(a: &SignArgs, settings: &Settings, identity: &Identity) -> Result<moc_core::StampAppearance> {
    use moc_core::config::StampImageKind;
    let mut style = settings.stamp_style.clone();
    if let Some(l) = a.layout {
        style.layout = match l {
            Layout::Text => moc_core::StampLayout::Text,
            Layout::Signature => moc_core::StampLayout::SignatureText,
            Layout::Seal => moc_core::StampLayout::SealSignatureText,
            Layout::Image => moc_core::StampLayout::ImageOnly,
        };
        style.size = None;
    }
    let image = |arg: &Option<PathBuf>, kind| -> Result<_> {
        Ok(match arg {
            Some(p) => Some(std::sync::Arc::new(moc_core::StampImage::load(p)?)),
            None => settings.stamp_image(&identity.cert.thumbprint, kind),
        })
    };
    let ap = moc_core::StampAppearance {
        signature: image(&a.signature_image, StampImageKind::Signature)?,
        seal: image(&a.seal_image, StampImageKind::Seal)?,
        style,
    };
    if ap.style.layout.uses_signature() && ap.signature.is_none() && ap.seal.is_none() {
        eprintln!("! kiểu con dấu cần ảnh nhưng chưa có ảnh nào — dùng kiểu chỉ chữ");
    }
    Ok(ap)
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

    if a.tsa_auto {
        settings.tsa_by_vendor = true;
        settings.timestamp = true;
    }
    let tsa_url = if a.no_tsa { None } else { a.tsa.clone().or_else(|| settings.tsa_for(&identity.cert)) };
    if let Some(u) = &tsa_url {
        println!("Dấu thời gian: {}", settings.tsa_name(u));
    }
    let password = match &a.pdf_password_env {
        Some(v) => Some(std::env::var(v).with_context(|| format!("biến môi trường {v} chưa đặt"))?),
        None => None,
    };
    let opts = PdfSignOptions {
        reason: a.reason.clone().unwrap_or_else(|| settings.reason.clone()),
        location: a.location.clone().unwrap_or_else(|| settings.location.clone()),
        contact: settings.contact.clone(),
        stamp: a.stamp.then_some(StampPlacement { page: usize::MAX, x: 0., y: 0., w: 0., h: 0. }),
        appearance: if a.stamp { appearance(&a, &settings, &identity)? } else { Default::default() },
        time: chrono::Local::now(),
        tsa_url,
        format: match a.format {
            Format::Pades => PdfFormat::Pades,
            Format::Pkcs7 => PdfFormat::Pkcs7,
        },
        ltv: (settings.ltv || a.ltv) && !a.no_ltv,
        password,
    };

    let mut signer = keystore::open(&identity, secret.as_deref())?;
    let mut failed = 0;
    for file in &a.files {
        let mut o = opts.clone();
        if let Some(s) = &mut o.stamp
            && moc_core::is_pdf(file)
        {
            let n = moc_core::pdf::inspect_with_password(&std::fs::read(file)?, o.password.as_deref())?.pages.len();
            s.page = n.saturating_sub(1);
        }
        match moc_core::sign_file(file, &identity, signer.as_mut(), &o, &settings) {
            Ok(r) => {
                let ts = r.timestamp.map(|t| {
                    format!("  · dấu thời gian {}", t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S"))
                });
                println!("✓ {}{}", r.output.display(), ts.unwrap_or_default());
                if let Some(l) = &r.ltv {
                    println!("  · {}", l.summary());
                    for m in &l.missing {
                        println!("    ! {m}");
                    }
                }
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
        None => Settings::load().known_tsa().into_iter().map(|(_, u)| u).collect(),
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

fn read_cert(path: &PathBuf) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)?;
    Ok(if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8_lossy(&bytes);
        let b64: String =
            text.lines().take_while(|l| !l.starts_with("-----END")).filter(|l| !l.starts_with("-----")).collect();
        decode_b64(&b64).ok_or_else(|| anyhow!("PEM hỏng"))?
    } else {
        bytes
    })
}

fn revocation(path: PathBuf) -> Result<()> {
    let der = read_cert(&path)?;
    let mut pool = vec![der.clone()];
    if let Err(e) = moc_core::x509::complete_chain(&der, &mut pool) {
        eprintln!("! chưa dựng đủ chuỗi: {e:#}");
    }
    let vd = moc_core::x509::revocation::collect(&pool, &pool)?;
    for c in &pool {
        let info = moc_core::CertInfo::parse(c)?;
        println!("{}  [{}]", info.subject_cn, info.vendor.short());
    }
    println!("{} OCSP, {} CRL, {} chứng thư", vd.ocsps.len(), vd.crls.len(), vd.certs.len());
    for m in &vd.missing {
        println!("! {m}");
    }
    Ok(())
}

fn chain(path: PathBuf) -> Result<()> {
    let der = read_cert(&path)?;
    let mut chain = Vec::new();
    let res = moc_core::x509::complete_chain(&der, &mut chain);
    for c in std::iter::once(&der).chain(chain.iter()) {
        let info = moc_core::CertInfo::parse(c)?;
        println!("{}  ←  {}  [{}]", info.subject_cn, info.issuer_cn, info.vendor.short());
    }
    res.map(|_| ())
}

fn verify(a: VerifyArgs) -> Result<i32> {
    use moc_core::verify::{CheckState, Verdict, VerifyOptions, verify_path};
    let password = a
        .password_env
        .map(|v| std::env::var(&v).with_context(|| format!("biến môi trường {v} chưa đặt")))
        .transpose()?;
    let extra_roots = a.ca.iter().map(read_cert).collect::<Result<Vec<_>>>()?;
    let opts = VerifyOptions { online: !a.offline, extra_roots, password };
    let local = |t: chrono::DateTime<chrono::Utc>| t.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S");
    let mut worst: Option<Verdict> = None;
    let mut errors = false;
    for file in &a.files {
        let rep = match verify_path(file, &opts) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}: lỗi: {e:#}", file.display());
                errors = true;
                continue;
            }
        };
        println!("{} — {} chữ ký", file.display(), rep.signatures.len());
        for n in &rep.notes {
            println!("  {n}");
        }
        for (i, s) in rep.signatures.iter().enumerate() {
            let mark = match s.verdict {
                Verdict::Valid => "✓",
                Verdict::Indeterminate => "?",
                Verdict::Invalid => "✗",
            };
            println!("\n  [{}] {mark} {} — {}", i + 1, s.verdict.label(), s.signer_name());
            if let Some(c) = &s.signer {
                println!("      Cấp bởi    : {}", c.issuer_cn);
                if let Some(id) = &c.subject_id {
                    println!("      Định danh  : {id}");
                }
            }
            let alg = s.algorithm.as_deref().map(|a| format!(" · {a}")).unwrap_or_default();
            println!("      Kiểu       : {}{alg}", s.format);
            if let Some(f) = &s.field {
                let page = s.page.map(|p| format!(" (trang {p})")).unwrap_or_default();
                println!("      Trường     : {f}{page}");
            }
            if let Some(t) = s.claimed_time {
                println!("      Giờ khai   : {}", local(t));
            }
            for (k, v) in [("Lý do", &s.reason), ("Nơi ký", &s.location), ("Liên hệ", &s.contact)] {
                if let Some(v) = v {
                    println!("      {k:<10} : {v}");
                }
            }
            for c in &s.checks {
                let m = match c.state {
                    CheckState::Pass => "✓",
                    CheckState::Info => "·",
                    CheckState::Warn => "!",
                    CheckState::Fail => "✗",
                };
                println!("      {m} {:<13} {}", c.label, c.detail);
            }
            if s.verdict != Verdict::Valid && !s.checks.iter().any(|c| c.detail == s.summary) {
                println!("      → {}", s.summary);
            }
            worst = worst.max(Some(s.verdict));
        }
        println!();
    }
    Ok(match (errors, worst) {
        (true, _) => 1,
        (false, Some(Verdict::Invalid)) => 2,
        (false, Some(Verdict::Indeterminate)) => 3,
        (false, None) => 3,
        (false, Some(Verdict::Valid)) => 0,
    })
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
