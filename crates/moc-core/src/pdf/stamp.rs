//! Mẫu con dấu hiển thị: các dòng thông tin, bố cục khung và ảnh chữ ký tay /
//! con dấu. Bố cục tính ở đây được dùng chung cho bản xem trước trong ứng dụng
//! và luồng vẽ PDF, để màn hình và tệp đã ký luôn khớp nhau.

use crate::x509::CertInfo;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Local};
use image::{DynamicImage, GenericImageView, imageops::FilterType};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Kiểu con dấu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StampLayout {
    /// Khung chữ có vạch đỏ son.
    #[default]
    Text,
    /// Ảnh chữ ký tay bên trái, thông tin bên phải.
    SignatureText,
    /// Ảnh con dấu trùm khoảng 1/3 ảnh chữ ký về bên trái, thông tin bên phải
    /// (theo thể thức chữ ký số của cơ quan, tổ chức).
    SealSignatureText,
    /// Chỉ ảnh chữ ký (và con dấu nếu có), không có chữ.
    ImageOnly,
}

impl StampLayout {
    pub const ALL: [StampLayout; 4] =
        [StampLayout::Text, StampLayout::SignatureText, StampLayout::SealSignatureText, StampLayout::ImageOnly];

    pub fn label(&self) -> &'static str {
        match self {
            StampLayout::Text => "Chỉ chữ",
            StampLayout::SignatureText => "Chữ ký tay",
            StampLayout::SealSignatureText => "Chữ ký + con dấu",
            StampLayout::ImageOnly => "Chỉ ảnh",
        }
    }

    /// Kích thước mặc định (pt) khi chọn kiểu này.
    pub fn default_size(&self) -> (f32, f32) {
        match self {
            StampLayout::Text => (200., 62.),
            StampLayout::SignatureText => (280., 72.),
            StampLayout::SealSignatureText => (320., 96.),
            StampLayout::ImageOnly => (170., 80.),
        }
    }

    pub fn uses_signature(&self) -> bool {
        !matches!(self, StampLayout::Text)
    }

    pub fn uses_seal(&self) -> bool {
        matches!(self, StampLayout::SealSignatureText | StampLayout::ImageOnly)
    }

    pub fn has_text(&self) -> bool {
        !matches!(self, StampLayout::ImageOnly)
    }
}

/// Một dòng thông tin có thể hiện trên con dấu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StampField {
    Name,
    Org,
    Title,
    SubjectId,
    Email,
    Time,
    Reason,
    Location,
    Serial,
    Issuer,
}

impl StampField {
    /// Thứ tự hiển thị.
    pub const ALL: [StampField; 10] = [
        StampField::Name,
        StampField::Org,
        StampField::Title,
        StampField::SubjectId,
        StampField::Email,
        StampField::Time,
        StampField::Reason,
        StampField::Location,
        StampField::Serial,
        StampField::Issuer,
    ];

    pub fn label(&self, lang: LabelLang) -> &'static str {
        let (vi, en, both) = match self {
            StampField::Name => ("Ký bởi", "Signed by", "Ký bởi / Signed by"),
            StampField::Org => ("Tổ chức", "Organization", "Tổ chức / Org."),
            StampField::Title => ("Chức vụ", "Title", "Chức vụ / Title"),
            StampField::SubjectId => ("Mã số", "ID", "Mã số / ID"),
            StampField::Email => ("Email", "Email", "Email"),
            StampField::Time => ("Ngày ký", "Date", "Ngày ký / Date"),
            StampField::Reason => ("Lý do", "Reason", "Lý do / Reason"),
            StampField::Location => ("Nơi ký", "Location", "Nơi ký / Location"),
            StampField::Serial => ("Số serial", "Serial", "Số serial / Serial"),
            StampField::Issuer => ("Cấp bởi", "Issued by", "Cấp bởi / Issued by"),
        };
        match lang {
            LabelLang::Vi => vi,
            LabelLang::En => en,
            LabelLang::Both => both,
        }
    }
}

/// Ngôn ngữ nhãn trên con dấu.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabelLang {
    #[default]
    Vi,
    En,
    Both,
}

impl LabelLang {
    pub const ALL: [LabelLang; 3] = [LabelLang::Vi, LabelLang::En, LabelLang::Both];

    pub fn label(&self) -> &'static str {
        match self {
            LabelLang::Vi => "Tiếng Việt",
            LabelLang::En => "English",
            LabelLang::Both => "Song ngữ",
        }
    }
}

/// Cách ghi thời điểm ký.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DateStyle {
    #[default]
    DateTime,
    DateTimeShort,
    DateOnly,
    Iso,
}

impl DateStyle {
    pub const ALL: [DateStyle; 4] =
        [DateStyle::DateTime, DateStyle::DateTimeShort, DateStyle::DateOnly, DateStyle::Iso];

    pub fn pattern(&self) -> &'static str {
        match self {
            DateStyle::DateTime => "%d/%m/%Y %H:%M:%S",
            DateStyle::DateTimeShort => "%d/%m/%Y %H:%M",
            DateStyle::DateOnly => "%d/%m/%Y",
            DateStyle::Iso => "%Y-%m-%d %H:%M:%S %:z",
        }
    }

    pub fn format(&self, t: &DateTime<Local>) -> String {
        t.format(self.pattern()).to_string()
    }
}

/// Cách trình bày con dấu (lưu trong cài đặt).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StampStyle {
    pub layout: StampLayout,
    /// Các dòng được bật (hiển thị theo thứ tự của `StampField::ALL`).
    pub fields: Vec<StampField>,
    pub lang: LabelLang,
    pub date: DateStyle,
    /// Kích thước khung (pt) người dùng đã kéo giãn; None = mặc định của kiểu.
    pub size: Option<(f32, f32)>,
}

impl Default for StampStyle {
    fn default() -> Self {
        Self {
            layout: StampLayout::Text,
            fields: vec![StampField::Name, StampField::Org, StampField::Time, StampField::Reason],
            lang: LabelLang::Vi,
            date: DateStyle::DateTime,
            size: None,
        }
    }
}

impl StampStyle {
    pub fn has(&self, f: StampField) -> bool {
        self.fields.contains(&f)
    }

    /// Bật/tắt một dòng, giữ thứ tự chuẩn.
    pub fn toggle(&mut self, f: StampField) {
        if self.has(f) {
            self.fields.retain(|x| *x != f);
        } else {
            self.fields.push(f);
            self.fields.sort_by_key(|x| StampField::ALL.iter().position(|y| y == x));
        }
    }

    pub fn size(&self) -> (f32, f32) {
        self.size.unwrap_or_else(|| self.layout.default_size())
    }
}

/// Dữ liệu điền vào các dòng.
#[derive(Clone, Debug)]
pub struct StampInfo {
    pub name: String,
    pub org: Option<String>,
    pub title: Option<String>,
    pub subject_id: Option<String>,
    pub email: Option<String>,
    pub issuer: String,
    pub serial: String,
    pub time: DateTime<Local>,
    pub reason: String,
    pub location: String,
}

impl StampInfo {
    pub fn new(cert: &CertInfo, time: DateTime<Local>, reason: &str, location: &str) -> Self {
        Self {
            name: cert.subject_cn.clone(),
            org: cert.subject_o.clone().filter(|o| *o != cert.subject_cn),
            title: cert.subject_title.clone(),
            subject_id: cert.subject_id.clone(),
            email: cert.subject_email.clone(),
            issuer: cert.issuer_cn.clone(),
            serial: cert.serial_hex.clone(),
            time,
            reason: reason.trim().to_string(),
            location: location.trim().to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StampLine {
    /// Nhãn kèm dấu hai chấm và khoảng trắng, vd. "Ký bởi: ".
    pub label: String,
    pub value: String,
    pub bold: bool,
}

/// Các dòng thông tin theo mẫu; dòng không có dữ liệu được bỏ qua.
pub fn stamp_lines(style: &StampStyle, info: &StampInfo) -> Vec<StampLine> {
    let opt = |v: &Option<String>| v.clone().filter(|s| !s.trim().is_empty());
    let nonempty = |v: &str| Some(v.to_string()).filter(|s| !s.trim().is_empty());
    StampField::ALL
        .iter()
        .filter(|f| style.has(**f))
        .filter_map(|f| {
            let value = match f {
                StampField::Name => nonempty(&info.name),
                StampField::Org => opt(&info.org),
                StampField::Title => opt(&info.title),
                StampField::SubjectId => opt(&info.subject_id),
                StampField::Email => opt(&info.email),
                StampField::Time => Some(style.date.format(&info.time)),
                StampField::Reason => nonempty(&info.reason),
                StampField::Location => nonempty(&info.location),
                StampField::Serial => nonempty(&info.serial),
                StampField::Issuer => nonempty(&info.issuer),
            }?;
            Some(StampLine { label: format!("{}: ", f.label(style.lang)), value, bold: *f == StampField::Name })
        })
        .collect()
}

/// Hình chữ nhật trong khung con dấu (pt, gốc ở góc trên-trái).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

/// Vị trí từng phần của con dấu trong khung `vw × vh` (pt).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct StampBoxes {
    /// Nền giấy nhạt + viền (kiểu chỉ chữ). Kiểu có ảnh để nền trong suốt.
    pub frame: bool,
    /// Vạch đỏ son bên trái (kiểu chỉ chữ).
    pub bar: Option<Rect>,
    pub signature: Option<Rect>,
    pub seal: Option<Rect>,
    pub text: Option<Rect>,
    pub font_size: f32,
    /// Khoảng cách giữa hai dòng.
    pub lead: f32,
}

/// Khoảng cách giữa ảnh và chữ (pt).
const IMAGE_GAP: f32 = 8.;

/// Phần bề rộng tối đa dành cho ảnh khi có chữ bên cạnh.
const IMAGE_SHARE: f32 = 0.42;

/// Chiều cao chữ ký so với con dấu khi có cả hai (dấu thật thường lớn hơn nét ký).
const SIG_IN_SEAL: f32 = 0.62;

/// Độ rộng vạch đỏ son (pt).
pub const BAR_W: f32 = 2.2;

/// Tính bố cục. `sig_aspect`/`seal_aspect` là tỉ lệ rộng/cao của ảnh (None = không có ảnh).
/// Kiểu có ảnh mà chưa có ảnh nào thì dùng bố cục chỉ chữ.
pub fn stamp_layout(
    layout: StampLayout,
    n_lines: usize,
    vw: f32,
    vh: f32,
    sig_aspect: Option<f32>,
    seal_aspect: Option<f32>,
) -> StampBoxes {
    let pad = 6.0_f32.min(vw * 0.06).min(vh * 0.1);
    let sig = sig_aspect.filter(|a| layout.uses_signature() && *a > 0.);
    let seal = seal_aspect.filter(|a| layout.uses_seal() && *a > 0.);
    let images = sig.is_some() || seal.is_some();
    let show_text = n_lines > 0 && (layout.has_text() || !images);

    let n = n_lines.max(1) as f32;
    let font_size = ((vh - 2. * pad) / (n * 1.32)).clamp(4., 11.);
    let mut b = StampBoxes { font_size, lead: font_size * 1.32, ..Default::default() };

    if !images {
        b.frame = true;
        b.bar = Some(Rect { x: pad, y: pad, w: BAR_W, h: vh - 2. * pad });
        let x = pad + BAR_W + 6.;
        b.text = show_text.then_some(Rect { x, y: pad, w: (vw - x - pad).max(0.), h: vh - 2. * pad });
        return b;
    }

    // Nhóm ảnh tính ở chiều cao 1: con dấu bên trái, chữ ký (thấp hơn, căn giữa
    // theo chiều dọc) bắt đầu sao cho con dấu trùm 1/3 chữ ký.
    let sig_h = if seal.is_some() { SIG_IN_SEAL } else { 1. };
    let (sig_x, group_w) = match (seal, sig) {
        (Some(c), Some(s)) => {
            let sw = s * sig_h;
            let sx = (c - sw / 3.).max(0.);
            (sx, c.max(sx + sw))
        }
        (Some(c), None) => (0., c),
        (None, Some(s)) => (0., s),
        (None, None) => unreachable!(),
    };
    let max_w = if show_text { (vw - 2. * pad) * IMAGE_SHARE } else { vw - 2. * pad };
    let h = (vh - 2. * pad).min(max_w / group_w).max(0.);
    let gw = group_w * h;
    let ox = if show_text { pad } else { (vw - gw) / 2. };
    let oy = (vh - h) / 2.;
    b.seal = seal.map(|c| Rect { x: ox, y: oy, w: c * h, h });
    b.signature = sig.map(|s| {
        let sh = sig_h * h;
        Rect { x: ox + sig_x * h, y: oy + (h - sh) / 2., w: s * sh, h: sh }
    });
    if show_text {
        let x = ox + gw + IMAGE_GAP;
        b.text = Some(Rect { x, y: pad, w: (vw - x - pad).max(0.), h: vh - 2. * pad });
    }
    b
}

/// Ảnh chữ ký tay hoặc con dấu đã xử lý: thu nhỏ, bỏ nền trắng, cắt lề trống.
#[derive(Clone, PartialEq)]
pub struct StampImage {
    pub width: u32,
    pub height: u32,
    rgb: Vec<u8>,
    /// Độ trong suốt từng điểm ảnh; None = ảnh đục hoàn toàn.
    alpha: Option<Vec<u8>>,
}

impl std::fmt::Debug for StampImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StampImage({}×{}, alpha: {})", self.width, self.height, self.alpha.is_some())
    }
}

/// Cạnh dài nhất của ảnh nhúng (px) — đủ nét khi in, không làm PDF phình to.
const MAX_SIDE: u32 = 1000;

impl StampImage {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("không đọc được {}", path.display()))?;
        Self::from_bytes(&bytes)
    }

    /// Đọc PNG/JPEG. Ảnh không có kênh trong suốt (ảnh chụp, ảnh quét) được bỏ
    /// nền trắng/sáng để chồng lên văn bản tự nhiên.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let img = image::load_from_memory(bytes).context("ảnh không đúng định dạng PNG hoặc JPEG")?;
        let had_alpha = img.color().has_alpha();
        let img = if img.width().max(img.height()) > MAX_SIDE {
            img.resize(MAX_SIDE, MAX_SIDE, FilterType::Lanczos3)
        } else {
            img
        };
        let mut rgba = img.to_rgba8();
        if !had_alpha || rgba.pixels().all(|p| p[3] == 255) {
            for p in rgba.pixels_mut() {
                let l = 0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32;
                // Sáng hơn 245 → trong suốt hẳn; tối hơn 185 → đục hẳn; giữa thì mờ dần.
                p[3] = (((245. - l) / 60.).clamp(0., 1.) * 255.).round() as u8;
            }
        }
        // Cắt lề trống quanh nét (chừa 2% để nét không sát mép).
        let (w, h) = rgba.dimensions();
        let mut bb: Option<(u32, u32, u32, u32)> = None;
        for (x, y, p) in rgba.enumerate_pixels() {
            if p[3] > 16 {
                bb = Some(match bb {
                    None => (x, y, x, y),
                    Some((a, b, c, d)) => (a.min(x), b.min(y), c.max(x), d.max(y)),
                });
            }
        }
        let Some((x0, y0, x1, y1)) = bb else { bail!("ảnh trống hoặc chỉ có nền trắng") };
        let m = ((x1 - x0).max(y1 - y0) / 50).max(1);
        let (x0, y0) = (x0.saturating_sub(m), y0.saturating_sub(m));
        let (x1, y1) = ((x1 + m).min(w - 1), (y1 + m).min(h - 1));
        let img = DynamicImage::ImageRgba8(rgba).crop_imm(x0, y0, x1 - x0 + 1, y1 - y0 + 1);

        let (width, height) = img.dimensions();
        let rgba = img.to_rgba8();
        let mut rgb = Vec::with_capacity((width * height * 3) as usize);
        let mut alpha = Vec::with_capacity((width * height) as usize);
        for p in rgba.pixels() {
            rgb.extend_from_slice(&p.0[..3]);
            alpha.push(p[3]);
        }
        let alpha = alpha.iter().any(|a| *a != 255).then_some(alpha);
        Ok(Self { width, height, rgb, alpha })
    }

    /// Tỉ lệ rộng/cao.
    pub fn aspect(&self) -> f32 {
        self.width as f32 / self.height.max(1) as f32
    }

    /// PNG (có kênh trong suốt) để ứng dụng hiển thị hoặc lưu lại.
    pub fn to_png(&self) -> Result<Vec<u8>> {
        let mut rgba = Vec::with_capacity((self.width * self.height * 4) as usize);
        for (i, px) in self.rgb.as_chunks::<3>().0.iter().enumerate() {
            rgba.extend_from_slice(px);
            rgba.push(self.alpha.as_ref().map(|a| a[i]).unwrap_or(255));
        }
        let buf = image::RgbaImage::from_raw(self.width, self.height, rgba).context("lỗi nội bộ: kích thước ảnh")?;
        let mut out = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(buf).write_to(&mut out, image::ImageFormat::Png)?;
        Ok(out.into_inner())
    }

    /// Đối tượng PDF: ảnh RGB và (nếu có) mặt nạ trong suốt /SMask, nén Flate.
    pub(crate) fn pdf_objects(&self, mask_id: Option<u32>) -> (Vec<u8>, Option<Vec<u8>>) {
        let stream = |dict: String, data: &[u8]| {
            let z = miniz_oxide::deflate::compress_to_vec_zlib(data, 6);
            let mut v = format!("{dict} /Filter /FlateDecode /Length {} >>\nstream\n", z.len()).into_bytes();
            v.extend_from_slice(&z);
            v.extend_from_slice(b"\nendstream");
            v
        };
        let base = format!(
            "<< /Type /XObject /Subtype /Image /Width {} /Height {} /BitsPerComponent 8",
            self.width, self.height
        );
        let smask = mask_id.map(|id| format!(" /SMask {id} 0 R")).unwrap_or_default();
        let image = stream(format!("{base} /ColorSpace /DeviceRGB{smask}"), &self.rgb);
        let mask = self.alpha.as_ref().map(|a| stream(format!("{base} /ColorSpace /DeviceGray"), a));
        (image, mask)
    }

    pub(crate) fn has_alpha(&self) -> bool {
        self.alpha.is_some()
    }
}

/// Mẫu con dấu kèm ảnh, truyền vào lúc ký.
#[derive(Clone, Debug, Default)]
pub struct StampAppearance {
    pub style: StampStyle,
    pub signature: Option<Arc<StampImage>>,
    pub seal: Option<Arc<StampImage>>,
}

impl StampAppearance {
    /// Bố cục cho khung `vw × vh` với `n_lines` dòng.
    pub fn boxes(&self, n_lines: usize, vw: f32, vh: f32) -> StampBoxes {
        stamp_layout(
            self.style.layout,
            n_lines,
            vw,
            vh,
            self.signature.as_ref().map(|i| i.aspect()),
            self.seal.as_ref().map(|i| i.aspect()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> StampInfo {
        StampInfo {
            name: "Nguyễn Văn A".into(),
            org: Some("Công ty X".into()),
            title: None,
            subject_id: Some("MST:0101".into()),
            email: None,
            issuer: "VNPT-CA".into(),
            serial: "54AB".into(),
            time: chrono::TimeZone::with_ymd_and_hms(&Local, 2026, 12, 16, 9, 5, 7).unwrap(),
            reason: "Phê duyệt".into(),
            location: "  ".into(),
        }
    }

    #[test]
    fn lines_follow_fields_and_skip_empty() {
        let mut st = StampStyle::default();
        st.toggle(StampField::Location); // trống → bỏ qua
        st.toggle(StampField::Serial);
        st.toggle(StampField::Org); // tắt
        let l = stamp_lines(&st, &info());
        let labels: Vec<_> = l.iter().map(|x| x.label.as_str()).collect();
        assert_eq!(labels, ["Ký bởi: ", "Ngày ký: ", "Lý do: ", "Số serial: "]);
        assert!(l[0].bold && !l[1].bold);
        assert_eq!(l[1].value, "16/12/2026 09:05:07");
        st.lang = LabelLang::En;
        st.date = DateStyle::DateOnly;
        let l = stamp_lines(&st, &info());
        assert_eq!((l[0].label.as_str(), l[1].value.as_str()), ("Signed by: ", "16/12/2026"));
    }

    #[test]
    fn toggle_keeps_canonical_order() {
        let mut st = StampStyle { fields: vec![], ..Default::default() };
        for f in [StampField::Reason, StampField::Name, StampField::Time] {
            st.toggle(f);
        }
        assert_eq!(st.fields, [StampField::Name, StampField::Time, StampField::Reason]);
    }

    #[test]
    fn layout_without_images_is_text_frame() {
        let b = stamp_layout(StampLayout::SignatureText, 3, 200., 60., None, None);
        assert!(b.frame && b.bar.is_some() && b.signature.is_none());
        let t = b.text.unwrap();
        assert!(t.x > BAR_W && t.x + t.w <= 200.);
    }

    #[test]
    fn seal_covers_left_third_of_signature() {
        let b = stamp_layout(StampLayout::SealSignatureText, 3, 300., 90., Some(2.0), Some(1.0));
        let (s, c) = (b.signature.unwrap(), b.seal.unwrap());
        assert!(!b.frame && b.bar.is_none());
        assert!((c.x + c.w - s.x - s.w / 3.).abs() < 1e-3, "con dấu phủ đúng 1/3 chữ ký");
        let t = b.text.unwrap();
        assert!(t.x >= s.x + s.w && t.x + t.w <= 300. + 1e-3);
        // Nhóm ảnh không chiếm quá phần dành cho ảnh; con dấu cao hơn chữ ký.
        assert!(s.x + s.w - c.x <= (300. - 2. * 6.) * IMAGE_SHARE + 1e-3);
        assert!(c.h > s.h);
    }

    #[test]
    fn image_only_is_centered_without_text() {
        let b = stamp_layout(StampLayout::ImageOnly, 4, 150., 70., Some(2.5), None);
        let s = b.signature.unwrap();
        assert!(b.text.is_none());
        assert!(((s.x + s.w / 2.) - 75.).abs() < 1e-3 && ((s.y + s.h / 2.) - 35.).abs() < 1e-3);
        assert!(s.w <= 150. && s.h <= 70.);
    }

    #[test]
    fn white_background_is_removed_and_trimmed() {
        // Ảnh 100×40 nền trắng, một nét đen ở giữa.
        let mut img = image::RgbImage::from_pixel(100, 40, image::Rgb([255, 255, 255]));
        for x in 30..70 {
            for y in 18..22 {
                img.put_pixel(x, y, image::Rgb([10, 10, 60]));
            }
        }
        let mut png = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img).write_to(&mut png, image::ImageFormat::Png).unwrap();
        let s = StampImage::from_bytes(png.get_ref()).unwrap();
        assert!(s.has_alpha());
        assert!(s.width < 50 && s.height < 10, "đã cắt lề: {}×{}", s.width, s.height);
        let (img_obj, mask) = s.pdf_objects(Some(9));
        assert!(String::from_utf8_lossy(&img_obj).contains("/SMask 9 0 R"));
        assert!(mask.is_some());
        // Ảnh xuất lại đọc được và giữ kích thước.
        let back = StampImage::from_bytes(&s.to_png().unwrap()).unwrap();
        assert_eq!((back.width, back.height), (s.width, s.height));
    }

    #[test]
    fn blank_image_is_rejected() {
        let img = image::RgbImage::from_pixel(20, 20, image::Rgb([255, 255, 255]));
        let mut png = std::io::Cursor::new(Vec::new());
        DynamicImage::ImageRgb8(img).write_to(&mut png, image::ImageFormat::Png).unwrap();
        assert!(StampImage::from_bytes(png.get_ref()).is_err());
    }
}
