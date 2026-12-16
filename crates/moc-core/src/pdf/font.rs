//! Nhúng font TrueType (đã cắt gọn) vào PDF để con dấu hiển thị đúng
//! tiếng Việt có dấu — font chuẩn Helvetica của PDF không có các ký tự này.

use anyhow::{Context, Result, anyhow};
use std::collections::BTreeMap;
use std::path::PathBuf;
use subsetter::GlyphRemapper;

pub struct FontFace {
    data: Vec<u8>,
    pub name: String,
}

impl FontFace {
    /// Tìm font hệ thống phù hợp (Arial → Tahoma → Segoe UI).
    pub fn system(bold: bool) -> Result<Self> {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
        let dir = PathBuf::from(windir).join("Fonts");
        let candidates: &[(&str, &str)] = if bold {
            &[("arialbd.ttf", "Arial-Bold"), ("tahomabd.ttf", "Tahoma-Bold"), ("segoeuib.ttf", "SegoeUI-Bold")]
        } else {
            &[("arial.ttf", "Arial"), ("tahoma.ttf", "Tahoma"), ("segoeui.ttf", "SegoeUI")]
        };
        for (file, name) in candidates {
            if let Ok(data) = std::fs::read(dir.join(file)) {
                return Ok(Self { data, name: name.to_string() });
            }
        }
        Err(anyhow!("không tìm thấy font Arial/Tahoma/Segoe UI trong {}", dir.display()))
    }

    fn face(&self) -> ttf_parser::Face<'_> {
        ttf_parser::Face::parse(&self.data, 0).expect("font đã kiểm tra")
    }

    pub fn validate(&self) -> Result<()> {
        ttf_parser::Face::parse(&self.data, 0).context("font hỏng")?;
        Ok(())
    }
}

/// Font đang được dùng trong một con dấu: ghi nhận các glyph đã dùng để
/// cắt gọn font khi xuất.
pub struct FontUse<'a> {
    font: &'a FontFace,
    remap: GlyphRemapper,
    /// glyph mới → (độ rộng /1000 em, ký tự unicode)
    used: BTreeMap<u16, (f32, char)>,
    upem: f32,
}

impl<'a> FontUse<'a> {
    pub fn new(font: &'a FontFace) -> Self {
        let upem = font.face().units_per_em() as f32;
        Self { font, remap: GlyphRemapper::new(), used: BTreeMap::new(), upem }
    }

    fn advance(&self, c: char) -> f32 {
        let face = self.font.face();
        let gid = face.glyph_index(c).or_else(|| face.glyph_index('?')).unwrap_or_default();
        face.glyph_hor_advance(gid).unwrap_or(0) as f32 * 1000.0 / self.upem
    }

    /// Độ rộng chuỗi (đơn vị pt) ở cỡ chữ `size`.
    pub fn width(&self, text: &str, size: f32) -> f32 {
        text.chars().map(|c| self.advance(c)).sum::<f32>() * size / 1000.0
    }

    /// Cắt chuỗi cho vừa `max_w`, thêm "…" nếu bị cắt.
    pub fn fit(&self, text: &str, size: f32, max_w: f32) -> String {
        if self.width(text, size) <= max_w {
            return text.to_string();
        }
        let mut s: String = text.to_string();
        while !s.is_empty() && self.width(&format!("{s}…"), size) > max_w {
            s.pop();
        }
        format!("{}…", s.trim_end())
    }

    /// Mã hoá chuỗi thành chuỗi hex glyph (Identity-H) và ghi nhận glyph.
    pub fn encode(&mut self, text: &str) -> String {
        let face = self.font.face();
        let mut hex = String::with_capacity(text.len() * 4 + 2);
        hex.push('<');
        for c in text.chars() {
            let gid = face.glyph_index(c).or_else(|| face.glyph_index('?')).unwrap_or_default();
            let w = face.glyph_hor_advance(gid).unwrap_or(0) as f32 * 1000.0 / self.upem;
            let new = self.remap.remap(gid.0);
            self.used.entry(new).or_insert((w, c));
            hex.push_str(&format!("{new:04X}"));
        }
        hex.push('>');
        hex
    }

    /// Xuất các đối tượng PDF của font. `alloc` cấp số hiệu đối tượng mới,
    /// `emit` ghi một đối tượng (số hiệu, nội dung). Trả về số hiệu Type0.
    pub fn write(self, alloc: &mut dyn FnMut() -> u32, emit: &mut dyn FnMut(u32, Vec<u8>)) -> Result<u32> {
        let subset = subsetter::subset(&self.font.data, 0, &self.remap)
            .map_err(|e| anyhow!("không cắt gọn được font: {e:?}"))?;
        let face = self.font.face();
        let scale = |v: i16| (v as f32 * 1000.0 / self.upem).round() as i32;
        let bbox = face.global_bounding_box();
        let tag = "MOCSIG";
        let base = format!("{tag}+{}", self.font.name);

        let file_id = alloc();
        let mut ff = format!("<< /Length {} /Length1 {} >>\nstream\n", subset.len(), subset.len()).into_bytes();
        ff.extend_from_slice(&subset);
        ff.extend_from_slice(b"\nendstream");
        emit(file_id, ff);

        let desc_id = alloc();
        emit(
            desc_id,
            format!(
                "<< /Type /FontDescriptor /FontName /{base} /Flags 32 /FontBBox [{} {} {} {}] \
                 /ItalicAngle 0 /Ascent {} /Descent {} /CapHeight {} /StemV 80 /FontFile2 {file_id} 0 R >>",
                scale(bbox.x_min),
                scale(bbox.y_min),
                scale(bbox.x_max),
                scale(bbox.y_max),
                scale(face.ascender()),
                scale(face.descender()),
                scale(face.capital_height().unwrap_or(face.ascender())),
            )
            .into_bytes(),
        );

        let mut widths = String::new();
        let mut cmap = String::new();
        let entries: Vec<_> = self.used.iter().collect();
        for chunk in entries.chunks(100) {
            // Mỗi khối bfchar tối đa 100 mục theo đặc tả CMap.
            cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
            for (gid, (w, ch)) in chunk {
                widths.push_str(&format!("{gid} [{}] ", w.round() as i32));
                let mut u = [0u16; 2];
                let hex: String = ch.encode_utf16(&mut u).iter().map(|x| format!("{x:04X}")).collect();
                cmap.push_str(&format!("<{gid:04X}> <{hex}>\n"));
            }
            cmap.push_str("endbfchar\n");
        }

        let cid_id = alloc();
        emit(
            cid_id,
            format!(
                "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{base} \
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
                 /FontDescriptor {desc_id} 0 R /DW 1000 /W [{widths}] /CIDToGIDMap /Identity >>"
            )
            .into_bytes(),
        );

        let tu = format!(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
             /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
             {cmap}endcmap\n\
             CMapName currentdict /CMap defineresource pop\nend\nend"
        );
        let tu_id = alloc();
        emit(tu_id, format!("<< /Length {} >>\nstream\n{tu}\nendstream", tu.len()).into_bytes());

        let type0 = alloc();
        emit(
            type0,
            format!(
                "<< /Type /Font /Subtype /Type0 /BaseFont /{base} /Encoding /Identity-H \
                 /DescendantFonts [{cid_id} 0 R] /ToUnicode {tu_id} 0 R >>"
            )
            .into_bytes(),
        );
        Ok(type0)
    }
}
