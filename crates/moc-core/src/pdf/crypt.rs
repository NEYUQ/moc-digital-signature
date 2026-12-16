//! Mã hoá đối tượng mới khi nối vào PDF có mật khẩu.
//!
//! Trong tệp mã hoá, mọi chuỗi và stream (trừ `/Contents` của từ điển chữ
//! ký, bảng xref và từ điển `/Encrypt`) phải được mã hoá bằng khoá riêng của
//! từng đối tượng. Mộc tự sinh thân đối tượng dưới dạng byte, nên ở đây có
//! bộ tách đơn giản: chuỗi hex `<…>` và chuỗi `(…)` trong phần từ điển, và
//! phần stream duy nhất ở cuối thân đối tượng.

use anyhow::{Result, anyhow};
use lopdf::encryption::{EncryptionState, encrypt_object};
use lopdf::{Dictionary, Object, Stream, StringFormat};

fn encrypt(state: &EncryptionState, id: u32, mut o: Object) -> Result<Object> {
    encrypt_object(state, (id, 0), &mut o).map_err(|e| anyhow!("không mã hoá được đối tượng {id}: {e:?}"))?;
    Ok(o)
}

pub(crate) fn encrypt_string(state: &EncryptionState, id: u32, plain: &[u8]) -> Result<Vec<u8>> {
    match encrypt(state, id, Object::String(plain.to_vec(), StringFormat::Hexadecimal))? {
        Object::String(b, _) => Ok(b),
        _ => unreachable!(),
    }
}

pub(crate) fn encrypt_stream(state: &EncryptionState, id: u32, plain: &[u8]) -> Result<Vec<u8>> {
    match encrypt(state, id, Object::Stream(Stream::new(Dictionary::new(), plain.to_vec())))? {
        Object::Stream(s) => Ok(s.content),
        _ => unreachable!(),
    }
}

/// Mã hoá một đối tượng lopdf (chuỗi/stream lồng bên trong) trước khi ghi.
pub(crate) fn encrypt_obj(state: &EncryptionState, id: u32, o: &Object) -> Result<Object> {
    encrypt(state, id, o.clone())
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2 + 2);
    out.push(b'<');
    for b in bytes {
        out.extend_from_slice(format!("{b:02X}").as_bytes());
    }
    out.push(b'>');
    out
}

/// Mã hoá mọi chuỗi trong một đoạn từ điển/mảng PDF (không chứa stream).
pub(crate) fn encrypt_strings(state: &EncryptionState, id: u32, frag: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(frag.len() * 2);
    let mut i = 0;
    while i < frag.len() {
        match frag[i] {
            b'<' if frag.get(i + 1) == Some(&b'<') => {
                out.extend_from_slice(b"<<");
                i += 2;
            }
            b'<' => {
                let end = i + frag[i..].iter().position(|&b| b == b'>').ok_or_else(|| anyhow!("chuỗi hex hở"))?;
                let digits: Vec<u8> = frag[i + 1..end].iter().copied().filter(u8::is_ascii_hexdigit).collect();
                let val = |d: u8| (d as char).to_digit(16).unwrap_or(0) as u8;
                // Số chữ số lẻ: chữ số cuối coi như có thêm 0 phía sau (theo chuẩn PDF).
                let plain: Vec<u8> =
                    digits.chunks(2).map(|c| val(c[0]) << 4 | c.get(1).map(|&d| val(d)).unwrap_or(0)).collect();
                out.extend_from_slice(&hex(&encrypt_string(state, id, &plain)?));
                i = end + 1;
            }
            b'(' => {
                let (plain, next) = literal(frag, i)?;
                out.extend_from_slice(&hex(&encrypt_string(state, id, &plain)?));
                i = next;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(out)
}

/// Đọc chuỗi `( … )` bắt đầu ở `start`; trả về nội dung và vị trí sau `)`.
fn literal(frag: &[u8], start: usize) -> Result<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = start;
    while i < frag.len() {
        let c = frag[i];
        match c {
            b'(' => {
                if depth > 0 {
                    out.push(c);
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((out, i + 1));
                }
                out.push(c);
            }
            b'\\' => {
                i += 1;
                let Some(&e) = frag.get(i) else { break };
                match e {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'0'..=b'7' => {
                        let mut v = 0u32;
                        let mut n = 0;
                        while n < 3 && frag.get(i).is_some_and(|d| (b'0'..=b'7').contains(d)) {
                            v = v * 8 + (frag[i] - b'0') as u32;
                            i += 1;
                            n += 1;
                        }
                        out.push(v as u8);
                        continue;
                    }
                    b'\r' | b'\n' => {} // nối dòng
                    other => out.push(other),
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    Err(anyhow!("chuỗi PDF hở"))
}

/// Mã hoá thân một đối tượng do Mộc sinh: phần từ điển và (nếu có) stream ở cuối.
pub(crate) fn encrypt_body(state: &EncryptionState, id: u32, body: &[u8]) -> Result<Vec<u8>> {
    const MARK: &[u8] = b">>\nstream\n";
    const END: &[u8] = b"\nendstream";
    let Some(pos) = body.windows(MARK.len()).position(|w| w == MARK) else {
        return encrypt_strings(state, id, body);
    };
    if !body.ends_with(END) {
        return Err(anyhow!("lỗi nội bộ: stream của đối tượng {id} không kết thúc đúng"));
    }
    let dict = encrypt_strings(state, id, &body[..pos + 2])?;
    let content = encrypt_stream(state, id, &body[pos + MARK.len()..body.len() - END.len()])?;
    let mut out = set_length(&dict, content.len());
    out.extend_from_slice(b"\nstream\n");
    out.extend_from_slice(&content);
    out.extend_from_slice(END);
    Ok(out)
}

/// Thay giá trị `/Length N` (không đụng `/Length1`, `/Length2`…).
fn set_length(dict: &[u8], len: usize) -> Vec<u8> {
    const KEY: &[u8] = b"/Length ";
    let Some(p) = dict.windows(KEY.len()).position(|w| w == KEY) else { return dict.to_vec() };
    let start = p + KEY.len();
    let end = start + dict[start..].iter().take_while(|b| b.is_ascii_digit()).count();
    let mut out = dict[..start].to_vec();
    out.extend_from_slice(len.to_string().as_bytes());
    out.extend_from_slice(&dict[end..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_escapes() {
        let (s, next) = literal(b"(a\\(b\\)c (d) \\101\\n) rest", 0).unwrap();
        assert_eq!(s, b"a(b)c (d) A\n");
        assert_eq!(next, 20);
    }

    #[test]
    fn length_replacement_keeps_length1() {
        let d = set_length(b"<< /Length 10 /Length1 10 >>", 32);
        assert_eq!(d, b"<< /Length 32 /Length1 10 >>");
    }
}
