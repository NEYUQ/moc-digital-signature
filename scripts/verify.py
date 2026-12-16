"""Kiểm tra độc lập tệp do Mộc ký — không dùng code của Mộc.

    python scripts/verify.py <tệp.pdf | tệp.p7s> [--ca roots.pem] [--content tệp-gốc] [--password MK]

PDF : Poppler `pdfinfo` đọc được cấu trúc (bắt lỗi xref/offset; --password cho tệp có mật khẩu)
      + OpenSSL xác minh chữ ký cuối cùng (ByteRange phủ chữ ký; phần nối sau chỉ được là /DSS)
      + /DSS (PAdES B-LT): mỗi OCSP/CRL/chứng thư nhúng phải đọc được bằng OpenSSL
.p7s: OpenSSL xác minh với tệp gốc (mặc định: bỏ đuôi .p7s)
Cả hai: tách TimeStampToken (nếu có) và `openssl ts -verify`.

Không có --ca thì chỉ kiểm chữ ký về mặt mật mã (-noverify), không dựng chuỗi tin cậy.
Gốc thường cần: Vietnam National Root CA, RootCA chuyên dùng Chính phủ G2 (VGCA)
— lấy bằng `openssl pkcs7 -print_certs` từ chính chữ ký.
"""
import argparse, os, re, shutil, subprocess, sys, tempfile

def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr).strip()

def find_pdfinfo():
    p = shutil.which("pdfinfo")
    if p: return p
    for root in (r"C:\Program Files", r"C:\Program Files (x86)"):
        for d in os.listdir(root) if os.path.isdir(root) else []:
            c = os.path.join(root, d, "Library", "bin", "pdfinfo.exe")
            if d.lower().startswith("poppler") and os.path.exists(c): return c
    return None

def dss_check(d, tmp):
    """Đọc /DSS ở bản cập nhật cuối (tệp không mã hoá) và cho OpenSSL đọc từng mục."""
    import zlib
    m = list(re.finditer(rb"/Type\s*/DSS", d))
    if not m:
        return None, "không có /DSS"
    if re.search(rb"/Encrypt\s+\d+\s+\d+\s+R", d):
        return None, "tệp mã hoá — bỏ qua kiểm /DSS"
    start = d.rfind(b" obj", 0, m[-1].start())
    body = d[start: d.find(b"endobj", m[-1].start())]
    def obj(n):
        hits = list(re.finditer(rb"(?<![0-9])%d 0 obj" % n, d))
        o = d[hits[-1].end(): d.find(b"endobj", hits[-1].end())]
        ln = int(re.search(rb"/Length\s+(\d+)", o)[1])
        raw = o[o.find(b"stream") + 6:].lstrip(b"\r\n")[:ln]
        return zlib.decompress(raw) if b"FlateDecode" in o[:o.find(b"stream")] else raw
    counts, bad = {}, []
    for key, cmd in ((b"Certs", ["openssl", "x509", "-inform", "DER", "-noout", "-subject"]),
                     (b"OCSPs", ["openssl", "ocsp", "-respin", "{f}", "-noverify", "-resp_text"]),
                     (b"CRLs", ["openssl", "crl", "-inform", "DER", "-noout", "-issuer"])):
        arr = re.search(rb"/" + key + rb"\s*\[([^\]]*)\]", body)
        refs = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", arr[1])] if arr else []
        counts[key.decode()] = len(refs)
        for n in refs:
            f = os.path.join(tmp, f"dss{n}.der"); open(f, "wb").write(obj(n))
            c = [a.replace("{f}", f) for a in cmd] + ([] if "{f}" in " ".join(cmd) else ["-in", f])
            code, out = run(c)
            if code != 0 or ("ocsp" in cmd and "Cert Status: revoked" in out):
                bad.append(f"{key.decode()} {n}")
    msg = ", ".join(f"{v} {k}" for k, v in counts.items())
    return not bad, msg + (" | hỏng: " + ", ".join(bad) if bad else "")

def cms_verify(sig, content, ca):
    cmd = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sig, "-content", content, "-purpose", "any", "-out", os.devnull]
    cmd += ["-CAfile", ca] if ca else ["-noverify"]
    code, out = run(cmd)
    return code == 0, out.splitlines()[-1] if out else ""

def timestamp(sig, ca, tmp):
    der = open(sig, "rb").read()
    _, out = run(["openssl", "asn1parse", "-inform", "DER", "-in", sig])
    rows = []
    for l in out.splitlines():
        m = re.match(r"\s*(\d+):d=\s*(\d+)\s+hl=\s*(\d+)\s+l=\s*(\d+)\s+\w+:\s*(.*)", l)
        if m: rows.append((int(m[1]), int(m[3]), int(m[4]), m[5]))
    idx = next((i for i, r in enumerate(rows) if "timeStampToken" in r[3] or "1.2.840.113549.1.9.16.2.14" in r[3]), None)
    if idx is None: return None, "không có"
    off, hl, ln, _ = rows[idx + 2]
    token = der[off: off + hl + ln]
    attrs = max(i for i in range(idx) if "cont [ 1 ]" in rows[i][3])
    sv = next(rows[i] for i in range(attrs - 1, 0, -1) if "OCTET STRING" in rows[i][3])
    value = der[sv[0] + sv[1]: sv[0] + sv[1] + sv[2]]
    tst, dat = os.path.join(tmp, "t.tst"), os.path.join(tmp, "t.bin")
    open(tst, "wb").write(token); open(dat, "wb").write(value)
    cmd = ["openssl", "ts", "-verify", "-data", dat, "-in", tst, "-token_in"]
    if ca:
        cmd += ["-CAfile", ca]
    else:
        # Không có gốc tin cậy: tin chính các chứng thư đi kèm token — chỉ kiểm
        # chữ ký của TSA và khớp giá trị băm, không chứng minh TSA đáng tin.
        _, pem = run(["openssl", "pkcs7", "-inform", "DER", "-in", tst, "-print_certs"])
        bundle = os.path.join(tmp, "tsa.pem")
        open(bundle, "w", encoding="utf-8").write(pem)
        cmd += ["-partial_chain", "-CAfile", bundle]
    code, out = run(cmd)
    _, text = run(["openssl", "ts", "-reply", "-in", tst, "-token_in", "-token_out", "-text"])
    when = re.search(r"Time stamp: (.*)", text)
    note = "" if ca else " (chỉ mật mã, không dựng chuỗi)"
    return code == 0, (when[1] if when else "") + note + ("" if code == 0 else " | " + out.splitlines()[-1])

def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--ca"); ap.add_argument("--content"); ap.add_argument("--password")
    a = ap.parse_args()
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        if a.file.lower().endswith(".pdf"):
            pi = find_pdfinfo()
            if pi:
                code, out = run([pi] + (["-upw", a.password] if a.password else []) + [a.file])
                errs = [l for l in out.splitlines() if "rror" in l]
                pages = re.search(r"Pages:\s+(\d+)", out)
                good = code == 0 and not errs
                ok &= good
                print(f"[{'OK' if good else 'LỖI'}] cấu trúc PDF (Poppler): {pages[1] + ' trang' if pages else ''} {' / '.join(errs[:2])}")
            else:
                print("[--] không có Poppler pdfinfo, bỏ qua kiểm cấu trúc")
            d = open(a.file, "rb").read()
            brs = list(re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", d))
            if not brs:
                print("[LỖI] không thấy chữ ký"); sys.exit(1)
            s0, l0, s1, l1 = map(int, brs[-1].groups())
            # Sau chữ ký cuối chỉ được phép có bản cập nhật /DSS (B-LT).
            extra = d[s1 + l1:]
            cover = s0 == 0 and (not extra or (b"/DSS" in extra and b"/ByteRange" not in extra))
            ok &= cover
            tail = "phủ hết tệp" if not extra else f"phủ tới trước phần /DSS ({len(extra)} byte nối sau)"
            print(f"[{'OK' if cover else 'LỖI'}] {len(brs)} chữ ký; ByteRange chữ ký cuối {tail if cover else 'KHÔNG phủ hết tệp'}")
            good, msg = dss_check(d, tmp)
            if good is None: print(f"[--] B-LT: {msg}")
            else:
                ok &= good
                print(f"[{'OK' if good else 'LỖI'}] B-LT /DSS: {msg}")
            hexs = d[l0 + 1: s1 - 1].decode().rstrip("0")
            sig = os.path.join(tmp, "s.der"); content = os.path.join(tmp, "c.bin")
            open(sig, "wb").write(bytes.fromhex(hexs + "0" * (len(hexs) % 2)))
            open(content, "wb").write(d[s0:s0 + l0] + d[s1:s1 + l1])
        else:
            sig = a.file
            content = a.content or re.sub(r"\.p7s$", "", a.file, flags=re.I)
        good, msg = cms_verify(sig, content, a.ca)
        ok &= good
        print(f"[{'OK' if good else 'LỖI'}] chữ ký CMS{'' if a.ca else ' (chỉ mật mã, không dựng chuỗi)'}: {msg}")
        good, msg = timestamp(sig, a.ca, tmp)
        if good is None: print(f"[--] dấu thời gian: {msg}")
        else:
            ok &= good
            print(f"[{'OK' if good else 'LỖI'}] dấu thời gian: {msg}")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
