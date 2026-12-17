"""Tải chứng thư CA công cộng, TSA… đã công bố trên rootca.gov.vn (NEAC) và gộp
vào crates/moc-core/src/x509/roots/neac-ca.bin (các chứng thư DER nối tiếp nhau)
cùng neac-ca.txt (danh sách để rà soát). Chạy lại khi NEAC có CA mới:

    python -I scripts/fetch_neac.py

Cần OpenSSL trong PATH (đọc .p7b). Chứng thư chỉ vào kho tạm để dựng chuỗi —
độ tin cậy vẫn do gốc trong `verify::trust::VN_ROOTS` quyết định.
"""

import base64
import hashlib
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://rootca.gov.vn/"
OUT = Path(__file__).resolve().parent.parent / "crates/moc-core/src/x509/roots"


def get(url: str) -> bytes:
    req = urllib.request.Request(urllib.parse.quote(url, safe=":/%"), headers={"User-Agent": "moc-fetch-neac"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def openssl(args: list[str], data: bytes) -> bytes | None:
    p = subprocess.run(["openssl", *args], input=data, capture_output=True)
    return p.stdout if p.returncode == 0 and p.stdout else None


def certs_in(data: bytes) -> list[bytes]:
    """Các chứng thư (DER) trong một tệp .p7b / .crt, DER hoặc PEM."""
    for args in (
        ["pkcs7", "-inform", "DER", "-print_certs"],
        ["pkcs7", "-inform", "PEM", "-print_certs"],
    ):
        pem = openssl(args, data)
        if pem:
            break
    else:
        pem = data if b"-----BEGIN" in data else None
    if pem is None:  # chứng thư DER trần
        return [data] if openssl(["x509", "-inform", "DER", "-noout"], data) is not None or data[:1] == b"\x30" else []
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", pem, re.S)
    return [base64.b64decode(b) for b in blocks]


def subject(der: bytes) -> str:
    out = openssl(["x509", "-inform", "DER", "-noout", "-subject", "-nameopt", "RFC2253,-esc_msb"], der)
    return out.decode("utf-8", "replace").strip().removeprefix("subject=") if out else "?"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")  # python Store mặc định cp1252
    sys.stderr.reconfigure(encoding="utf-8")
    index = get(BASE).decode("utf-8", "replace")
    # Tên trang mẫu (vd. vnptca.html) nằm rải trong HTML trang chủ và js/custom.js.
    pages = set(re.findall(r"[\w\-]+\.html", index + get(BASE + "js/custom.js").decode("utf-8", "replace")))
    pages -= {"index_en-EN.html"}
    if not pages:
        print("Không tìm thấy trang mẫu nào trên", BASE, "- giao diện NEAC đã đổi?", file=sys.stderr)
        return 1
    files: dict[str, str] = {}
    for page in sorted(pages):
        try:
            html = get(BASE + "templates/" + page).decode("utf-8", "replace")
        except Exception:  # tên .html lẫn từ nơi khác, không phải trang mẫu
            continue
        for href in re.findall(r'href="([^"]*crt/[^"]+\.(?:p7b|crt|cer))"', html, re.I):
            files[urllib.parse.urljoin(BASE, href)] = page
    print(f"{len(pages)} trang, {len(files)} tệp chứng thư")

    found: dict[bytes, str] = {}  # DER -> tệp nguồn đầu tiên
    for url in sorted(files):
        try:
            got = certs_in(get(url))
        except Exception as e:  # một tệp hỏng không làm hỏng cả lượt
            print("BỎ QUA", url, e, file=sys.stderr)
            continue
        for der in got:
            found.setdefault(der, url.rsplit("/", 1)[-1])
    ordered = sorted(found, key=lambda d: hashlib.sha256(d).digest())  # cố định giữa các lần chạy
    (OUT / "neac-ca.bin").write_bytes(b"".join(ordered))
    lines = [f"{hashlib.sha1(d).hexdigest().upper()}  {found[d]}  {subject(d)}" for d in ordered]
    (OUT / "neac-ca.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(ordered)} chứng thư khác nhau -> {OUT / 'neac-ca.bin'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
