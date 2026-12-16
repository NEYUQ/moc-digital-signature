# Mộc — Ký số tài liệu

Ứng dụng desktop ký số cho Windows, viết bằng **Rust + GPUI**. Ký bằng USB Token của các nhà cung cấp tại Việt Nam — VNPT-CA, Viettel-CA, BKAV-CA, FPT-CA, MISA-CA, CA2, NewCA, EasyCA, SAFE-CA… và **chứng thư số chuyên dùng Chính phủ (VGCA)** — hoặc tệp PFX.

| | |
|---|---|
| **PDF** | Ký nhúng **PAdES B-B / B-T** (`ETSI.CAdES.detached`), hoặc `adbe.pkcs7.detached` cho phần mềm kiểm tra đời cũ. Ghi kiểu *incremental update*: nội dung gốc giữ nguyên từng byte, các chữ ký có sẵn vẫn hợp lệ, nhiều người ký nối tiếp được. |
| **Tệp khác** | Chữ ký rời **CAdES** `.p7s` đặt cạnh tệp gốc (Word, Excel, XML, ảnh…). |
| **Dấu thời gian** | RFC 3161 từ máy chủ TSA — mặc định của Ban Cơ yếu Chính phủ (`tsa.ca.gov.vn`), có sẵn DigiCert, Sectigo, GlobalSign hoặc nhập địa chỉ khác. |
| **Chuỗi chứng thư** | Tự tải CA trung gian/gốc còn thiếu qua AIA và nhúng vào chữ ký (gốc VGCA thường không có sẵn trong Windows). |
| **Con dấu** | Tiếng Việt có dấu (nhúng subset font Arial), kéo thả vị trí trên bản xem trước trang; đặt đúng trên trang xoay. |
| **Hàng loạt** | Ký nhiều tệp một lần, nhập PIN một lần cho cả lô. |

## Bắt đầu

Yêu cầu: Windows 10/11 x64, Rust ≥ 1.88 (MSVC). Lần build đầu GPUI biên dịch khá lâu.

```powershell
cargo run --release            # ứng dụng desktop (moc.exe)
cargo run --release -p moc-cli -- --help
```

`moc.exe hop-dong.pdf phu-luc.docx` mở sẵn các tệp (dùng được cho *Open with…*).

### Dòng lệnh

```powershell
moc-cli list                                   # chứng thư ký được trên máy
moc-cli sign hop-dong.pdf --cert 1 --stamp     # ký bằng chứng thư số 1, có con dấu
moc-cli sign *.pdf --pfx chu-ky.pfx -o da-ky   # ký hàng loạt bằng PFX
moc-cli sign bao-cao.docx --tsa http://timestamp.digicert.com
moc-cli tsa                                    # thử các máy chủ dấu thời gian
moc-cli chain chung-thu.cer                    # dựng chuỗi chứng thư qua AIA
```

PIN/mật khẩu được hỏi ẩn trên terminal, hoặc đọc từ biến môi trường bằng `--secret-env TEN_BIEN`. Với token đăng ký vào kho Windows, hộp thoại PIN do driver của hãng hiển thị.

## USB Token

| Cách | Khi nào dùng | PIN |
|---|---|---|
| **Kho chứng thư Windows** (mặc định) | Driver của hãng đã đăng ký chứng thư vào Windows — phổ biến nhất | Hộp thoại PIN của hãng |
| **PKCS#11** | Token chỉ có thư viện `.dll`, hoặc CSP cũ không hỗ trợ SHA-256 | Nhập trong Mộc, không lưu |
| **Tệp PFX/P12** | Chứng thư mềm | Hỏi mỗi lần ký, không lưu |

Mộc tự dò thư viện PKCS#11 trong `C:\Windows\System32` và thư mục cài đặt của các hãng trong `Program Files` (VGCA, VNPT, Viettel…); chỉ nhận tệp có export `C_GetFunctionList`. Nếu không thấy, thêm thủ công trong **Cài đặt → USB Token**. Danh sách tên `.dll` trong [`keystore/pkcs11.rs`](crates/moc-core/src/keystore/pkcs11.rs) là *gợi ý để dò* — tên thật tuỳ phiên bản driver.

> Token mới cắm lần đầu thường hiện thành một ổ CD ảo chứa bộ cài driver của nhà cung cấp. Cần cài driver đó trước thì Windows mới thấy chứng thư.

## Cấu trúc

```
moc/
├── crates/
│   ├── moc-core/          thư viện ký số, không phụ thuộc giao diện
│   │   └── src/
│   │       ├── asn1/      mã hoá / giải mã DER
│   │       ├── x509/      đọc chứng thư, nhận diện CA Việt Nam, dựng chuỗi qua AIA
│   │       ├── keystore/  nguồn khoá: kho Windows (CNG/CAPI), PKCS#11, PFX
│   │       ├── cms/       CMS SignedData (CAdES), dấu thời gian RFC 3161
│   │       ├── pdf/       PAdES: incremental update, con dấu, font, xem trước
│   │       ├── config/    cài đặt và lịch sử (%APPDATA%\Moc)
│   │       ├── detached.rs  chữ ký rời .p7s
│   │       └── job.rs     ký một tệp: chọn định dạng, ghi tệp đầu ra
│   ├── moc-cli/           công cụ dòng lệnh
│   └── moc-app/           ứng dụng GPUI
│       ├── assets/icons/  biểu tượng SVG vẽ tay
│       └── src/
│           ├── state/     trạng thái và thao tác: tài liệu, chứng thư, con dấu, luồng ký
│           ├── views/     khung cửa sổ và các trang (sign/, certs, history, settings)
│           ├── ui/        thành phần dùng lại: nút, chip, công tắc, ô nhập (IME)
│           └── theme.rs   bảng màu giấy – mực – đỏ son
├── docs/ARCHITECTURE.md
└── .github/workflows/ci.yml
```

Chi tiết luồng ký và các quyết định thiết kế: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Phát triển

```powershell
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Kiểm tra độc lập tệp đã ký (Poppler + OpenSSL, không dùng code của Mộc):

```powershell
python scripts/verify.py hop-dong_signed.pdf
python scripts/verify.py bao-cao.docx.p7s --ca goc-tin-cay.pem
```

Hoặc gọi OpenSSL trực tiếp:

```powershell
openssl cms -verify -binary -inform DER -in tep.p7s -content tep -CAfile ca.pem -purpose any
openssl ts -verify -data gia-tri-chu-ky.bin -in token.tst -token_in -CAfile goc-tsa.pem
```

## Quyền riêng tư

Mộc không lưu mã PIN. Ra mạng chỉ có: giá trị băm của chữ ký gửi tới máy chủ dấu thời gian (khi bật) và yêu cầu tải chứng thư CA công khai còn thiếu. Nội dung tài liệu không rời khỏi máy.

## Giới hạn

- Chưa nhúng OCSP/CRL (PAdES B-LT/LTA).
- Chưa ký từ xa (VNPT SmartCA, Viettel MySign…): cần đăng ký tích hợp với nhà cung cấp; trait `RawSigner` đã sẵn chỗ.
- PDF có mật khẩu/mã hoá phải gỡ mật khẩu trước khi ký.

## Giấy phép

[MIT](LICENSE)
