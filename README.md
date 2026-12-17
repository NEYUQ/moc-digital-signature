# Mộc — Ký số tài liệu

Ứng dụng desktop ký số cho Windows, viết bằng **Rust + GPUI**. Ký bằng USB Token của các nhà cung cấp tại Việt Nam — VNPT-CA, Viettel-CA, BKAV-CA, FPT-CA, MISA-CA, CA2, NewCA, EasyCA, SAFE-CA… và **chứng thư số chuyên dùng Chính phủ (VGCA)** — hoặc tệp PFX.

| | |
|---|---|
| **PDF** | Ký nhúng **PAdES B-B / B-T / B-LT** (`ETSI.CAdES.detached`), hoặc `adbe.pkcs7.detached` cho phần mềm kiểm tra đời cũ. Ghi kiểu *incremental update*: nội dung gốc giữ nguyên từng byte, các chữ ký có sẵn vẫn hợp lệ, nhiều người ký nối tiếp được. |
| **Tệp khác** | Chữ ký rời **CAdES** `.p7s` đặt cạnh tệp gốc (Word, Excel, XML, ảnh…). |
| **Kiểm tra chữ ký** | Trang *Kiểm tra chữ ký* (và `moc-cli verify`) đọc PDF đã ký và chữ ký rời `.p7s`/`.p7m` — kể cả do phần mềm khác tạo: toàn vẹn, phần bị sửa sau khi ký, chuỗi chứng thư tới gốc tin cậy (có sẵn **Vietnam National Root CA** và **gốc chuyên dùng Chính phủ G2**), thời hạn, thu hồi (OCSP/CRL nhúng trong tệp rồi trực tuyến), dấu thời gian. Kết luận *Hợp lệ / Chưa xác định / Không hợp lệ* theo cách của ETSI. |
| **Dấu thời gian** | RFC 3161 từ máy chủ TSA — mặc định của Ban Cơ yếu Chính phủ (`tsa.ca.gov.vn`), có sẵn DigiCert, Sectigo, GlobalSign, hoặc **thêm TSA riêng** (có nút thử kết nối). Tuỳ chọn **tự chọn TSA theo nhà cung cấp chứng thư** (mặc định tắt): VGCA → TSA VGCA, quy tắc cho nhà cung cấp khác do người dùng đặt. |
| **Kiểm tra dài hạn (B-LT)** | Hỏi OCSP (không được thì tải CRL) cho chuỗi người ký và chuỗi máy chủ dấu thời gian, nhúng vào `/DSS` của PDF — kiểm tra được cả khi không có mạng hay CA ngừng dịch vụ. Chứng thư đã bị thu hồi thì dừng, không ký. |
| **PDF có mật khẩu** | Mở bằng mật khẩu người dùng hoặc chủ sở hữu (RC4, AES-128, AES-256); tệp đã ký giữ nguyên mật khẩu và quyền của tệp gốc. Mật khẩu chỉ giữ trong bộ nhớ. |
| **Chuỗi chứng thư** | Tự tải CA trung gian/gốc còn thiếu qua AIA và nhúng vào chữ ký (gốc VGCA thường không có sẵn trong Windows). |
| **Con dấu** | Tiếng Việt có dấu (nhúng subset font Arial), kéo thả vị trí và kéo giãn trên bản xem trước trang; đặt đúng trên trang xoay. Bốn kiểu: chỉ chữ, chữ ký tay + thông tin, chữ ký + con dấu đỏ (trùm 1/3 chữ ký) + thông tin, chỉ ảnh. Ảnh PNG/JPEG gắn theo từng chứng thư (tự bỏ nền trắng); chọn dòng thông tin, nhãn Việt/Anh/song ngữ, kiểu ngày — tất cả trong hộp thoại *Mẫu con dấu*, bảng ký chỉ giữ trang, lý do (có gợi ý) và nơi ký. |
| **Hàng loạt** | Ký nhiều tệp một lần, nhập PIN một lần cho cả lô. |
| **Xem trước** | Thu phóng 25–400% bằng **Ctrl + lăn chuột** (giữ nguyên điểm dưới con trỏ), chụm hai ngón trên touchpad, `Ctrl` + `=` / `−` / `0` hoặc nút trên thanh trang; phóng to thì cuộn hoặc kéo nền để di chuyển, ảnh trang được dựng lại nét theo mức thu phóng và DPI màn hình. |
| **Giao diện co giãn** | Dùng được từ cửa sổ 900 × 600 tới màn 4K: màn hẹp thu thanh bên thành cột biểu tượng, co danh sách và bảng tuỳ chọn; lưới thẻ (Chứng thư số, Hướng dẫn) đổi số cột theo bề rộng. |
| **Hướng dẫn** | Trang Hướng dẫn ngay trong ứng dụng: Mộc làm được gì, bắt đầu nhanh, cách dùng từng tính năng, xử lý sự cố. |

## Cài đặt

Mộc phát hành qua **Microsoft Store** (gói MSIX); Store lo cập nhật. Khi nhà phát hành đánh dấu một bản là bắt buộc, Mộc tạm ngừng ký tệp mới cho tới khi cập nhật (vẫn xem được lịch sử, chứng thư, cài đặt; lô đang ký dở chạy nốt) — xem [Phát hành](#phát-hành-lên-microsoft-store).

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
moc-cli sign hop-dong.pdf --stamp --layout seal --signature-image ky.png --seal-image dau.png
moc-cli sign *.pdf --pfx chu-ky.pfx -o da-ky   # ký hàng loạt bằng PFX
moc-cli sign bao-cao.docx --tsa http://timestamp.digicert.com
moc-cli sign hop-dong.pdf --ltv --tsa-auto     # B-LT, TSA theo nhà cung cấp chứng thư
moc-cli sign mat.pdf --pdf-password-env MK_PDF # PDF có mật khẩu
moc-cli inspect mat.pdf --password-env MK_PDF  # số trang, số chữ ký, có mã hoá không
moc-cli tsa                                    # thử các máy chủ dấu thời gian (gồm TSA tự thêm)
moc-cli chain chung-thu.cer                    # dựng chuỗi chứng thư qua AIA
moc-cli revocation chung-thu.cer               # kiểm trạng thái thu hồi (OCSP/CRL)
moc-cli verify hop-dong_signed.pdf bao-cao.docx.p7s   # kiểm tra chữ ký
moc-cli verify hop-dong_signed.pdf --offline --ca goc-noi-bo.cer
```

`moc-cli verify` trả mã thoát 0 khi mọi chữ ký hợp lệ, 2 khi có chữ ký không hợp lệ, 3 khi chưa xác định được (hoặc tệp không có chữ ký), 1 khi lỗi đọc tệp. Với `.p7s`, tệp gốc là tệp cùng tên bỏ đuôi `.p7s`; thả tệp gốc thì Mộc tìm `.p7s` nằm cạnh.

PIN/mật khẩu được hỏi ẩn trên terminal, hoặc đọc từ biến môi trường bằng `--secret-env TEN_BIEN` (mật khẩu PDF: `--pdf-password-env`). `--ltv`/`--no-ltv` ghi đè cài đặt của ứng dụng. Với token đăng ký vào kho Windows, hộp thoại PIN do driver của hãng hiển thị.

## Dấu thời gian và kiểm tra dài hạn

**Cài đặt → Dấu thời gian**

- *Máy chủ mặc định*: chọn từ danh sách gợi ý hoặc nhập địa chỉ; **Thử kết nối** xin thử một dấu thời gian.
- *Tự chọn TSA theo nhà cung cấp chứng thư* (mặc định tắt): có sẵn quy tắc VGCA → `tsa.ca.gov.vn`; thêm quy tắc bằng cách chọn nhà cung cấp rồi chọn TSA. Quy tắc tự đặt ghi đè quy tắc có sẵn. Chứng thư chưa có quy tắc dùng máy chủ mặc định.
- *TSA tự thêm*: tên + địa chỉ, dùng được ở mọi chỗ chọn TSA.

Trong `settings.json`: `tsa_by_vendor`, `vendor_tsa` (ví dụ `{"Vnpt": "http://…"}`), `custom_tsa`.

**Cài đặt → Định dạng và kiểm tra dài hạn → PAdES B-LT** (cũng có công tắc ở bảng ký). Sau khi ký, Mộc nối thêm một bản cập nhật chứa `/DSS` với `/Certs`, `/OCSPs`, `/CRLs`. Máy chủ của CA không trả lời thì chữ ký vẫn tạo (mức B-T) và thông báo phần thiếu; lịch sử ghi "B-LT" hoặc "B-LT thiếu". Nên bật kèm dấu thời gian.

## PDF có mật khẩu

Tệp cần mật khẩu hiện biểu tượng khoá trong danh sách — bấm để nhập. Tệp mở được không cần mật khẩu nhưng chủ sở hữu cấm điền biểu mẫu/chú thích thì cần **mật khẩu chủ sở hữu**. Bản xem trước nhận mật khẩu qua stdin của tiến trình vẽ trang (không lộ trên dòng lệnh). Chỉ hỗ trợ bộ bảo mật chuẩn (mật khẩu); PDF bảo vệ bằng chứng thư/DRM chưa ký được.

## USB Token

| Cách | Khi nào dùng | PIN |
|---|---|---|
| **Kho chứng thư Windows** (mặc định) | Driver của hãng đã đăng ký chứng thư vào Windows — phổ biến nhất | Hộp thoại PIN của hãng |
| **PKCS#11** | Token chỉ có thư viện `.dll`, hoặc CSP cũ không hỗ trợ SHA-256 | Nhập trong Mộc, không lưu |
| **Tệp PFX/P12** | Chứng thư mềm | Hỏi mỗi lần ký, không lưu |

Mộc tự dò thư viện PKCS#11 trong `C:\Windows\System32` và thư mục cài đặt của các hãng trong `Program Files` (VGCA, VNPT, Viettel…); chỉ nhận tệp có export `C_GetFunctionList` (đọc bảng export của tệp PE, không nạp DLL). Nếu không thấy, thêm thủ công trong **Cài đặt → USB Token**. Danh sách tên `.dll` trong [`keystore/pkcs11.rs`](crates/moc-core/src/keystore/pkcs11.rs) là *gợi ý để dò* — tên thật tuỳ phiên bản driver.

Thư viện PKCS#11 luôn chạy trong **tiến trình con riêng** (`moc.exe --pkcs11-host <dll>`, trao đổi qua stdin/stdout): driver treo hay sập thì Mộc dừng tiến trình đó sau thời hạn (30 giây khi liệt kê, 60 giây khi đăng nhập/ký) và báo lỗi, cửa sổ chính không bị ảnh hưởng. PIN chỉ đi qua đường ống tới tiến trình con, không nằm trên dòng lệnh.

Mộc dò chứng thư **một lần** khi mở (không dò định kỳ — tránh làm driver token chớp đèn hay hiện hộp thoại); cắm token sau đó thì bấm **Làm mới**. Ký lỗi không do PIN thì Mộc nhắc kiểm tra USB rồi bấm Làm mới. Với kho Windows, Mộc kiểm tra khóa không hỏi PIN và ẩn chứng thư khi driver báo không tìm thấy khóa; một số driver không cho biết chính xác trạng thái cho tới lúc ký.

> Token mới cắm lần đầu thường hiện thành một ổ CD ảo chứa bộ cài driver của nhà cung cấp. Cần cài driver đó trước thì Windows mới thấy chứng thư.

## Cấu trúc

```
moc/
├── crates/
│   ├── moc-core/          thư viện ký số, không phụ thuộc giao diện
│   │   └── src/
│   │       ├── asn1/      mã hoá / giải mã DER
│   │       ├── x509/      đọc chứng thư, nhận diện CA Việt Nam, dựng chuỗi qua AIA, OCSP/CRL
│   │       ├── keystore/  nguồn khoá: kho Windows (CNG/CAPI), PKCS#11 (tiến trình riêng), PFX
│   │       ├── cms/       CMS SignedData (CAdES), dấu thời gian RFC 3161
│   │       ├── pdf/       PAdES: incremental update, con dấu, font, /DSS (B-LT), mã hoá, xem trước
│   │       ├── verify/    kiểm tra chữ ký: CMS, chuỗi tin cậy, OCSP/CRL, kết luận
│   │       ├── config/    cài đặt và lịch sử (%APPDATA%\Moc)
│   │       ├── detached.rs  chữ ký rời .p7s
│   │       └── job.rs     ký một tệp: chọn định dạng, ghi tệp đầu ra
│   ├── moc-cli/           công cụ dòng lệnh
│   └── moc-app/           ứng dụng GPUI
│       ├── assets/icons/  biểu tượng SVG vẽ tay
│       └── src/
│           ├── store.rs   cập nhật qua Microsoft Store
│           ├── state/     trạng thái và thao tác: tài liệu, chứng thư, con dấu, luồng ký
│           ├── views/     khung cửa sổ, bố cục co giãn (Layout) và các trang (sign/, verify, certs, history, settings, help)
│           ├── ui/        thành phần dùng lại: nút, chip, công tắc, ô nhập (IME), tooltip
│           └── theme.rs   bảng màu giấy – mực – đỏ son
├── packaging/         AppxManifest.xml + logo cho gói MSIX
├── scripts/           verify.py, package.ps1, make-logos.ps1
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
python scripts/verify.py hop-dong_signed.pdf          # cả /DSS nếu có B-LT
python scripts/verify.py mat_signed.pdf --password MK  # PDF có mật khẩu
python scripts/verify.py bao-cao.docx.p7s --ca goc-tin-cay.pem
```

Hoặc gọi OpenSSL trực tiếp:

```powershell
openssl cms -verify -binary -inform DER -in tep.p7s -content tep -CAfile ca.pem -purpose any
openssl ts -verify -data gia-tri-chu-ky.bin -in token.tst -token_in -CAfile goc-tsa.pem
```

## Phát hành lên Microsoft Store

1. **Danh tính gói** (đã điền): app đặt chỗ tên **Mộc Ký số**, Store ID `9NTCSD0GMBRP`. Giá trị ở *Partner Center → app → Product identity* đã chép vào [`packaging/AppxManifest.xml`](packaging/AppxManifest.xml) (chỗ đánh dấu `PARTNER CENTER`). Tên nhà phát hành (`PublisherDisplayName`, hiện là "Zoro Co") đổi ở *Account settings → Legal info*, phải chờ Microsoft duyệt rồi chép lại vào manifest. Tiền tố của `Package/Identity/Name` gắn với tài khoản, không đổi theo.
2. **Mỗi bản:** tăng `version` trong `Cargo.toml` (`[workspace.package]`) — Store không nhận gói có phiên bản không lớn hơn bản trước — rồi đóng gói:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/package.ps1
   ```

   Ra `target\msix\Moc_X.Y.Z.0_x64.msix` (CRT tĩnh, không cần VC++ Redistributable; chưa ký — Store tự ký khi duyệt). Logo vẽ bằng `scripts/make-logos.ps1` vào `packaging/Assets` (`StoreListing300.png` dùng cho trang Store).
3. **Nộp:** *Submission → Packages*, tải tệp `.msix` lên. Khai báo lý do dùng quyền `runFullTrust` (Mộc là app Win32: đọc kho chứng thư Windows, nạp DLL PKCS#11 của token).
4. **Bắt buộc cập nhật:** trong phần Packages của lần nộp, đánh dấu gói là bắt buộc (*mandatory update*, có thể kèm thời điểm hiệu lực). Mộc hỏi Store lúc mở và mỗi 6 giờ (`Windows.Services.Store`); thấy bản bắt buộc thì khoá nút Ký và nhớ trạng thái đó theo phiên bản, nên mất mạng cũng không né được. Chạy bằng `cargo run` (không có danh tính gói) thì không kiểm tra.

Thử giao diện cập nhật không cần Store: đặt biến môi trường `MOC_FAKE_UPDATE=mandatory` (hoặc `optional`) trước khi chạy; chế độ này không ghi gì vào cài đặt.

## Quyền riêng tư

Chi tiết: [docs/PRIVACY.md](docs/PRIVACY.md). Mộc không lưu mã PIN hay mật khẩu PDF. Ra mạng chỉ có: giá trị băm của chữ ký gửi tới máy chủ dấu thời gian (khi bật), số hiệu chứng thư gửi tới máy chủ OCSP và tải CRL công khai của CA (khi bật B-LT), yêu cầu tải chứng thư CA còn thiếu, và kiểm tra bản cập nhật với Microsoft Store. Nội dung tài liệu không rời khỏi máy.

## Giới hạn

- Chưa có PAdES B-LTA (dấu thời gian tài liệu) và `/VRI` trong `/DSS` (tuỳ chọn theo ETSI).
- Quy tắc TSA có sẵn mới chỉ có VGCA — chỉ thêm máy chủ đã thử chạy được; nhà cung cấp khác tự đặt quy tắc trong Cài đặt.
- Chưa ký từ xa (VNPT SmartCA, Viettel MySign…): cần đăng ký tích hợp với nhà cung cấp; trait `RawSigner` đã sẵn chỗ.
- PDF bảo vệ bằng chứng thư (public-key security) hoặc DRM chưa ký được; chỉ hỗ trợ mật khẩu.

## Giấy phép

[MIT](LICENSE)
