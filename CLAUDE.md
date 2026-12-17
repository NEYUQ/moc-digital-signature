# CLAUDE.md — ghi chú cho Claude Code

Mộc: ứng dụng ký số tài liệu cho Windows, Rust + GPUI 0.3. Người dùng là người Việt — **trả lời và viết chữ trên giao diện bằng tiếng Việt có dấu**. Kiến trúc chi tiết: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Lệnh

```powershell
cargo run --release                          # app (default-member là moc-app → moc.exe)
cargo run --release -p moc-cli -- list       # CLI: list | sign | tsa | chain | inspect | revocation | verify
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python -I scripts/verify.py <tệp.pdf|tệp.p7s> [--ca goc.pem] [--password MK]   # Poppler + OpenSSL, kiểm cả /DSS
powershell -ExecutionPolicy Bypass -File scripts/package.ps1                     # gói MSIX cho Store → target\msix\
```

- Nếu `moc.exe` đang mở thì build báo `Access is denied` (tệp bị khoá). **Không tắt cửa sổ của người dùng** — build sang thư mục khác: `cargo build --release -p moc-app --target-dir target/verify`.
- Build release đầu tiên của GPUI mất vài phút; chạy lệnh dài trong nền.
- Python trên máy là bản Store: luôn dùng `python -I`, đọc/ghi tệp với `encoding="utf-8"` (mặc định cp1252 làm vỡ tiếng Việt).

## Bố cục

```
crates/moc-core/src/   asn1/ x509/ (gồm revocation.rs: OCSP/CRL; roots/: gốc VN nhúng sẵn) keystore/ (pkcs11_host.rs: tiến trình con) cms/ pdf/ (ltv.rs: /DSS, crypt.rs: mã hoá, signatures.rs: đọc chữ ký có sẵn) verify/ (kiểm tra chữ ký) config/ detached.rs job.rs
crates/moc-cli/src/    main.rs (clap)
crates/moc-app/src/    state/ (logic, MocApp; update.rs = cập nhật; zoom.rs = thu phóng xem trước) · views/ (giao diện; mod.rs = Layout co giãn; help.rs = trang Hướng dẫn) · ui/ (thành phần, gồm tooltip) · store.rs (Windows.Services.Store) · theme.rs
packaging/             AppxManifest.xml (danh tính gói lấy từ Partner Center) + Assets/ (logo do scripts/make-logos.ps1 vẽ)
crates/moc-app/assets/icons/   SVG vẽ tay; thêm icon thì đăng ký trong ui/assets.rs (macro icons!)
crates/moc-core/tests/         test tích hợp PDF (chữ ký giả, fixture test-signer.der, PDF mã hoá tạo bằng lopdf; crl*.der cho test CRL); verify.rs + fixtures/verify/ (CA thử, PDF/.p7s ký thật bằng PFX thử)
scripts/verify.py              kiểm tra ngoài
```

## Tính năng cần nhớ khi sửa

- **TSA**: luôn lấy qua `Settings::tsa_for(&cert)` (không dùng `tsa()` trực tiếp khi ký). `tsa_by_vendor` mặc định **tắt**; quy tắc người dùng `vendor_tsa` ghi đè `cms::VENDOR_TSA`; `custom_tsa` là TSA tự thêm, `known_tsa()` gộp gợi ý + tự thêm.
- **B-LT** (`PdfSignOptions::ltv`, `Settings::ltv` mặc định tắt): OCSP/CRL chuỗi người ký hỏi *trước* khi ký (bị thu hồi → lỗi `Revoked`); chuỗi TSA hỏi sau; lỗi mạng chỉ vào `LtvReport::missing`, không làm hỏng lần ký.
- **PDF có mật khẩu**: mọi chỗ đọc PDF dùng `inspect::load(bytes, password)`; lỗi `PasswordError::{Required, Incorrect, Restricted}` để giao diện hỏi lại. Mọi lần nối dùng `serialize::Update` + `Writer::obj/obj_bytes/seal` (tự mã hoá). Mật khẩu không lưu xuống đĩa (`Doc::password` chỉ trong bộ nhớ); gửi cho tiến trình vẽ trang qua stdin.
- **Cập nhật qua Store** (`store.rs`, `state/update.rs`): chỉ phát hành trên Store nên **không tự tải bộ cài** (vi phạm chính sách Store). Bản bắt buộc đặt ở Partner Center → `StorePackageUpdate::Mandatory` → chặn *bắt đầu* ký (`start_sign`), không cắt lô đang chạy; vẫn xem được mọi trang. Cờ nhớ trong `Settings::update_required_for` theo phiên bản app (mất mạng vẫn chặn). Không có danh tính gói (`cargo run`) → không kiểm tra. Thử giao diện: `MOC_FAKE_UPDATE=mandatory|optional` (không ghi cài đặt).
- **Đóng gói MSIX**: `scripts/package.ps1` build với `+crt-static` vào `target\msix-build` (không phụ thuộc VC++ Redist). Mỗi lần nộp phải tăng `version` ở `Cargo.toml`; số thứ tư luôn 0.
- **Xem trước PDF** (`views/sign/preview.rs`, `state/zoom.rs`): `Zoom::Fit` (mặc định, co theo cửa sổ) hoặc `Zoom::Ratio` (1.0 = 100% = 96/72 px/pt). Ctrl + lăn/chụm ngón giữ điểm dưới con trỏ qua `ZoomAnchor` → `apply_zoom_anchor` trong lúc vẽ. Handler Ctrl + lăn phải nằm ở phần tử **con** của khung `overflow_scroll` (con chạy trước, `stop_propagation` chặn cuộn); khung cuộn cần `items_start()` — để `stretch` thì nội dung bị ép bằng khung, mất phần tràn để cuộn. Phím tắt Ctrl + = / − / 0 cần focus: vùng xem trước giữ `preview_focus`. Ảnh trang dựng lại theo bậc `preview_tier` (bề rộng × DPI, 1100–4800 px).
- **Mẫu con dấu** (`pdf/stamp.rs`, app `state/stamp_style.rs`): `StampStyle` (kiểu, dòng thông tin, nhãn, ngày, cỡ pt) lưu ở `Settings::stamp_style`; ảnh theo thumbprint ở `Settings::stamp_images` → `%APPDATA%\Moc\stamps\{thumb}-{chu-ky|con-dau}.png` (đã xử lý: thu ≤ 1000 px, bỏ nền trắng, cắt lề). Bố cục **chỉ** tính ở `stamp_layout` — cả bản xem trước (`render_stamp_overlay`) lẫn PDF (`appearance::stamp_content`) dùng chung, đổi một chỗ là khớp cả hai. Ảnh vào PDF là Image XObject + `/SMask`. Kiểu cần ảnh mà chưa có ảnh → rơi về chỉ chữ. Giao diện: bảng bên chỉ giữ việc của lần ký (xem nhanh, trang, lý do/nơi ký, Bảo mật thu gọn); mọi tuỳ chỉnh mẫu nằm trong hộp thoại `Modal::StampStyle` (`views/stamp_style.rs`), mở từ "Sửa mẫu" hoặc Cài đặt. Hình con dấu vẽ một chỗ: `views/sign/stamp_view.rs::stamp_paint`. `StampPlacement` có `w ≤ 0` → lõi tự lấy cỡ của mẫu, đặt góc dưới-phải (CLI dùng).
- **Bố cục co giãn** (`views::Layout::for_width`): bề rộng thanh bên/danh sách/bảng tuỳ chọn theo bề rộng cửa sổ (< 1180 px: thanh bên chỉ biểu tượng + tooltip). Cửa sổ tối thiểu `MIN_WINDOW_W × MIN_WINDOW_H` (900 × 600, `main.rs`); test `preview_keeps_room_at_every_width` giữ ≥ 320 px cho trang PDF. Chiều cao vùng xem trước trừ `TOPBAR_H`, `BANNER_H` (khi dải cập nhật hiện) và thanh trang — đổi các khối này thì sửa hằng số tương ứng.
- **PKCS#11 ở tiến trình con** (`keystore/pkcs11_host.rs`): `main` của app và CLI phải gọi `pkcs11_host::run_host(&args)` sớm rồi `enable_isolation()`; không có `host_exe()` (test) thì chạy trong tiến trình. Giao thức khung u32 LE + JSON; thời hạn List 30 s, Open/Sign 60 s → giết con. `is_pkcs11_module` đọc bảng export PE, **không** `LoadLibrary`. Thêm thao tác PKCS#11 mới = thêm `Request`/`Reply`, không gọi cryptoki trong tiến trình chính.
- **Kiểm tra chữ ký** (`verify/`, `pdf/signatures.rs`, app `state/verify.rs` + `views/verify.rs`, CLI `verify`): chỉ Windows (CNG + `CertGetCertificateChain`). Gốc tin cậy thêm = `x509/roots/*.der` (Vietnam National Root CA, VGCA G2) + `VerifyOptions::extra_roots`. Thứ tự mục kiểm cố định: Toàn vẹn, Phạm vi, Chứng thư, Thời hạn, Dấu thời gian (**không kiểm thu hồi OCSP/CRL** — đã gỡ theo yêu cầu; B-LT chỉ ở đường ký); kết luận ở `verify/mod.rs::finish`. Fixture tạo lại: OpenSSL + `moc-cli sign` với `APPDATA` trỏ thư mục rỗng (không lọt liên hệ/nơi ký của người dùng). Gói `x509/roots/neac-ca.bin` (CA công cộng NEAC, tạo bằng `scripts/fetch_neac.py`) chỉ giúp dựng chuỗi, không phải gốc tin cậy; thiếu CA cấp trên → "Chưa xác định".
- **Dò chứng thư** (`state/identities.rs::rescan`): chỉ khi mở app, bấm Làm mới, đổi PFX/thư viện, hoặc bấm ký/ô chứng thư khi chưa có chứng thư. **Không** dò định kỳ hay tự dò sau lỗi ký (người dùng thấy "Đang dò thiết bị…" nhảy liên tục) — lỗi ký không do PIN thì toast kèm `CHECK_TOKEN_HINT`.
- **Trang Hướng dẫn** (`views/help.rs`): thêm/đổi tính năng thì cập nhật cả thẻ "Mộc làm được gì" và phần chi tiết, cùng README.

## Quy tắc khi làm việc

- **PIN/mật khẩu token: không bao giờ tự nhập.** Muốn ký thử bằng token thật thì chạy `moc-cli` trong tab terminal của người dùng (`run_in_terminal`) để họ tự gõ PIN; với đường kho Windows, hộp thoại PIN của VNPT tự hiện.
  - Script `.ps1` chạy bằng `powershell` 5.1 phải **chỉ chứa ASCII** (5.1 đọc UTF-8 không BOM sai → lỗi cú pháp).
- Ký thử không cần token: PFX test tự tạo bằng OpenSSL (mật khẩu đặt qua `--secret-env`). Không commit PFX/khoá.
- Mọi thay đổi ở `pdf/` phải qua `cargo test -p moc-core` **và** `scripts/verify.py` trên tệp thật — `openssl cms -verify` một mình KHÔNG bắt được lỗi cấu trúc (bài học từ lỗi offset).
- Giao diện: bảng màu giấy – mực – một màu nhấn đỏ son (`theme.rs`), font Segoe UI, không gradient/emoji. Thành phần dùng lại đặt ở `ui/`; dùng `ui::chip`, `ui::toggle`, `ui::button`… thay vì tự dựng lại.

## Bẫy đã gặp (đừng tái phạm)

| Vấn đề | Cách xử lý hiện tại |
|---|---|
| PDF có byte thừa trước `%PDF-` (vd. CV xuất từ TopCV): offset trong tệp tính từ tiêu đề | `pdf/sign.rs`: chưa có chữ ký → cắt bỏ byte thừa; đã có chữ ký → giữ, ghi offset tương đối (`Writer::base`). `check_structure` kiểm trước khi ký |
| `moc.exe` treo khi thoát, ăn 100% CPU, không tắt được (kẹt trong driver đồ hoạ) | Windows.Data.Pdf + GPUI cùng tiến trình. Vẽ trang **luôn** qua `preview::render_page_isolated` (tiến trình con `moc.exe --render-page`); không gọi `render_page` trong app. Tiến trình kẹt chỉ hết khi khởi động lại máy |
| Thử app rồi build lại: exe bị khoá | Chạy bản thử từ **bản sao** exe trong scratchpad; luôn kiểm build thành công trước khi chạy thử |
| lopdf đọc được cả PDF hỏng | Không dựa vào lopdf để xác nhận tệp đúng; dùng Poppler `pdfinfo` |
| CSP cũ của VNPT (PROV_RSA_FULL) | Vẫn ký SHA-256 được qua CAPI fallback; PKCS#11 là đường dự phòng |
| Cùng chứng thư thấy qua kho Windows và PKCS#11 | `keystore::discovery::merge` gộp theo thumbprint → `Identity::alternates`; lựa chọn lưu ở `Settings::preferred_source` |
| Gốc Vietnam National Root CA / VGCA G2 không có trong kho Windows | `x509::complete_chain` tải qua AIA và nhúng vào chữ ký |
| Chứng thư TPM / Windows Hello trong kho MY | Lọc theo provider và tự ký |
| cryptoki panic khi nạp DLL không phải PKCS#11 | `is_pkcs11_module` kiểm export `C_GetFunctionList` trước |
| lopdf 0.38 chỉ tự giải mã PDF có mật khẩu người dùng rỗng | `pdf/inspect.rs::load`: đổi `/Encrypt`→`/EncrypX` (cùng độ dài) để đọc thô, rồi `decrypt` với mật khẩu thật |
| lopdf tính sai khoá khi mở bằng mật khẩu chủ sở hữu (R2–R4); RC4 không báo lỗi mà ra rác | Khôi phục mật khẩu người dùng từ mật khẩu chủ sở hữu (PDF Thuật toán 7) rồi `decrypt_raw` |
| lopdf giải mã cả `/Contents` của chữ ký → AES báo lỗi đệm | Bỏ `/Contents` của từ điển có `/ByteRange` trước khi giải mã |
| Đối tượng mới trong PDF mã hoá | `Writer::obj/obj_bytes` tự mã hoá (`pdf/crypt.rs`); `/Contents` chữ ký KHÔNG mã hoá; trailer phải có `/Encrypt` + `/ID` |
| Thử app bằng computer-use: lăn chuột kèm `ctrl` không tới app (GPUI đọc phím bằng `GetKeyState`, báo `ctrl=false`) | Kiểm Ctrl + lăn bằng tay; tự động thì dùng nút +/− hoặc phím Ctrl + = |
| Python ghi tệp trên Windows đổi `\n` thành CRLF | Mở với `newline=""` khi đọc/ghi mã nguồn |
| GPUI: phần tử `invisible()` không có hitbox — tay nắm ẩn/hiện theo hover không bắt được cú nhấn | Dùng `opacity(0.)` + `group_hover(… opacity(1.))` |
| Menu thả xuống (`ui::dropdown`, `anchored`) không tự đẩy vào trong cửa sổ khi tràn đáy | Ô chọn ở nửa dưới màn hình mở lên trên (`up = true`) |
| Test PDF mã hoá | Fixture tạo bằng lopdf trong `tests/pdf_sign.rs`; `MOC_TEST_OUT=<thư mục>` để xuất tệp cho Poppler xem |

## Môi trường đã biết (máy của người dùng)

- Poppler ở `C:\Program Files\poppler-*\Library\bin`, OpenSSL 3.5 trong PATH (Git).
- TSA đã thử chạy được: `tsa.ca.gov.vn` (VGCA, mặc định), DigiCert, Sectigo, GlobalSign. `tsa.vnpt-ca.vn` là địa chỉ đoán, không trả lời.

## Việc còn mở

- Store: danh tính gói đã điền (app "Mộc Ký số", Store ID `9NTCSD0GMBRP`, tài khoản Partner Center cá nhân, tenant Entra `kymonos1gmail.onmicrosoft.com`); `PublisherDisplayName` "Zoro Co" (đã duyệt). Tiền tố `Name` (`CngtycphncngnghIZISoftwar.`) gắn với tài khoản — xoá app đặt lại cũng không đổi. Chưa thử cài gói (cần ký thử hoặc Developer Mode) và chưa thử luồng cập nhật thật (chỉ chạy được với app cài từ Store).
- Ký từ xa (SmartCA/MySign), PAdES B-LTA (dấu thời gian tài liệu), `/VRI` trong `/DSS`.
- Ký qua PKCS#11 ở tiến trình con chưa thử với token thật (liệt kê đã chạy với VNPT `vnptca_p11_v8.dll`).
- Kiểm tra chữ ký: chưa kiểm chính sách chứng thư (QC statements) hay danh sách tin cậy của Bộ TT&TT; chưa kiểm XML ký (XAdES).
- Quy tắc TSA có sẵn mới chỉ có VGCA (`cms::VENDOR_TSA`) — chỉ thêm máy chủ đã thử chạy được (`moc-cli tsa <url>`).
- B-LT chưa thử với token thật (VNPT có OCSP) — chạy `moc-cli sign … --ltv` trong terminal của người dùng.
