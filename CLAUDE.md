# CLAUDE.md — ghi chú cho Claude Code

Mộc: ứng dụng ký số tài liệu cho Windows, Rust + GPUI 0.3. Người dùng là người Việt — **trả lời và viết chữ trên giao diện bằng tiếng Việt có dấu**. Kiến trúc chi tiết: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Lệnh

```powershell
cargo run --release                          # app (default-member là moc-app → moc.exe)
cargo run --release -p moc-cli -- list       # CLI: list | sign | tsa | chain | inspect
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python -I scripts/verify.py <tệp.pdf|tệp.p7s> [--ca goc.pem]   # kiểm độc lập bằng Poppler + OpenSSL
```

- Nếu `moc.exe` đang mở thì build báo `Access is denied` (tệp bị khoá). **Không tắt cửa sổ của người dùng** — build sang thư mục khác: `cargo build --release -p moc-app --target-dir target/verify`.
- Build release đầu tiên của GPUI mất vài phút; chạy lệnh dài trong nền.
- Python trên máy là bản Store: luôn dùng `python -I`, đọc/ghi tệp với `encoding="utf-8"` (mặc định cp1252 làm vỡ tiếng Việt).

## Bố cục

```
crates/moc-core/src/   asn1/ x509/ keystore/ cms/ pdf/ config/ detached.rs job.rs
crates/moc-cli/src/    main.rs (clap)
crates/moc-app/src/    state/ (logic, MocApp) · views/ (giao diện) · ui/ (thành phần) · theme.rs
crates/moc-app/assets/icons/   SVG vẽ tay; thêm icon thì đăng ký trong ui/assets.rs (macro icons!)
crates/moc-core/tests/         test tích hợp PDF (chữ ký giả, fixture test-signer.der)
scripts/verify.py              kiểm tra ngoài
```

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

## Môi trường đã biết (máy của người dùng)

- USB Token **VNPT-CA Ace** (SecureMetric ST3Ace), driver CSP "VNPT-CA Ace PKI Token CSP v1.0", PKCS#11 `vnptca_p11_v8.dll` (Program Files, "VNPT eContract"). Chỉ một chứng thư test còn hạn (thumbprint bắt đầu `C1FC286B`, hết hạn 19/05/2027). Thông tin cá nhân trên chứng thư không đưa ra ngoài.
- Poppler ở `C:\Program Files\poppler-*\Library\bin`, OpenSSL 3.5 trong PATH (Git).
- TSA đã thử chạy được: `tsa.ca.gov.vn` (VGCA, mặc định), DigiCert, Sectigo, GlobalSign. `tsa.vnpt-ca.vn` là địa chỉ đoán, không trả lời.

## Việc còn mở

- PAdES B-LT (nhúng OCSP/CRL), ký từ xa (SmartCA/MySign), PDF có mật khẩu.
- Gợi ý chưa làm: tự chọn TSA theo nhà cung cấp chứng thư (VGCA → TSA VGCA).
