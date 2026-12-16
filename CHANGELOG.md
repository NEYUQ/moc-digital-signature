# Nhật ký thay đổi

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), phiên bản theo [SemVer](https://semver.org/lang/vi/).

## [0.2.0] — 2026-12-16

### Thêm
- Dấu thời gian RFC 3161 (PAdES B-T, CAdES-T). Máy chủ gợi ý: VGCA, DigiCert, Sectigo, GlobalSign; bật/tắt ngay ở bảng ký.
- Hỗ trợ VGCA (Ban Cơ yếu Chính phủ): nhận diện chứng thư chuyên dùng, TSA mặc định `tsa.ca.gov.vn`, dò thư viện token trong thư mục cài đặt của hãng.
- Tự dựng chuỗi chứng thư qua AIA (caIssuers): tải CA trung gian/gốc còn thiếu và nhúng vào chữ ký.
- Tuỳ chọn kiểu chữ ký PDF `adbe.pkcs7.detached` cho phần mềm kiểm tra đời cũ.
- Công cụ dòng lệnh `moc-cli`: `list`, `sign`, `tsa`, `chain`, `inspect`.
- Biểu tượng "khôi phục" cho nút phóng to khi cửa sổ đang phóng to.
- CI (fmt, clippy, test), `rustfmt.toml`, `.editorconfig`, giấy phép MIT.

### Thay đổi
- Tổ chức lại mã nguồn theo miền: `asn1`, `x509`, `keystore`, `cms`, `pdf`, `config` (lõi); `state`, `views`, `ui` (ứng dụng).
- Lịch sử ký ghi thêm thời điểm do TSA xác nhận.

## [0.1.0]

### Thêm
- Ký PDF (PAdES B-B, incremental update) và tệp bất kỳ (.p7s CAdES-BES).
- Nguồn khoá: kho chứng thư Windows (CNG/CryptoAPI), PKCS#11, tệp PFX.
- Con dấu tiếng Việt kéo thả trên bản xem trước; ký hàng loạt.
- Trang Chứng thư số, Lịch sử, Cài đặt.
