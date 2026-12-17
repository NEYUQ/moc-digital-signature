# Nhật ký thay đổi

Định dạng theo [Keep a Changelog](https://keepachangelog.com/vi/1.1.0/), phiên bản theo [SemVer](https://semver.org/lang/vi/).

## [Chưa phát hành]

### Thêm
- Kiểm tra chữ ký (trang *Kiểm tra chữ ký*, `moc-cli verify`): PDF đã ký và `.p7s`/`.p7m`; toàn vẹn, phần sửa sau khi ký, chuỗi tới gốc tin cậy (nhúng sẵn Vietnam National Root CA và RootCA chuyên dùng Chính phủ G2), thời hạn, thu hồi (OCSP/CRL nhúng rồi trực tuyến), dấu thời gian; kết luận Hợp lệ / Chưa xác định / Không hợp lệ. Mở từ Lịch sử hoặc bằng *Open with*.
- PAdES B-LT: thu OCSP (dự phòng CRL) cho chuỗi người ký và chuỗi TSA, nhúng vào `/DSS`; dừng ký nếu chứng thư đã bị thu hồi. Lịch sử ghi trạng thái B-LT.
- Ký PDF có mật khẩu (RC4, AES-128, AES-256; mật khẩu người dùng hoặc chủ sở hữu), giữ nguyên lớp bảo vệ; xem trước trang có mật khẩu.
- Tự chọn TSA theo nhà cung cấp chứng thư (mặc định tắt; VGCA → TSA VGCA), quy tắc do người dùng đặt, TSA tự thêm, nút thử kết nối TSA.
- Trang Hướng dẫn trong ứng dụng.
- Phát hành qua Microsoft Store: gói MSIX (`scripts/package.ps1`, `packaging/AppxManifest.xml`, logo), mở tệp bằng Mộc từ Explorer.
- Bản cập nhật bắt buộc qua Store: tạm ngừng ký (vẫn xem được), nhớ trạng thái khi mất mạng; bản không bắt buộc chỉ nhắc.
- `moc-cli`: `--ltv`/`--no-ltv`, `--tsa-auto`, `--pdf-password-env`, `inspect --password-env`, lệnh `revocation`.
- `scripts/verify.py`: kiểm `/DSS` bằng OpenSSL, tuỳ chọn `--password`.

### Thay đổi
- Thư viện PKCS#11 chạy trong tiến trình con riêng, có thời hạn cho mỗi thao tác: driver token treo hay sập không còn làm treo Mộc. Nhận diện thư viện PKCS#11 bằng bảng export PE, không nạp DLL. Các thư viện được dò song song.
- Chỉ dò chứng thư khi mở ứng dụng, khi bấm Làm mới (hoặc bấm ô chứng thư lúc chưa có chứng thư); bỏ dò lại mỗi 10 giây. Ký lỗi không do PIN thì nhắc kiểm tra USB Token rồi bấm Làm mới.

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
