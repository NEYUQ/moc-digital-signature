# Chính sách quyền riêng tư — Mộc Ký số

Cập nhật: 16/12/2026

Mộc Ký số ("Mộc") là ứng dụng ký số tài liệu chạy trên máy tính của bạn. Mộc không có máy chủ riêng, không yêu cầu tài khoản, không thu thập dữ liệu phân tích, không hiển thị quảng cáo.

## Dữ liệu lưu trên máy của bạn

Trong thư mục `%APPDATA%\Moc`, Mộc lưu:

- **Cài đặt**: lựa chọn chứng thư, máy chủ dấu thời gian, các tuỳ chọn ký.
- **Lịch sử ký**: thời điểm ký, đường dẫn tệp gốc và tệp đã ký, tên người ký trên chứng thư, nhà cung cấp chứng thư.

Dữ liệu này không được gửi đi đâu. Bạn xoá được bất cứ lúc nào: xoá thư mục trên, hoặc gỡ ứng dụng.

Mộc **không lưu** mã PIN của USB Token, mật khẩu tệp PFX, hay mật khẩu PDF. Khoá riêng của chứng thư không bao giờ rời khỏi token hay kho chứng thư Windows.

## Dữ liệu gửi ra mạng

Nội dung tài liệu **không rời khỏi máy**. Mộc chỉ kết nối mạng trong các trường hợp sau:

| Khi nào | Gửi tới | Nội dung gửi |
|---|---|---|
| Bật dấu thời gian | Máy chủ dấu thời gian (TSA) bạn chọn, mặc định `tsa.ca.gov.vn` | Giá trị băm của chữ ký (không thể suy ra nội dung tài liệu) |
| Bật lưu thông tin kiểm tra lâu dài (B-LT) | Máy chủ OCSP và địa chỉ CRL ghi trong chứng thư | Số hiệu (serial) của chứng thư để hỏi trạng thái thu hồi |
| Chứng thư thiếu chứng thư CA trung gian/gốc | Địa chỉ CA ghi trong chứng thư (AIA) | Yêu cầu tải chứng thư CA công khai |
| Mở app và mỗi 6 giờ | Microsoft Store | Yêu cầu kiểm tra bản cập nhật (theo chính sách của Microsoft) |

Các máy chủ trên do nhà cung cấp chứng thư, đơn vị dấu thời gian hoặc Microsoft vận hành, theo chính sách quyền riêng tư của họ.

## Liên hệ

Câu hỏi về chính sách này: kymonos1@gmail.com
