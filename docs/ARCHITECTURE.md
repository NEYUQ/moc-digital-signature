# Kiến trúc

## Các crate

```
moc-app (GPUI) ──┐
                 ├──► moc-core
moc-cli ─────────┘
```

`moc-core` không biết gì về giao diện. Mọi thứ ứng dụng làm được thì dòng lệnh cũng làm được, và ngược lại — `moc-cli` vì vậy cũng là công cụ kiểm thử thực tế cho lõi.

## Luồng ký

```
keystore::discover ─► Identity ─► Identity::complete_chain (AIA)
                                        │
                     keystore::open ─► Box<dyn RawSigner>   (mở phiên một lần cho cả lô)
                                        │
                     sign_file ─┬─ PDF ─► pdf::sign_pdf ─► cms::build_detached ─► (TSA)
                                └─ khác ► detached::sign_detached ─► cms::build_detached ─► (TSA)
```

1. **Dò chứng thư** (`keystore::discover`): kho `MY` của Windows, các token PKCS#11 (tự dò + thêm tay), các tệp PFX người dùng đã thêm. Bỏ qua chứng thư tự ký, không có quyền ký, hoặc của TPM.
2. **Hoàn thiện chuỗi** (`x509::complete_chain`): đi ngược từ chứng thư người ký; cấp trên nào thiếu thì tải theo caIssuers, chấp nhận DER, PEM và PKCS#7 `.p7c`. Lỗi mạng không chặn việc ký.
3. **Mở phiên** (`keystore::open`): trả về `RawSigner` — chỉ một việc là ký giá trị băm SHA-256. Mọi khác biệt giữa CNG, CryptoAPI cũ và PKCS#11 (tiền tố DigestInfo, ECDSA r‖s → DER, đảo byte của CAPI) nằm gọn trong `keystore`.
4. **Dựng CMS** (`cms::build_detached`): thuộc tính ký `contentType`, `messageDigest`, `signingCertificateV2` (và `signingTime` với .p7s / PKCS#7). Sau khi ký, nếu bật TSA thì băm giá trị chữ ký, xin TimeStampToken và gắn vào thuộc tính không ký `signatureTimeStampToken`. TSA lấy theo `Settings::tsa_for(cert)`: máy chủ mặc định, hoặc — khi bật `tsa_by_vendor` (mặc định tắt) — quy tắc theo nhà cung cấp (người dùng đặt trong `vendor_tsa`, sau đó tới `cms::VENDOR_TSA`).
5. **B-LT** (tuỳ chọn `ltv`): `x509::revocation::collect` hỏi OCSP (không được thì tải CRL) cho chuỗi người ký *trước* khi ký — chứng thư bị thu hồi thì dừng; sau khi ký thì thêm chuỗi của TSA (lấy trong token). `pdf::ltv::append_dss` nối `/DSS` (Certs/OCSPs/CRLs) bằng một lần cập nhật tăng dần nữa. Máy chủ không trả lời chỉ ghi vào `LtvReport::missing`.

## PDF

`pdf::sign_pdf` không viết lại tệp. Nó nối vào cuối:

- trường chữ ký + annotation (gắn vào `/Annots` của trang và `/AcroForm`),
- XObject hình con dấu (nếu bật), font Type0/Identity-H với subset Arial và `ToUnicode`,
- từ điển `/Sig` với `/ByteRange` và `/Contents` giữ chỗ,
- bảng xref (dạng bảng hoặc xref stream, theo đúng kiểu của tệp gốc) và trailer `/Prev`.

Sau đó băm hai đoạn ByteRange, ký, và ghi đè CMS (hex) vào chỗ giữ sẵn. Chỗ giữ được ước lượng theo độ dài chuỗi chứng thư, cộng 12 KiB khi có dấu thời gian.

Mọi lần nối dùng chung `serialize::Update` (xref đúng kiểu tệp gốc, trailer `/Prev`, tự kiểm `check` trước khi ký).

**PDF có mật khẩu**: `inspect::load(bytes, password)` giải mã (lỗi `PasswordError::{Required, Incorrect, Restricted}` để giao diện hỏi lại). Đối tượng mới được mã hoá bằng khoá của chính nó (`pdf/crypt.rs`); riêng `/Contents` của chữ ký để nguyên theo chuẩn. Tệp đã ký giữ nguyên mật khẩu và quyền của tệp gốc. Xem trước: mật khẩu gửi cho tiến trình con qua stdin.

Toạ độ con dấu do giao diện gửi xuống là tỉ lệ 0..1 theo trang *như người dùng nhìn thấy* (gốc trên-trái). `pdf::appearance` đổi sang toạ độ PDF và xử lý `/Rotate`.

## Ứng dụng

- `state/` — một entity `MocApp` duy nhất; mỗi tệp là một mảng thao tác (`documents`, `identities`, `stamp`, `signing`, `notify`). Việc nặng (đọc PDF, dựng ảnh trang, ký, mạng) chạy trên `background_executor`; phiên ký được chuyển qua lại giữa các tác vụ để PIN chỉ nhập một lần.
- `views/` — chỉ dựng giao diện từ trạng thái; thao tác gọi phương thức của `MocApp`.
- `ui/` — thành phần không biết về `MocApp`: nút, chip, công tắc, thẻ, ô nhập hỗ trợ IME.

## Quyết định thiết kế

| Quyết định | Lý do |
|---|---|
| Tự viết DER thay vì kéo crate ASN.1 | CMS ở đây chỉ cần vài cấu trúc; kiểm soát từng byte giúp so khớp với OpenSSL/Adobe dễ hơn. |
| Kho Windows là đường mặc định | Driver token Việt Nam đều đăng ký vào kho; hộp thoại PIN của hãng quen thuộc với người dùng và Mộc không chạm vào PIN. |
| PKCS#11 là đường phụ | Cho token chỉ có `.dll`, hoặc CSP cũ không ký được SHA-256. |
| TSA mặc định là VGCA | Máy chủ trong nước, phản hồi nhanh, miễn phí; gốc của nó được bổ sung qua AIA. |
| Không lưu PIN | Mỗi lần mở phiên là một lần hỏi. |
