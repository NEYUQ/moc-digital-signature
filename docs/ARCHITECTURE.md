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

## PKCS#11 trong tiến trình riêng

Driver token của các hãng hay treo hoặc sập, nên DLL PKCS#11 không bao giờ được nạp vào tiến trình chính. `keystore::pkcs11_host::Host` chạy `moc.exe --pkcs11-host <dll>` (hoặc `moc-cli`), trao đổi khung `u32 LE độ dài + JSON` qua stdin/stdout: `List` → danh sách `TokenCert`; `Open {slot, key_id, pin, alg}` mở phiên và đăng nhập; `Sign {digest}` ký. Mỗi yêu cầu có thời hạn (List 30 s, Open/Sign 60 s); quá hạn thì giết tiến trình con và báo lỗi. `RemoteSigner` bọc `Host` thành `RawSigner` nên phần còn lại của luồng ký không đổi. Kiểm "có phải PKCS#11 không" bằng cách đọc bảng export PE (`C_GetFunctionList`, đúng kiến trúc máy) — không `LoadLibrary`, nên `DllMain` của DLL lạ không chạy trong Mộc. Mỗi thư viện được liệt kê song song. Không có `host_exe` (test, thư viện dùng trực tiếp) thì chạy trong tiến trình như cũ.

## Kiểm tra chữ ký

```
verify::verify_path ─┬─ PDF ─► pdf::signatures::find ─► (mỗi chữ ký) verify::cms::verify ─┐
                     └─ .p7s ─► detached_content_path ─► verify::cms::verify ──────────────┤
                                                                                         ▼
                        trust::build_chain ─► revocation::check ─► verify_timestamp ─► Verdict
```

- `pdf::signatures::find` đọc trường `/Sig` (kể cả `/DocTimeStamp`), kiểm `/ByteRange` (bắt đầu ở 0, lỗ đúng bằng `/Contents`, không chồng nhau), lấy `/Contents` thô từ tệp, phân loại các bản cập nhật sau chữ ký (`LaterUpdate::{Signature, Validation, Other}` theo `%%EOF`) và đọc `/DSS`. PDF có mật khẩu đọc qua `inspect::load`.
- `verify::cms`: khớp người ký theo issuer+serial hoặc SKI, `messageDigest`, `signingCertificate(V2)`, chữ ký trên `signedAttrs` (thẻ SET) bằng CNG (RSA PKCS#1, RSA-PSS, ECDSA). Dấu thời gian: kiểm token như một CMS rồi so `messageImprint` với giá trị chữ ký.
- `verify::trust`: `CertGetCertificateChain` với kho phụ (chứng thư trong chữ ký + `/DSS`); chấp nhận gốc lạ chỉ khi là gốc Việt Nam có sẵn (`x509/roots/`: Vietnam National Root CA, RootCA chuyên dùng Chính phủ G2) hoặc gốc người dùng thêm (`--ca`). Bỏ qua cờ thời gian/thu hồi của Windows — tự kiểm theo thời điểm ký.
- `verify::revocation`: OCSP/CRL nhúng (CMS `adbe-revocationInfoArchival`, `/DSS`) trước, có kiểm chữ ký của phản hồi; thiếu thì hỏi OCSP rồi CRL trực tuyến (tắt được).
- Kết luận theo ETSI EN 319 102-1: có mục `Fail` → *Không hợp lệ*; chuỗi hoặc thu hồi chưa xác định → *Chưa xác định*; bị thu hồi sau thời điểm dấu thời gian tin cậy → vẫn hợp lệ, kèm cảnh báo.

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
| PKCS#11 ở tiến trình con | Một driver treo không được kéo cả cửa sổ theo; giết được tiến trình con, không giết được luồng kẹt trong DLL. |
| Kiểm tra chữ ký bằng CNG + CertGetCertificateChain | Không thêm crate mật mã; dùng đúng thuật toán Windows hỗ trợ, gốc tin cậy của Windows cộng hai gốc Việt Nam nhúng sẵn. |
| TSA mặc định là VGCA | Máy chủ trong nước, phản hồi nhanh, miễn phí; gốc của nó được bổ sung qua AIA. |
| Không lưu PIN | Mỗi lần mở phiên là một lần hỏi. |
