//! Trang "Hướng dẫn": Mộc làm được gì và cách dùng từng phần.

use crate::state::{MocApp, Page};
use crate::theme as t;
use crate::ui::{self, button, icon};
use gpui::{AnyElement, Context, FontWeight, IntoElement, SharedString, Window, div, prelude::*, px};

/// Thẻ một khả năng của Mộc.
fn capability(ic: &'static str, title: &str, body: &str) -> impl IntoElement {
    ui::card()
        .min_w_0()
        .p(px(16.))
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.))
                .child(
                    div()
                        .size(px(30.))
                        .flex_none()
                        .rounded(px(8.))
                        .bg(t::seal_soft())
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(ic, 16., t::seal())),
                )
                .child(div().font_weight(FontWeight::SEMIBOLD).child(title.to_string())),
        )
        .child(div().text_size(px(12.5)).text_color(t::ink2()).child(body.to_string()))
}

/// Một bước trong "Bắt đầu nhanh".
fn step(n: usize, title: &str, body: &str) -> impl IntoElement {
    div()
        .flex()
        .gap(px(12.))
        .child(
            div()
                .size(px(24.))
                .flex_none()
                .rounded_full()
                .border_1()
                .border_color(t::seal())
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(12.))
                .font_weight(FontWeight::BOLD)
                .text_color(t::seal())
                .child(n.to_string()),
        )
        .child(
            div()
                .flex_1()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(div().font_weight(FontWeight::MEDIUM).child(title.to_string()))
                .child(div().text_size(px(12.5)).text_color(t::ink2()).child(body.to_string())),
        )
}

/// Một chủ đề hướng dẫn: tiêu đề + các đoạn văn (đoạn bắt đầu bằng `$ `
/// được hiển thị như dòng lệnh).
fn topic(title: &str, paras: &[&str]) -> impl IntoElement {
    div()
        .flex()
        .flex_wrap()
        .gap_x(px(32.))
        .gap_y(px(10.))
        .py(px(20.))
        .border_t_1()
        .border_color(t::border())
        .child(div().w(px(220.)).flex_none().font_weight(FontWeight::SEMIBOLD).child(title.to_string()))
        .child(div().flex_1().min_w(px(300.)).max_w(px(640.)).flex().flex_col().gap(px(8.)).children(paras.iter().map(
            |p| -> AnyElement {
                match p.strip_prefix("$ ") {
                    Some(cmd) => div()
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .bg(t::surface_sunken())
                        .font_family("Consolas")
                        .text_size(px(12.5))
                        .text_color(t::ink())
                        .child(SharedString::from(cmd.to_string()))
                        .into_any_element(),
                    None => div().text_color(t::ink2()).child(SharedString::from(p.to_string())).into_any_element(),
                }
            },
        )))
}

impl MocApp {
    pub fn render_help(&mut self, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let cols = super::Layout::of(window).grid_cols(260., 12.);
        div()
            .id("help-page")
            .size_full()
            .overflow_y_scroll()
            .px(px(28.))
            .pt(px(24.))
            .pb(px(40.))
            .flex()
            .flex_col()
            .gap(px(28.))
            // ---------------------------------------------------- giới thiệu
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_end()
                    .justify_between()
                    .gap(px(16.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .max_w(px(680.))
                            .child(div().text_size(px(20.)).font_weight(FontWeight::BOLD).child("Mộc làm được gì"))
                            .child(div().text_color(t::ink2()).child(
                                "Ký số tài liệu bằng USB Token hoặc tệp PFX của các nhà cung cấp chứng thư tại Việt Nam — theo chuẩn châu Âu (PAdES/CAdES) mà phần mềm kiểm tra phổ biến đều đọc được. Tài liệu không rời khỏi máy của bạn.",
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.))
                            .flex_none()
                            .child(
                                button("help-settings", "Mở Cài đặt")
                                    .icon("sliders")
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.navigate(Page::Settings, cx))),
                            )
                            .child(
                                button("help-sign", "Ký tài liệu")
                                    .primary()
                                    .icon("pen")
                                    .build()
                                    .on_click(cx.listener(|this, _, _, cx| this.navigate(Page::Sign, cx))),
                            ),
                    ),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(cols)
                    .gap(px(12.))
                    .child(capability(
                        "pen",
                        "Ký PDF chuẩn PAdES",
                        "Mức B-B, B-T (có dấu thời gian) và B-LT (kiểm tra dài hạn). Con dấu tiếng Việt kèm ảnh chữ ký tay và con dấu đỏ, kéo thả và kéo giãn trên trang; ký nối tiếp nhiều người mà chữ ký trước vẫn hợp lệ.",
                    ))
                    .child(capability(
                        "shield",
                        "Kiểm tra chữ ký",
                        "Mở PDF đã ký hoặc tệp .p7s để biết chữ ký còn nguyên vẹn không, ai ký, lúc nào, chứng thư có tin cậy và còn hiệu lực không — kể cả chữ ký do phần mềm khác tạo.",
                    ))
                    .child(capability(
                        "file",
                        "Ký mọi loại tệp",
                        "Word, Excel, XML, ZIP, ảnh… được ký rời thành tệp .p7s (CAdES) nằm cạnh tệp gốc; tệp gốc giữ nguyên.",
                    ))
                    .child(capability(
                        "usb",
                        "USB Token và tệp PFX",
                        "VNPT, Viettel, BKAV, FPT, MISA, CA2, VGCA… qua kho chứng thư Windows (hộp thoại PIN của hãng) hoặc thư viện PKCS#11 (chạy trong tiến trình riêng — driver lỗi không làm treo Mộc). Cắm token sau khi mở Mộc thì bấm Làm mới.",
                    ))
                    .child(capability(
                        "clock",
                        "Dấu thời gian",
                        "TSA của VGCA, DigiCert, Sectigo, GlobalSign hoặc máy chủ riêng của bạn; có thể tự chọn TSA theo nhà cung cấp chứng thư.",
                    ))
                    .child(capability(
                        "shield",
                        "Kiểm tra dài hạn (B-LT)",
                        "Nhúng phản hồi OCSP/CRL vào PDF để chữ ký vẫn kiểm tra được sau khi chứng thư hết hạn hoặc CA ngừng dịch vụ.",
                    ))
                    .child(capability(
                        "lock",
                        "PDF có mật khẩu",
                        "Mở bằng mật khẩu người dùng hoặc chủ sở hữu, ký mà vẫn giữ nguyên lớp bảo vệ (RC4, AES-128, AES-256).",
                    ))
                    .child(capability(
                        "fit",
                        "Xem trước rõ nét",
                        "Ctrl + lăn chuột để thu phóng 25–400%, kéo để di chuyển; con dấu đặt chính xác ở mọi mức. Giao diện tự co giãn từ màn hình nhỏ tới 4K.",
                    ))
                    .child(capability(
                        "check",
                        "Ký hàng loạt",
                        "Kéo nhiều tệp vào cùng lúc, nhập PIN một lần cho cả lô. Lịch sử ghi lại từng lần ký.",
                    ))
                    .child(capability(
                        "cert",
                        "Tự dựng chuỗi chứng thư",
                        "Thiếu CA trung gian hay gốc (như gốc chuyên dùng của VGCA)? Mộc tải theo AIA và nhúng vào chữ ký.",
                    ))
                    .child(capability(
                        "terminal",
                        "Dòng lệnh moc-cli",
                        "Mọi việc ứng dụng làm được đều có lệnh tương ứng — để tự động hoá hoặc tích hợp vào quy trình khác.",
                    )),
            )
            // ---------------------------------------------------- bắt đầu nhanh
            .child(
                ui::card()
                    .p(px(20.))
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(ui::section_label("Bắt đầu nhanh"))
                    .child(step(
                        1,
                        "Cắm USB Token (hoặc thêm tệp PFX)",
                        "Cài driver của nhà cung cấp trước. Mộc dò chứng thư một lần khi mở; cắm token sau đó thì bấm Làm mới ở trang Chứng thư số (hoặc bấm ô chứng thư ở bảng ký).",
                    ))
                    .child(step(
                        2,
                        "Kéo tài liệu vào trang Ký tài liệu",
                        "PDF hiện bản xem trước — kéo con dấu tới chỗ muốn đặt, chọn trang đầu/cuối, hoặc tắt để ký ẩn. Tệp khác sẽ được ký rời .p7s.",
                    ))
                    .child(step(
                        3,
                        "Bấm Ký và nhập PIN",
                        "Hộp thoại PIN là của hãng token (kho Windows) hoặc của Mộc (PKCS#11, PFX). Tệp đã ký được lưu thành tệp mới có hậu tố _signed.",
                    )),
            )
            // ---------------------------------------------------- chi tiết
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(div().text_size(px(16.)).font_weight(FontWeight::SEMIBOLD).pb(px(4.)).child("Hướng dẫn chi tiết"))
                    .child(topic(
                        "Con dấu và chữ ký ẩn",
                        &[
                            "Con dấu ghi người ký, tổ chức, thời điểm và lý do ký. Kéo trên trang để đặt vị trí (mặc định ở góc dưới-phải). Vị trí được nhớ theo tỉ lệ nên dùng được cho cả lô tệp khác khổ giấy.",
                            "Bốn kiểu: Chỉ chữ, Chữ ký tay (ảnh chữ ký + thông tin), Chữ ký + con dấu (con dấu đỏ trùm khoảng 1/3 chữ ký về bên trái, như thể thức của cơ quan, tổ chức) và Chỉ ảnh. Ảnh PNG/JPEG gắn riêng cho từng chứng thư; ảnh nền trắng tự bỏ nền.",
                            "Kéo ô vuông ở góc dưới-phải con dấu để đổi cỡ. Bấm \"Sửa mẫu\" (hoặc vào Cài đặt → Mẫu con dấu) để chọn kiểu, gắn ảnh, chọn dòng thông tin (chức vụ, mã số, email, số serial…), nhãn tiếng Việt/English/song ngữ và cách ghi ngày; \"Cỡ mặc định\" trả về cỡ của kiểu.",
                            "Lý do ký: gõ tự do hoặc bấm mũi tên để chọn lý do có sẵn; lý do tự gõ được nhớ lại cho lần sau.",
                            "Tắt con dấu để ký ẩn: chữ ký vẫn hợp lệ và hiện trong bảng Chữ ký của trình đọc PDF.",
                        ],
                    ))
                    .child(topic(
                        "Xem trước và thu phóng",
                        &[
                            "Giữ Ctrl và lăn chuột trên trang để phóng to/thu nhỏ quanh vị trí con trỏ; trên touchpad có thể chụm hai ngón. Bàn phím: Ctrl + = phóng to, Ctrl + − thu nhỏ, Ctrl + 0 về vừa khung (bấm vào trang trước để dùng phím tắt).",
                            "Thanh dưới trang có nút −/+, mức hiện tại (bấm để về 100%) và nút vừa khung. Khi trang lớn hơn khung, lăn chuột để cuộn (Shift + lăn để cuộn ngang) hoặc kéo nền để di chuyển.",
                            "Mức thu phóng giữ nguyên khi chuyển trang hay tài liệu. Cửa sổ hẹp thì thanh bên thu gọn thành biểu tượng — rê chuột để xem tên.",
                        ],
                    ))
                    .child(topic(
                        "Dấu thời gian",
                        &[
                            "Bật trong bảng ký hoặc Cài đặt. Mộc chỉ gửi giá trị băm của chữ ký tới máy chủ TSA, không gửi nội dung tài liệu.",
                            "Tự chọn TSA theo nhà cung cấp (mặc định tắt): bật trong Cài đặt → Dấu thời gian. Có sẵn quy tắc VGCA → TSA của Ban Cơ yếu; thêm quy tắc riêng cho nhà cung cấp khác. Chứng thư chưa có quy tắc dùng máy chủ mặc định.",
                            "TSA riêng: nhập tên và địa chỉ ở mục TSA tự thêm, bấm Thử để kiểm tra máy chủ trả lời đúng chuẩn RFC 3161 trước khi dùng.",
                        ],
                    ))
                    .child(topic(
                        "Kiểm tra dài hạn (PAdES B-LT)",
                        &[
                            "Bật trong Cài đặt → Định dạng và kiểm tra dài hạn. Sau khi ký, Mộc hỏi máy chủ OCSP của CA (không được thì tải CRL) cho chứng thư người ký, các CA trung gian và chứng thư máy chủ dấu thời gian, rồi nhúng vào từ điển /DSS của PDF.",
                            "Nếu CA báo chứng thư đã bị thu hồi, Mộc dừng và không ký. Nếu máy chủ của CA không trả lời, chữ ký vẫn được tạo (mức B-T) và thông báo cho biết phần dữ liệu còn thiếu.",
                            "Nên bật kèm dấu thời gian: B-LT đầy đủ = chữ ký + dấu thời gian + dữ liệu thu hồi.",
                        ],
                    ))
                    .child(topic(
                        "PDF có mật khẩu",
                        &[
                            "Tệp cần mật khẩu hiện biểu tượng khoá trong danh sách — bấm vào để nhập. Tệp chỉ có mật khẩu chủ sở hữu (mở không cần mật khẩu) vẫn ký được nếu chủ sở hữu cho phép điền biểu mẫu/chú thích; nếu không, nhập mật khẩu chủ sở hữu.",
                            "Tệp đã ký giữ nguyên mật khẩu và quyền như tệp gốc. Mật khẩu chỉ nằm trong bộ nhớ khi ứng dụng đang mở, không ghi xuống đĩa.",
                        ],
                    ))
                    .child(topic(
                        "Kiểu chữ ký PDF",
                        &[
                            "PAdES (ETSI.CAdES.detached) là chuẩn hiện hành, khuyến nghị cho hồ sơ điện tử. Chọn PKCS#7 tương thích (adbe.pkcs7.detached) khi phần mềm hoặc cổng dịch vụ công phía nhận còn đời cũ.",
                        ],
                    ))
                    .child(topic(
                        "USB Token",
                        &[
                            "Mặc định Mộc ký qua kho chứng thư Windows — driver của hãng tự hiện hộp thoại PIN. Token chỉ có thư viện .dll, hoặc CSP cũ không ký được SHA-256: thêm thư viện PKCS#11 trong Cài đặt (Mộc tự dò ở System32 và thư mục cài đặt của hãng).",
                            "Thư viện PKCS#11 của hãng được nạp trong một tiến trình con riêng. Driver treo hay lỗi thì Mộc chỉ dừng tiến trình đó (sau 30–60 giây) và báo lỗi, cửa sổ chính vẫn dùng được.",
                            "Cùng một chứng thư thấy được qua cả hai đường thì chỉ hiện một lần; chọn đường ký trong mục Chứng thư số. Khi driver báo không tìm thấy khóa, chứng thư lưu trong Windows được loại khỏi danh sách.",
                        ],
                    ))
                    .child(topic(
                        "Kiểm tra chữ ký",
                        &[
                            "Vào trang Kiểm tra chữ ký rồi kéo tệp vào (hoặc bấm nút khiên ở Lịch sử). Nhận PDF đã ký và chữ ký rời .p7s/.p7m; thả tệp gốc thì Mộc tự tìm tệp .p7s nằm cạnh, thả .p7s thì tự tìm tệp gốc để đối chiếu.",
                            "Mỗi chữ ký được kiểm: toàn vẹn (nội dung không đổi kể từ khi ký), phạm vi (phần được sửa sau khi ký, nếu có), chuỗi chứng thư tới CA gốc tin cậy, thời hạn chứng thư lúc ký, trạng thái thu hồi (OCSP/CRL nhúng trong tệp trước, rồi hỏi trực tuyến) và dấu thời gian.",
                            "Kết luận: Hợp lệ — mọi điều kiện đạt. Chưa xác định — nội dung nguyên vẹn nhưng chưa khẳng định được nguồn gốc hoặc trạng thái thu hồi (CA gốc lạ, mất mạng…). Không hợp lệ — tài liệu bị sửa, chữ ký sai hoặc chứng thư bị thu hồi trước khi ký.",
                            "Gốc Vietnam National Root CA và gốc chuyên dùng Chính phủ (VGCA) có sẵn trong Mộc, không cần cài vào Windows. Tắt \"Kiểm tra trực tuyến\" để không ra mạng; khi đó chỉ dùng dữ liệu thu hồi nhúng trong tệp.",
                        ],
                    ))
                    .child(topic(
                        "Người nhận kiểm tra chữ ký",
                        &[
                            "Gửi kèm hướng dẫn: người nhận có thể dùng chính Mộc (trang Kiểm tra chữ ký) hoặc phần mềm khác.",
                            "PDF: mở bằng Adobe Acrobat Reader, Foxit hoặc công cụ kiểm tra của cơ quan nhận; xem bảng Chữ ký. Gốc của CA Việt Nam (Vietnam National Root CA, gốc chuyên dùng VGCA) có thể cần được thêm vào danh sách tin cậy.",
                            ".p7s: phần mềm hỗ trợ CAdES, hoặc lệnh OpenSSL:",
                            "$ openssl cms -verify -binary -inform DER -in tep.docx.p7s -content tep.docx -noverify",
                        ],
                    ))
                    .child(topic(
                        "Dòng lệnh moc-cli",
                        &[
                            "Liệt kê chứng thư, ký nhiều tệp, ký PDF có mật khẩu, kiểm tra TSA, trạng thái thu hồi và kiểm tra chữ ký:",
                            "$ moc-cli list",
                            "$ moc-cli sign hop-dong.pdf --cert 1 --stamp --ltv --tsa-auto",
                            "$ moc-cli sign mat.pdf --pdf-password-env MAT_KHAU_PDF",
                            "$ moc-cli tsa",
                            "$ moc-cli revocation chung-thu.cer",
                            "$ moc-cli verify hop-dong_signed.pdf bao-cao.docx.p7s",
                        ],
                    ))
                    .child(topic(
                        "Khi gặp lỗi",
                        &[
                            "Không thấy chứng thư: kiểm tra driver token đã cài, rút ra cắm lại rồi bấm Làm mới (Mộc không tự dò lại). Chứng thư hết hạn được liệt kê nhưng không dùng để ký.",
                            "Sai PIN: lô ký dừng ngay để tránh khoá token. Hầu hết token bị khoá sau 3–5 lần sai — khi đó cần liên hệ nhà cung cấp.",
                            "Dấu thời gian lỗi: thử máy chủ khác trong Cài đặt (nút Thử kết nối), hoặc tắt dấu thời gian nếu đang không có mạng.",
                        ],
                    ))
                    .child(topic(
                        "Cập nhật",
                        &[
                            "Mộc cập nhật qua Microsoft Store. Khi có bản mới, một dải thông báo hiện dưới thanh tiêu đề; bấm Cập nhật ngay để mở hộp thoại của Store.",
                            "Bản cập nhật bắt buộc (thường sửa lỗi ảnh hưởng tới chữ ký): Mộc tạm ngừng ký tệp mới cho tới khi cập nhật, nhưng vẫn xem được lịch sử, chứng thư và cài đặt. Lô đang ký dở vẫn chạy nốt.",
                        ],
                    ))
                    .child(topic(
                        "Quyền riêng tư",
                        &[
                            "Mộc không lưu mã PIN hay mật khẩu PDF. Ra mạng chỉ có: giá trị băm gửi tới TSA, số hiệu chứng thư gửi tới máy chủ OCSP (khi ký B-LT hoặc kiểm tra chữ ký trực tuyến), việc tải chứng thư/CRL công khai của CA, và kiểm tra bản cập nhật với Microsoft Store.",
                        ],
                    )),
            )
            .into_any_element()
    }
}
