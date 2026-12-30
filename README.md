# Tax Updater

Ứng dụng nhỏ gọn trên Windows giúp tự động kiểm tra, gỡ bản cũ, cài bản mới và bảo vệ dữ liệu tờ khai cho **HTKK** và **iTaxViewer** chỉ với vài thao tác bấm chuột.

## Tải phần mềm

- **Tải bản mới nhất (v1.4.1):** [Tải tại trang Releases](https://github.com/TaiGiap/tax-updater-rs/releases/latest) — mở mục **Assets**, tải file `tax_updater-windows-x86.zip` và giải nén để lấy `tax_updater.exe`.
- **Xem tất cả các bản phát hành:** [Danh sách Releases](https://github.com/TaiGiap/tax-updater-rs/releases).

## Hệ điều hành hỗ trợ

- **Windows 7 SP1** (32-bit và 64-bit) — liên kết tĩnh CRT và tích hợp `YY-Thunks` + `rustls-tls`.
- **Windows 10** (32-bit và 64-bit).
- **Windows 11**.

## Cách sử dụng

1. Tải file `tax_updater-windows-x86.zip` về máy tính và giải nén lấy `tax_updater.exe`.
2. Nhấp chuột phải vào `tax_updater.exe` và chọn **Run as administrator**.
3. **Lưu tờ khai và đóng HTKK / iTaxViewer** trước khi bấm cập nhật (nếu phần mềm đang chạy, ứng dụng sẽ nhắc bạn đóng trước khi sao lưu dữ liệu).
4. Đợi ứng dụng quét trạng thái máy và tải cấu hình `manifest.json`, sau đó:
   - Bấm **Cập nhật / Cài lại** (hoặc **Cập nhật tất cả**) để cài phiên bản đã xác thực SHA-256 từ `manifest.json`.
   - Hoặc bấm **Kiểm tra từ Cổng Thuế** để kiểm tra trực tiếp liên kết tải mới nhất từ Cổng Dịch vụ công Thuế (nút này chỉ hiển thị kết quả lên từng thẻ, không tự cài đặt). Nếu phát hiện bản mới chưa kịp cập nhật lên `manifest.json`, thẻ sẽ đổi sang cảnh báo màu vàng rõ ràng (không báo nhầm "Đã ở phiên bản mới nhất") để bạn bấm **Cài từ Cổng Thuế** xác nhận cài trực tiếp (có kiểm tra định dạng, giải nén thử và chữ ký số Authenticode).

## Bảo vệ dữ liệu tờ khai HTKK (`C:\HTKK_Backup\`)

- Trước khi gỡ bản cũ để cài lại **HTKK**, ứng dụng yêu cầu đóng tiến trình HTKK rồi tự động sao lưu toàn bộ thư mục `DataFiles` sang **`C:\HTKK_Backup\DataFiles_YYYYMMDD_HHMMSS`**.
- Mọi tệp sao lưu đều được đối chiếu **kích thước và mã băm SHA-256 từng tệp**.
- Sau khi cài đặt xong — **kể cả khi trình cài đặt lỗi hoặc bị người dùng hủy** — ứng dụng vẫn tự động khôi phục lại `DataFiles` từ đúng bản sao lưu của phiên làm việc hiện tại và luôn giữ lại bản sao lưu trong `C:\HTKK_Backup\`.
- Bộ cài chỉ được giải nén và khởi chạy từ thư mục làm việc chỉ **Administrators / SYSTEM** có quyền ghi (`C:\ProgramData\TaxUpdater\staging\`), không chạy trực tiếp từ `%TEMP%`.

## Tính năng chính

- Tự nhận biết phiên bản **HTKK** và **iTaxViewer** đang cài trên máy (ưu tiên tệp XML cấu hình nội bộ, dự phòng Registry 32/64-bit và phiên bản tệp `.exe`).
- Xác minh **SHA-256 bắt buộc** cho cả bộ cài từ `manifest.json` lẫn bản tự cập nhật ứng dụng `tax_updater.exe`.
- Kiểm tra **chữ ký số Authenticode** khi cài trực tiếp từ Cổng Thuế: chặn ngay bộ cài bị hỏng/giả mạo chữ ký, cảnh báo rõ nếu không có chữ ký số hoặc chứng chỉ hết hạn.
- Xử lý chính xác mã thoát `3010`/`1641` (thông báo cần khởi động lại máy) và mã hủy `1602`/`2`/`5` (dừng ngay không retry và khôi phục `DataFiles`).
- Chỉ dừng tiến trình thuộc đúng thư mục cài đặt HTKK / iTaxViewer (không tắt nhầm `javaw.exe` của chữ ký số hay ngân hàng điện tử).
- Khung nhật ký thời gian thực hiển thị rõ từng bước và trạng thái xác minh phiên bản sau cài đặt.

## Giấy phép

Phát hành theo giấy phép [MIT](LICENSE) — © 2026 Tài Giáp.
