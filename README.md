# Tax Updater

Ứng dụng nhỏ gọn trên Windows giúp tự động kiểm tra, gỡ bản cũ, cài bản mới và giữ lại dữ liệu cho **HTKK** và **iTaxViewer** chỉ với vài thao tác bấm chuột.

## Tải phần mềm

- **Tải bản mới nhất (v1.2.1):** [Tải tại trang Releases](https://github.com/TaiGiap/tax-updater-rs/releases/latest) — mở mục **Assets**, tải file `tax_updater-windows-x86.zip` và giải nén để lấy `tax_updater.exe`.
- **Xem tất cả các bản phát hành:** [Danh sách Releases](https://github.com/TaiGiap/tax-updater-rs/releases).

## Cách sử dụng (3 bước đơn giản)

1. Tải file `tax_updater-windows-x86.zip` về máy tính và giải nén lấy `tax_updater.exe`.
2. Nhấp chuột phải vào file `tax_updater.exe` và chọn **Run as administrator**.
3. Đợi ứng dụng kiểm tra máy, sau đó bấm **Cập nhật / Cài lại** (hoặc **Cập nhật tất cả**) và chờ hoàn tất.

> Lưu ý: Với **HTKK**, ứng dụng sẽ tự lưu lại dữ liệu tờ khai (`DataFiles`) trước khi cài lại và khôi phục sau khi cài xong. Quá trình cài đặt ngầm có thể mất vài phút tùy cấu hình máy, bạn hãy đợi đến khi có thông báo hoàn tất.

## Tính năng chính

- Tự nhận biết phiên bản **HTKK** và **iTaxViewer** đang có trên máy.
- Tự tải bộ cài mới nhất và cài đặt gọn gàng, hạn chế thao tác thủ công.
- Tự sao lưu và khôi phục dữ liệu **HTKK** để tránh thất lạc.
- Tự cập nhật lại trạng thái ngay sau khi cài đặt hoặc gỡ cài đặt xong.
- Có khung nhật ký hiển thị từng bước đang chạy để dễ theo dõi.

## Câu hỏi thường gặp

- **Máy 32-bit và 64-bit có dùng chung được không?** Có, chỉ cần tải file `tax_updater-windows-x86.zip` từ mục Releases và giải nén lấy `tax_updater.exe`.
- **Tại sao cần chạy bằng Run as administrator?** Vì ứng dụng cần quyền quản trị của Windows để gỡ cài đặt và cài đặt phần mềm.
- **Đang cài mà thấy lâu thì có bị treo không?** Chưa chắc đã treo; bộ cài của HTKK và iTaxViewer chạy ngầm mất một khoảng thời gian để giải nén và thiết lập trên máy.
