# Tax Updater

Tiện ích desktop (Desktop) viết bằng Rust giúp tự động kiểm tra, gỡ cài đặt bản cũ, cài đặt phiên bản mới và đồng bộ dữ liệu cho **HTKK** cùng **iTaxViewer** trên Windows dựa trên tệp cấu hình `manifest.json` lưu trên GitHub.

## Tính năng chính

- **Quét trạng thái hệ thống:** Kiểm tra thông tin cài đặt hiện tại qua Windows Registry (hỗ trợ cả nhánh 32-bit, 64-bit và `WOW6432Node`) kết hợp kiểm tra thư mục cài đặt và tệp cấu hình/XML liên quan, đồng thời tự làm mới trạng thái sau khi hoàn tất thao tác.
- **Tải và giải nén gói cài đặt:** Tải gói cập nhật từ nguồn khai báo trong `manifest.json`, tự động tìm tệp thực thi/cài đặt bên trong gói `.zip` (hỗ trợ duyệt đệ quy nếu cần).
- **Sao lưu và khôi phục dữ liệu HTKK:** Tự động sao lưu thư mục `DataFiles` của HTKK trước khi cập nhật/gỡ cài đặt và khôi phục lại sau khi cài đặt hoàn tất.
- **Gỡ và cài đặt im lặng:** Thực thi tiến trình gỡ cài đặt và cài đặt ở chế độ im lặng (`msiexec` / tham số silent phù hợp từng bộ cài) với quyền quản trị phù hợp.
- **Giao diện trực quan và nhật ký:** Theo dõi tiến trình cập nhật từng công cụ hoặc toàn bộ danh sách, xem nhật ký thao tác trực tiếp trên giao diện.

## Cấu trúc mã nguồn tham chiếu

- `Cargo.toml`: Khai báo metadata package (`name = "tax_updater"`) và các crate phụ thuộc.
- `src/models.rs`: Định nghĩa cấu trúc dữ liệu `manifest.json`, trạng thái công cụ và sự kiện tiến trình.
- `src/registry.rs`: Logic quét Registry, kiểm tra tính hợp lệ của bản cài đặt và phát hiện phiên bản cục bộ.
- `src/updater.rs`: Quy trình tải gói, giải nén, sao lưu/khôi phục dữ liệu, gỡ và cài đặt.
- `src/gui.rs`: Giao diện người dùng và điều phối luồng tác vụ nền.
- `.github/workflows/build-release.yml`: Quy trình CI/CD tự động kiểm thử và đóng gói bản phát hành trên GitHub Actions.

## Xây dựng và kiểm thử cục bộ

Yêu cầu môi trường Rust (`cargo`, `rustc`) và bộ công cụ build phù hợp trên Windows.

```bash
cargo test
cargo build --release
```
