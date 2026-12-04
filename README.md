# Tax Updater — Trình quản lý & Cập nhật tự động bộ công cụ Thuế (HTKK & iTaxViewer)

Ứng dụng desktop Windows viết bằng **Rust** (`eframe`/`egui`), hỗ trợ:
- Tự kiểm tra và yêu cầu nâng quyền **Administrator (UAC)** khi khởi động (hoặc hiển thị cảnh báo kèm nút nâng quyền nếu người dùng hủy UAC).
- Đọc cấu hình phiên bản & link tải động từ `manifest.json` trên GitHub (kèm `?t=<timestamp>` chống cache CDN).
- Tự động quét Windows Registry (`HKLM`, `WOW6432Node`, `HKCU`) và thư mục cài đặt phổ biến để phát hiện phiên bản **HTKK** và **iTaxViewer** đang cài trên máy.
- Tải gói cài đặt (`zip`, `exe`, `msi`) có thanh tiến trình thời gian thực, tự giải nén ZIP, tìm file cài đặt theo từ khóa (`installer_keyword`), chạy cài đặt im lặng (`silent_args`) hoặc gỡ cài đặt qua `UninstallString`/`QuietUninstallString`.
- **Bảo vệ dữ liệu HTKK (`DataFiles`)**: Trước khi gỡ hoặc cập nhật HTKK, tự động sao lưu đệ quy thư mục `DataFiles` sang `C:\HTKK_Backup\DataFiles_YYYYMMDD_HHMMSS`, đối chiếu số lượng file và tổng dung lượng (chốt chặn an toàn: nếu đối chiếu không khớp sẽ dừng ngay, không gỡ HTKK), đóng tiến trình `HTKK.exe`, cài bản mới, sau đó khôi phục lại `DataFiles` nếu bản mới bị trống/thiếu và vẫn giữ lại bản sao lưu tại `C:\HTKK_Backup\`.
- Tự cập nhật chính ứng dụng (`tax_updater.exe`) từ GitHub Release (hỗ trợ kiểm tra mã băm `sha256`, đổi tên file đang chạy sang `.exe.old`, ghi file mới và tự khởi động lại).

## Cấu trúc dự án
- `src/main.rs`: Điểm vào ứng dụng, kiểm tra UAC và khởi tạo `eframe`.
- `src/models.rs`: Struct `serde` cho `manifest.json`, dữ liệu trạng thái, log và hàm so sánh phiên bản.
- `src/uac.rs`: Kiểm tra `TokenElevation` và nâng quyền UAC qua `ShellExecuteW("runas")`.
- `src/registry.rs`: Quét Windows Registry và thư mục mặc định để nhận diện HTKK & iTaxViewer.
- `src/updater.rs`: Tải manifest (anti-cache), tải file có tiến trình, kiểm tra SHA-256, giải nén ZIP, chạy bộ cài/gỡ và tự cập nhật.
- `src/gui.rs`: Giao diện `egui`/`eframe` với font tiếng Việt (Segoe UI/Arial) và khung log thời gian thực.
- `manifest.json`: File mẫu cấu hình trên GitHub.

## Cấu hình `manifest.json`
1. Đưa `manifest.json` lên nhánh `main` của repo GitHub của bạn và cập nhật `download_url`, `version`, `sha256` thực tế.
2. Cập nhật `DEFAULT_MANIFEST_URL` trong `src/models.rs` thành URL Raw GitHub của bạn:
   ```
   https://raw.githubusercontent.com/<OWNER>/<REPO>/main/manifest.json
   ```
   (Hoặc nhập trực tiếp URL vào ô **Manifest URL** trên giao diện).

## Biên dịch thành 1 file `.exe` gọn nhẹ (Release)
Trên máy đã cài Visual Studio Build Tools (MSVC linker):
```powershell
cargo build --release --target x86_64-pc-windows-msvc
```
File thực thi đầu ra nằm tại:
`target\x86_64-pc-windows-msvc\release\tax_updater.exe`
