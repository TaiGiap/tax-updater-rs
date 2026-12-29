use super::archive::{detect_archive_format, extract_zip, ArchiveFormat};
use super::download::{download_file, is_valid_sha256_hex, verify_sha256_required};
use super::{send_log, StagingSession};
use crate::models::{AppManifest, LogLevel, WorkerEvent};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use walkdir::WalkDir;

/// Giải nén gói `.zip` tự cập nhật và tìm tệp `tax_updater.exe` bên trong.
pub fn extract_self_update_exe_from_zip(
    zip_path: &Path,
    extract_dir: &Path,
    tx: &Sender<WorkerEvent>,
) -> Result<PathBuf, String> {
    extract_zip(zip_path, extract_dir, tx)?;

    let mut fallback_exe: Option<PathBuf> = None;
    for entry in WalkDir::new(extract_dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.eq_ignore_ascii_case("tax_updater.exe") {
                return Ok(path.to_path_buf());
            }
            if fallback_exe.is_none()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false)
            {
                fallback_exe = Some(path.to_path_buf());
            }
        }
    }

    fallback_exe.ok_or_else(|| {
        format!(
            "Không tìm thấy tệp tax_updater.exe trong gói tự cập nhật {}.",
            zip_path.display()
        )
    })
}

/// Kiểm tra bắt buộc `app.sha256` trước khi tải tự cập nhật (từ chối rỗng hoặc sai định dạng 64 hex).
pub fn validate_self_update_sha256(sha256: &str) -> Result<String, String> {
    let trimmed = sha256.trim().to_lowercase();
    if trimmed.is_empty() || !is_valid_sha256_hex(&trimmed) {
        return Err(
            "Lỗi bảo mật: Từ chối tự cập nhật vì app.sha256 bị thiếu hoặc không đúng định dạng 64 ký tự hex trong manifest.json."
                .to_string(),
        );
    }
    Ok(trimmed)
}

fn escape_batch_value(s: &str) -> String {
    // Trong tệp `.cmd` không bật EnableDelayedExpansion, chỉ cần nhân đôi ký tự `%`
    s.replace('%', "%%")
}

/// Sinh nội dung tệp script `.cmd` an toàn để thay thế `.exe` ngay cả khi đường dẫn chứa dấu cách hoặc ký tự đặc biệt.
/// Script tự động khởi chạy bản mới và tự xóa chính nó cùng thư mục staging.
pub fn build_self_update_cmd_script(
    new_exe: &Path,
    current_exe: &Path,
    staging_dir: &Path,
) -> String {
    let new_esc = escape_batch_value(&new_exe.display().to_string());
    let cur_esc = escape_batch_value(&current_exe.display().to_string());
    let stg_esc = escape_batch_value(&staging_dir.display().to_string());

    format!(
        "@echo off\r\n\
chcp 65001 >nul\r\n\
timeout /t 2 /nobreak >nul\r\n\
move /Y \"{new_esc}\" \"{cur_esc}\" >nul\r\n\
if errorlevel 1 (\r\n\
  copy /Y \"{new_esc}\" \"{cur_esc}\" >nul\r\n\
)\r\n\
if exist \"{cur_esc}\" (\r\n\
  start \"\" \"{cur_esc}\"\r\n\
)\r\n\
cd /d \"%SystemRoot%\"\r\n\
(goto) 2>nul & rmdir /s /q \"{stg_esc}\"\r\n"
    )
}

/// Tạo tham số `raw_arg` chuẩn Microsoft cho `cmd.exe /C ""đường dẫn có dấu cách.cmd""`.
pub fn build_cmd_script_raw_arg(script_path: &Path) -> String {
    format!(r#"/C ""{}"""#, script_path.display())
}

pub fn perform_self_update(app: &AppManifest, tx: &Sender<WorkerEvent>) -> Result<(), String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("=== Bắt đầu tự cập nhật ứng dụng lên v{} ===", app.version),
    );

    // Bắt buộc app.sha256 hợp lệ ngay từ đầu (không bỏ qua kiểm tra bảo mật)
    let expected_sha256 = validate_self_update_sha256(&app.sha256)?;

    // Dùng thư mục staging cô lập chỉ Admin/SYSTEM được ghi (không dùng %TEMP%)
    let mut staging = StagingSession::create("self_update")?;
    let work_dir = staging.path().to_path_buf();
    send_log(
        tx,
        LogLevel::Info,
        format!(
            "Đã tạo thư mục staging tự cập nhật an toàn: {}",
            work_dir.display()
        ),
    );

    let is_zip_url = app.download_url.to_lowercase().ends_with(".zip");
    let downloaded_path = work_dir.join(if is_zip_url {
        "tax_updater_download.zip"
    } else {
        "tax_updater_download.exe"
    });

    download_file(
        &app.download_url,
        &downloaded_path,
        &format!("Đang tải Tax Updater v{}", app.version),
        tx,
    )?;

    send_log(tx, LogLevel::Info, "Đang xác minh SHA-256 bắt buộc cho bản cập nhật ứng dụng...");
    verify_sha256_required(&downloaded_path, &expected_sha256)?;
    send_log(tx, LogLevel::Success, "SHA-256 bản cập nhật ứng dụng hợp lệ.");

    let is_zip_payload =
        is_zip_url || detect_archive_format(&downloaded_path)? == Some(ArchiveFormat::Zip);

    let new_exe = if is_zip_payload {
        send_log(
            tx,
            LogLevel::Info,
            "Phát hiện gói tự cập nhật dạng ZIP, đang giải nén lấy tax_updater.exe...",
        );
        let extract_dir = work_dir.join("extracted");
        let exe = extract_self_update_exe_from_zip(&downloaded_path, &extract_dir, tx)?;
        let _ = fs::remove_file(&downloaded_path);
        exe
    } else {
        downloaded_path
    };

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Không thể xác định đường dẫn file chạy hiện tại: {e}"))?;
    let old_exe = current_exe.with_extension("exe.old");

    if old_exe.exists() {
        let _ = fs::remove_file(&old_exe);
    }

    send_log(
        tx,
        LogLevel::Info,
        "Đang thay thế file thực thi và khởi động lại...",
    );

    // Cách ưu tiên: đổi tên tệp `.exe` đang chạy sang `.exe.old`, chép bản mới vào và khởi động lại trực tiếp.
    if fs::rename(&current_exe, &old_exe).is_ok() {
        if let Err(e) = fs::copy(&new_exe, &current_exe) {
            let _ = fs::rename(&old_exe, &current_exe);
            return Err(format!("Không thể chép file cập nhật mới: {e}"));
        }
        Command::new(&current_exe)
            .spawn()
            .map_err(|e| format!("Đã cập nhật nhưng không thể tự khởi động lại: {e}"))?;
        // StagingSession tự dọn sạch khi drop!
    } else {
        // Fallback an toàn: ghi tệp `.cmd` tạm vào thư mục staging chỉ Admin được ghi và gọi bằng `raw_arg`
        let script_path = work_dir.join("apply_self_update.cmd");
        let script_content = build_self_update_cmd_script(&new_exe, &current_exe, &work_dir);
        fs::write(&script_path, script_content.as_bytes())
            .map_err(|e| format!("Không thể tạo script thay thế tệp cập nhật: {e}"))?;

        let raw_arg = build_cmd_script_raw_arg(&script_path);
        Command::new("cmd.exe")
            .raw_arg(&raw_arg)
            .spawn()
            .map_err(|e| format!("Không thể khởi chạy script thay thế tệp cập nhật: {e}"))?;

        // Giữ lại thư mục staging để script `.cmd` tự xóa sau khi move xong
        staging.disarm_cleanup();
    }

    let _ = tx.send(WorkerEvent::SelfUpdateRestarting);
    Ok(())
}

/// Xóa file `.exe.old` còn sót lại sau khi tự cập nhật.
pub fn cleanup_old_executable() {
    if let Ok(current_exe) = std::env::current_exe() {
        let old_exe = current_exe.with_extension("exe.old");
        if old_exe.exists() {
            let _ = fs::remove_file(old_exe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_extract_self_update_exe_from_zip() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_self_zip_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let zip_path = base.join("tax_updater-windows-x86.zip");
        let extract_dir = base.join("extracted");

        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("tax_updater.exe", opts).unwrap();
            zw.write_all(b"MZ-new-tax-updater-binary").unwrap();
            zw.finish().unwrap();
        }

        let (tx, _rx) = std::sync::mpsc::channel();
        let exe_path = extract_self_update_exe_from_zip(&zip_path, &extract_dir, &tx).unwrap();
        assert_eq!(
            exe_path.file_name().and_then(|n| n.to_str()),
            Some("tax_updater.exe")
        );
        assert_eq!(fs::read(&exe_path).unwrap(), b"MZ-new-tax-updater-binary");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_validate_self_update_sha256_rejects_empty_or_invalid() {
        assert!(validate_self_update_sha256("").is_err());
        assert!(validate_self_update_sha256("   ").is_err());
        assert!(validate_self_update_sha256("abcd1234").is_err());
        assert!(validate_self_update_sha256(&"z".repeat(64)).is_err());

        let valid = "A".repeat(64);
        assert_eq!(
            validate_self_update_sha256(&format!("  {valid}  ")).unwrap(),
            "a".repeat(64)
        );
    }

    #[test]
    fn test_build_self_update_cmd_script_handles_spaces_and_percent() {
        let new_exe = Path::new(r"C:\ProgramData\TaxUpdater\staging\self_update 100%\tax_updater.exe");
        let cur_exe = Path::new(r"C:\Program Files (x86)\My Tax Updater\tax_updater.exe");
        let staging = Path::new(r"C:\ProgramData\TaxUpdater\staging\self_update 100%");

        let script = build_self_update_cmd_script(new_exe, cur_exe, staging);
        assert!(script.contains(
            r#"move /Y "C:\ProgramData\TaxUpdater\staging\self_update 100%%\tax_updater.exe" "C:\Program Files (x86)\My Tax Updater\tax_updater.exe""#
        ));
        assert!(script.contains(r#"start "" "C:\Program Files (x86)\My Tax Updater\tax_updater.exe""#));
        assert!(script.contains(r#"rmdir /s /q "C:\ProgramData\TaxUpdater\staging\self_update 100%%""#));

        let raw_arg = build_cmd_script_raw_arg(Path::new(
            r"C:\ProgramData\TaxUpdater\staging\self_update 1\apply_self_update.cmd",
        ));
        assert_eq!(raw_arg.chars().filter(|&c| c == '"').count(), 4);
        assert!(raw_arg.starts_with(r#"/C ""C:\ProgramData\"#));
        assert!(raw_arg.ends_with(r#"apply_self_update.cmd"""#));
    }
}
