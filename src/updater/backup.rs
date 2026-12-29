use super::download::compute_file_sha256;
use super::install::ToolOpError;
use super::opt_log;
use crate::models::{InstalledToolInfo, LogLevel, WorkerEvent};
use crate::registry::find_htkk_datafiles_dir_with_checked;
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use walkdir::WalkDir;

pub const HTKK_BACKUP_ROOT: &str = r"C:\HTKK_Backup";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileRecord {
    pub relative_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Tính tổng số file và tổng dung lượng (bytes) trong thư mục (đệ quy).
#[cfg(test)]
pub fn dir_stats(dir: &Path) -> Result<(u64, u64), String> {
    if !dir.is_dir() {
        return Err(format!("Thư mục không tồn tại: {}", dir.display()));
    }
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    for entry in WalkDir::new(dir) {
        let entry = entry.map_err(|e| format!("Lỗi duyệt thư mục {}: {e}", dir.display()))?;
        if entry.file_type().is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| format!("Lỗi đọc thông tin file {}: {e}", entry.path().display()))?;
            file_count += 1;
            total_bytes += meta.len();
        }
    }
    Ok((file_count, total_bytes))
}

/// Sao chép đệ quy toàn bộ thư mục con và file từ `src` sang `dst`.
pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Err(format!("Thư mục nguồn không tồn tại: {}", src.display()));
    }
    fs::create_dir_all(dst)
        .map_err(|e| format!("Không thể tạo thư mục đích {}: {e}", dst.display()))?;

    for entry in WalkDir::new(src) {
        let entry = entry.map_err(|e| format!("Lỗi đọc thư mục {}: {e}", src.display()))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| format!("Lỗi tính đường dẫn tương đối: {e}"))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| format!("Không thể tạo thư mục {}: {e}", target.display()))?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Không thể tạo thư mục {}: {e}", parent.display()))?;
            }
            fs::copy(entry.path(), &target).map_err(|e| {
                format!(
                    "Lỗi sao chép file {} -> {}: {e}",
                    entry.path().display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

/// Thu thập danh sách chi tiết từng tệp (đường dẫn tương đối, kích thước, SHA-256) trong thư mục.
pub fn collect_file_manifest(dir: &Path) -> Result<Vec<BackupFileRecord>, String> {
    if !dir.is_dir() {
        return Err(format!("Thư mục không tồn tại: {}", dir.display()));
    }
    let mut records = Vec::new();
    for entry in WalkDir::new(dir) {
        let entry = entry.map_err(|e| format!("Lỗi duyệt thư mục {}: {e}", dir.display()))?;
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(dir)
                .map_err(|e| format!("Lỗi tính đường dẫn tương đối: {e}"))?
                .to_path_buf();
            let meta = entry
                .metadata()
                .map_err(|e| format!("Lỗi đọc thông tin file {}: {e}", entry.path().display()))?;
            let sha256 = compute_file_sha256(entry.path())?;
            records.push(BackupFileRecord {
                relative_path: rel,
                size_bytes: meta.len(),
                sha256,
            });
        }
    }
    records.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(records)
}

/// Sao lưu thư mục `DataFiles` sang `backup_root\DataFiles_YYYYMMDD_HHMMSS` và đối chiếu từng tệp (kích thước + SHA-256).
pub fn backup_datafiles_to_root(
    src_dir: &Path,
    backup_root: &Path,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<Option<PathBuf>, String> {
    let src_records = collect_file_manifest(src_dir)?;
    if src_records.is_empty() {
        opt_log(
            tx,
            LogLevel::Info,
            format!(
                "Thư mục DataFiles ({}) chưa có file dữ liệu, bỏ qua bước sao lưu.",
                src_dir.display()
            ),
        );
        return Ok(None);
    }

    let src_files = src_records.len() as u64;
    let src_bytes: u64 = src_records.iter().map(|r| r.size_bytes).sum();

    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let mut backup_dir = backup_root.join(format!("DataFiles_{stamp}"));
    if backup_dir.exists() {
        let millis = Local::now().format("%3f").to_string();
        backup_dir = backup_root.join(format!("DataFiles_{stamp}_{millis}"));
    }

    opt_log(
        tx,
        LogLevel::Info,
        format!(
            "Đang sao lưu DataFiles ({src_files} file, {src_bytes} bytes) từ {} -> {}...",
            src_dir.display(),
            backup_dir.display()
        ),
    );

    copy_dir_recursive(src_dir, &backup_dir)?;

    for rec in &src_records {
        let dst_file = backup_dir.join(&rec.relative_path);
        if !dst_file.is_file() {
            return Err(format!(
                "CHỐT CHẶN AN TOÀN: Thiếu tệp trong bản sao lưu DataFiles tại {}: {}. Dừng thao tác để bảo vệ dữ liệu HTKK.",
                backup_dir.display(),
                rec.relative_path.display()
            ));
        }
        let dst_size = fs::metadata(&dst_file)
            .map_err(|e| format!("Lỗi đọc thông tin tệp sao lưu {}: {e}", dst_file.display()))?
            .len();
        let dst_hash = compute_file_sha256(&dst_file)?;
        if dst_size != rec.size_bytes || dst_hash != rec.sha256 {
            return Err(format!(
                "CHỐT CHẶN AN TOÀN: Tệp sao lưu {} tại {} bị sai lệch kích thước/SHA-256! Gốc: {} bytes ({}), Sao lưu: {} bytes ({}). Dừng thao tác.",
                rec.relative_path.display(),
                backup_dir.display(),
                rec.size_bytes,
                rec.sha256,
                dst_size,
                dst_hash
            ));
        }
    }

    opt_log(
        tx,
        LogLevel::Success,
        format!(
            "Sao lưu & đối chiếu SHA-256 từng tệp DataFiles thành công: {src_files} file ({src_bytes} bytes) tại {}",
            backup_dir.display()
        ),
    );
    Ok(Some(backup_dir))
}

/// Tìm thư mục backup mới nhất trong `backup_root` (chỉ dùng trong unit test; production tuyệt đối không lấy lại backup cũ).
#[cfg(test)]
pub fn find_latest_backup_dir(backup_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(backup_root).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("DataFiles_"))
                    .unwrap_or(false)
        })
        .collect();
    dirs.sort();
    dirs.pop()
}

/// Khôi phục từng tệp trong `DataFiles` từ bản sao lưu (chỉ chép bù các tệp bị thiếu/lệch kích thước hoặc SHA-256,
/// giữ nguyên tệp cấu hình mới hợp lệ và giữ nguyên bản sao lưu).
pub fn restore_datafiles_from_backup(
    backup_dir: &Path,
    target_dir: &Path,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<bool, String> {
    let bak_records = collect_file_manifest(backup_dir)?;
    if bak_records.is_empty() {
        return Ok(false);
    }

    fs::create_dir_all(target_dir)
        .map_err(|e| format!("Không thể tạo thư mục đích {}: {e}", target_dir.display()))?;

    let checked_count = bak_records.len();
    let mut restored_count: usize = 0;

    for rec in &bak_records {
        let target_file = target_dir.join(&rec.relative_path);
        let needs_restore = if !target_file.is_file() {
            true
        } else {
            let size_ok = fs::metadata(&target_file)
                .map(|m| m.len() == rec.size_bytes)
                .unwrap_or(false);
            if !size_ok {
                true
            } else {
                compute_file_sha256(&target_file)
                    .map(|h| h != rec.sha256)
                    .unwrap_or(true)
            }
        };

        if needs_restore {
            if let Some(parent) = target_file.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Không thể tạo thư mục {}: {e}", parent.display()))?;
            }
            let src_file = backup_dir.join(&rec.relative_path);
            fs::copy(&src_file, &target_file).map_err(|e| {
                format!(
                    "Lỗi khôi phục tệp {} -> {}: {e}",
                    src_file.display(),
                    target_file.display()
                )
            })?;

            let restored_size = fs::metadata(&target_file)
                .map_err(|e| format!("Lỗi đọc tệp sau khôi phục {}: {e}", target_file.display()))?
                .len();
            let restored_hash = compute_file_sha256(&target_file)?;
            if restored_size != rec.size_bytes || restored_hash != rec.sha256 {
                return Err(format!(
                    "Xác minh SHA-256 sau khôi phục thất bại cho tệp {}! Bản sao lưu vẫn được giữ nguyên tại {}.",
                    rec.relative_path.display(),
                    backup_dir.display()
                ));
            }
            restored_count += 1;
        }
    }

    if restored_count > 0 {
        opt_log(
            tx,
            LogLevel::Success,
            format!(
                "Đã kiểm tra {checked_count} tệp, chép bù/khôi phục {restored_count} tệp vào {} (đã xác minh SHA-256). Bản sao lưu vẫn được giữ lại tại {}.",
                target_dir.display(),
                backup_dir.display()
            ),
        );
        Ok(true)
    } else {
        opt_log(
            tx,
            LogLevel::Info,
            format!(
                "Đã kiểm tra {checked_count} tệp trong DataFiles đích, toàn bộ khớp SHA-256 với bản sao lưu. Bản sao lưu vẫn được giữ tại {}.",
                backup_dir.display()
            ),
        );
        Ok(false)
    }
}

/// Chỉ khôi phục `DataFiles` từ ĐÚNG `session_backup_dir` vừa tạo trong chính phiên cài hiện tại.
/// Nếu `session_backup_dir` là `None`, bỏ qua khôi phục — tuyệt đối không tìm lại backup cũ trên đĩa.
pub fn restore_htkk_session_backup(
    session_backup_dir: Option<&Path>,
    target_dir: &Path,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<bool, String> {
    let Some(bak_dir) = session_backup_dir else {
        opt_log(
            tx,
            LogLevel::Info,
            "Phiên cài hiện tại không tạo bản sao lưu DataFiles mới, bỏ qua bước khôi phục (không lấy backup cũ).",
        );
        return Ok(false);
    };
    restore_datafiles_from_backup(bak_dir, target_dir, tx)
}

pub fn handle_missing_htkk_datafiles(
    installed: bool,
    allow_skip_backup: bool,
    checked_list: &str,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<Option<PathBuf>, ToolOpError> {
    if installed && !allow_skip_backup {
        opt_log(
            tx,
            LogLevel::Warning,
            format!(
                "CẢNH BÁO: Phát hiện HTKK đang cài đặt nhưng không tìm thấy thư mục DataFiles (đã kiểm tra: {checked_list}). Chờ người dùng xác nhận trước khi tiếp tục."
            ),
        );
        return Err(ToolOpError::MissingHtkkDataFiles {
            checked_paths: checked_list.to_string(),
        });
    }

    if installed && allow_skip_backup {
        opt_log(
            tx,
            LogLevel::Warning,
            format!(
                "Người dùng đã xác nhận bỏ qua sao lưu DataFiles (đã kiểm tra: {checked_list}). Tiếp tục thao tác..."
            ),
        );
    } else {
        opt_log(
            tx,
            LogLevel::Info,
            "HTKK chưa cài đặt trên máy, bỏ qua bước sao lưu DataFiles.",
        );
    }
    Ok(None)
}

pub fn backup_htkk_datafiles_checked(
    info: &InstalledToolInfo,
    allow_skip_backup: bool,
    tx: &Sender<WorkerEvent>,
) -> Result<Option<PathBuf>, ToolOpError> {
    let (found, checked) = find_htkk_datafiles_dir_with_checked(Some(info));
    let Some(src_dir) = found else {
        let checked_list = checked
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return handle_missing_htkk_datafiles(
            info.installed,
            allow_skip_backup,
            &checked_list,
            Some(tx),
        );
    };

    backup_datafiles_to_root(&src_dir, Path::new(HTKK_BACKUP_ROOT), Some(tx))
        .map_err(ToolOpError::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_backup_and_restore_datafiles() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = base.join("HTKK").join("DataFiles");
        let sub = src.join("0100123456");
        let backup_root = base.join("HTKK_Backup");
        let new_target = base.join("HTKK_New").join("DataFiles");

        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("tokhai.xml"), b"<xml>test-data-123</xml>").unwrap();
        fs::write(src.join("config.ini"), b"abc=1").unwrap();

        let (files, bytes) = dir_stats(&src).unwrap();
        assert_eq!(files, 2);
        assert_eq!(bytes, 29);

        let backup_dir = backup_datafiles_to_root(&src, &backup_root, None)
            .unwrap()
            .expect("should create backup");
        assert!(backup_dir.exists());

        fs::create_dir_all(&new_target).unwrap();
        let restored = restore_datafiles_from_backup(&backup_dir, &new_target, None).unwrap();
        assert!(restored);
        assert_eq!(dir_stats(&new_target).unwrap(), (2, 29));
        assert!(backup_dir.exists());
        assert_eq!(find_latest_backup_dir(&backup_root), Some(backup_dir));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_backup_skips_empty_datafiles() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_empty_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = base.join("DataFiles");
        let backup_root = base.join("HTKK_Backup");
        fs::create_dir_all(&src).unwrap();

        let res = backup_datafiles_to_root(&src, &backup_root, None).unwrap();
        assert!(res.is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_missing_datafiles_guard_policy() {
        assert_eq!(
            handle_missing_htkk_datafiles(false, false, "C:\\HTKK\\DataFiles", None),
            Ok(None)
        );
        assert_eq!(
            handle_missing_htkk_datafiles(true, false, "C:\\HTKK\\DataFiles", None),
            Err(ToolOpError::MissingHtkkDataFiles {
                checked_paths: "C:\\HTKK\\DataFiles".to_string()
            })
        );
        assert_eq!(
            handle_missing_htkk_datafiles(true, true, "C:\\HTKK\\DataFiles", None),
            Ok(None)
        );
    }

    #[test]
    fn test_per_file_backup_and_restore_datafiles() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_per_file_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = base.join("HTKK").join("DataFiles");
        let sub = src.join("0100123456");
        let backup_root = base.join("HTKK_Backup");
        let target = base.join("HTKK_New").join("DataFiles");

        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("tokhai1.xml"), b"<xml>important-1</xml>").unwrap();
        fs::write(sub.join("tokhai2.xml"), b"<xml>important-2</xml>").unwrap();

        let backup_dir = backup_datafiles_to_root(&src, &backup_root, None)
            .unwrap()
            .expect("should create backup");

        fs::create_dir_all(target.join("0100123456")).unwrap();
        fs::write(target.join("0100123456").join("tokhai2.xml"), b"corrupted").unwrap();
        fs::write(target.join("new_config.ini"), b"keep-me=1").unwrap();

        let restored = restore_datafiles_from_backup(&backup_dir, &target, None).unwrap();
        assert!(restored);
        assert_eq!(
            fs::read(target.join("0100123456").join("tokhai1.xml")).unwrap(),
            b"<xml>important-1</xml>"
        );
        assert_eq!(
            fs::read(target.join("0100123456").join("tokhai2.xml")).unwrap(),
            b"<xml>important-2</xml>"
        );
        assert_eq!(fs::read(target.join("new_config.ini")).unwrap(), b"keep-me=1");
        assert!(!restore_datafiles_from_backup(&backup_dir, &target, None).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_restore_htkk_session_backup_ignores_stale_backups() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_session_bak_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let backup_root = base.join("HTKK_Backup");
        let stale_bak = backup_root.join("DataFiles_20250101_000000");
        let current_bak = backup_root.join("DataFiles_20261225_170000");
        let target_dir = base.join("HTKK_New").join("DataFiles");

        fs::create_dir_all(&stale_bak).unwrap();
        fs::write(stale_bak.join("old_stale.xml"), b"stale").unwrap();
        fs::create_dir_all(&current_bak).unwrap();
        fs::write(current_bak.join("current.xml"), b"fresh").unwrap();
        fs::create_dir_all(&target_dir).unwrap();

        let did_restore = restore_htkk_session_backup(None, &target_dir, None).unwrap();
        assert!(!did_restore);
        assert!(!target_dir.join("old_stale.xml").exists());
        assert!(!target_dir.join("current.xml").exists());

        let did_restore_cur =
            restore_htkk_session_backup(Some(&current_bak), &target_dir, None).unwrap();
        assert!(did_restore_cur);
        assert!(target_dir.join("current.xml").is_file());
        assert!(!target_dir.join("old_stale.xml").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
