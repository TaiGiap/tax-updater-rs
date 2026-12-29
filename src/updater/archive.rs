use super::send_log;
use crate::models::{LogLevel, WorkerEvent};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc::Sender;
use zip::ZipArchive;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    Rar4,
    Rar5,
}

impl ArchiveFormat {
    pub fn label(self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "ZIP",
            ArchiveFormat::Rar4 => "RAR (RAR4)",
            ArchiveFormat::Rar5 => "RAR (RAR5)",
        }
    }
}

/// Nhận diện định dạng gói nén từ magic bytes ở đầu tệp.
pub fn detect_archive_format_bytes(header: &[u8]) -> Option<ArchiveFormat> {
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        Some(ArchiveFormat::Zip)
    } else if header.starts_with(b"Rar!\x1a\x07\x01\x00") {
        Some(ArchiveFormat::Rar5)
    } else if header.starts_with(b"Rar!\x1a\x07\x00") {
        Some(ArchiveFormat::Rar4)
    } else {
        None
    }
}

pub fn detect_archive_format(path: &Path) -> Result<Option<ArchiveFormat>, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Không thể mở file {}: {e}", path.display()))?;
    let mut buf = [0u8; 16];
    let n = file
        .read(&mut buf)
        .map_err(|e| format!("Không thể đọc header file {}: {e}", path.display()))?;
    Ok(detect_archive_format_bytes(&buf[..n]))
}

/// Kiểm tra tên entry trong file nén có an toàn (chống Path Traversal / đường dẫn tuyệt đối).
pub fn is_safe_archive_entry_path(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    if trimmed.as_bytes().get(1) == Some(&b':') {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    for part in normalized.split('/') {
        if part == ".." {
            return false;
        }
    }
    true
}

pub fn extract_zip(
    zip_path: &Path,
    extract_dir: &Path,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("Đang giải nén {}...", zip_path.display()),
    );
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(extract_dir);
    }
    fs::create_dir_all(extract_dir)
        .map_err(|e| format!("Không thể tạo thư mục giải nén: {e}"))?;

    let file = File::open(zip_path).map_err(|e| format!("Không thể mở file ZIP: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("File ZIP không hợp lệ: {e}"))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Lỗi đọc mục trong ZIP: {e}"))?;
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            continue;
        };
        let out_path = extract_dir.join(rel_path);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("Không thể tạo thư mục {}: {e}", out_path.display()))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Không thể tạo thư mục {}: {e}", parent.display()))?;
            }
            let mut outfile = File::create(&out_path)
                .map_err(|e| format!("Không thể tạo file {}: {e}", out_path.display()))?;
            std::io::copy(&mut entry, &mut outfile)
                .map_err(|e| format!("Lỗi giải nén file {}: {e}", out_path.display()))?;
        }
    }

    send_log(tx, LogLevel::Success, "Giải nén ZIP hoàn tất.");
    Ok(())
}

fn try_extract_rar_with_external_tools(
    rar_path: &Path,
    extract_dir: &Path,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    let seven_zip_paths = [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ];
    for sz in seven_zip_paths {
        if Path::new(sz).is_file() {
            send_log(
                tx,
                LogLevel::Info,
                format!("Thử giải nén RAR bằng 7-Zip: {sz}"),
            );
            let out_arg = format!("-o{}", extract_dir.display());
            let status = Command::new(sz)
                .args(["x", "-y", &out_arg])
                .arg(rar_path)
                .status()
                .map_err(|e| format!("Không thể chạy 7z.exe: {e}"))?;
            if status.success() {
                return Ok(());
            }
        }
    }

    let unrar_paths = [
        r"C:\Program Files\WinRAR\UnRAR.exe",
        r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
    ];
    for ur in unrar_paths {
        if Path::new(ur).is_file() {
            send_log(
                tx,
                LogLevel::Info,
                format!("Thử giải nén RAR bằng UnRAR: {ur}"),
            );
            let mut dest_arg = extract_dir.display().to_string();
            if !dest_arg.ends_with('\\') {
                dest_arg.push('\\');
            }
            let status = Command::new(ur)
                .args(["x", "-o+", "-y"])
                .arg(rar_path)
                .arg(dest_arg)
                .status()
                .map_err(|e| format!("Không thể chạy UnRAR.exe: {e}"))?;
            if status.success() {
                return Ok(());
            }
        }
    }

    Err("Không tìm thấy 7z.exe hoặc UnRAR.exe khả dụng để giải nén dự phòng.".to_string())
}

pub fn extract_rar(
    rar_path: &Path,
    extract_dir: &Path,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("Đang giải nén gói RAR {}...", rar_path.display()),
    );
    if extract_dir.exists() {
        let _ = fs::remove_dir_all(extract_dir);
    }
    fs::create_dir_all(extract_dir)
        .map_err(|e| format!("Không thể tạo thư mục giải nén: {e}"))?;

    let pure_rust_res: Result<(), String> = (|| {
        let mut reader =
            rar_rs::ArchiveReader::open(rar_path).map_err(|e| format!("Không thể mở file RAR: {e}"))?;

        for entry in reader.entries() {
            let entry_name = entry.metadata().name();
            if !is_safe_archive_entry_path(entry_name) {
                return Err(format!(
                    "Phát hiện đường dẫn không an toàn (Path Traversal) trong RAR: {entry_name}"
                ));
            }
        }

        let report = reader
            .extract_all(extract_dir)
            .map_err(|e| format!("Lỗi giải nén RAR (rar-rs): {e}"))?;
        if !report.failures().is_empty() {
            let details = report
                .failures()
                .iter()
                .map(|f| f.error().to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!("Giải nén RAR có lỗi: {details}"));
        }
        Ok(())
    })();

    match pure_rust_res {
        Ok(()) => {
            send_log(tx, LogLevel::Success, "Giải nén RAR hoàn tất.");
            Ok(())
        }
        Err(err) => {
            if err.contains("Path Traversal") {
                return Err(err);
            }
            send_log(
                tx,
                LogLevel::Warning,
                format!("Giải nén RAR thuần Rust gặp lỗi ({err}). Đang thử công cụ dự phòng (7-Zip / WinRAR)..."),
            );
            try_extract_rar_with_external_tools(rar_path, extract_dir, tx).map_err(|fb_err| {
                format!("Giải nén RAR thất bại. Chi tiết: {err} | Dự phòng: {fb_err}")
            })?;
            send_log(
                tx,
                LogLevel::Success,
                "Giải nén RAR hoàn tất (qua công cụ dự phòng).",
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_detect_archive_format_bytes_and_safety() {
        assert_eq!(
            detect_archive_format_bytes(b"PK\x03\x04\x14\x00\x00\x00"),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            detect_archive_format_bytes(b"PK\x05\x06\x00\x00\x00\x00"),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            detect_archive_format_bytes(b"Rar!\x1a\x07\x00\xcf\x90"),
            Some(ArchiveFormat::Rar4)
        );
        assert_eq!(
            detect_archive_format_bytes(b"Rar!\x1a\x07\x01\x00\x33\x92"),
            Some(ArchiveFormat::Rar5)
        );
        assert_eq!(detect_archive_format_bytes(b"<!DOCTYPE html>"), None);
        assert_eq!(detect_archive_format_bytes(b"MZ\x90\x00"), None);

        assert!(is_safe_archive_entry_path("HTKK_5.8.6/setup.exe"));
        assert!(!is_safe_archive_entry_path("../evil.exe"));
        assert!(!is_safe_archive_entry_path(r"sub\..\..\evil.exe"));
        assert!(!is_safe_archive_entry_path(r"C:\Windows\evil.exe"));
        assert!(!is_safe_archive_entry_path("/etc/passwd"));
    }

    #[test]
    fn test_extract_rar_end_to_end() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_rar_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let rar_path = base.join("sample.rar");
        let extract_dir = base.join("out");

        let mut writer = rar_rs::ArchiveWriter::create(&rar_path).unwrap();
        let opts = rar_rs::EntryWriteOptions::new();
        writer
            .add_bytes("HTKK/HTKK.msi", b"dummy-msi-payload", opts)
            .unwrap();
        writer.finish().unwrap();

        assert_eq!(
            detect_archive_format(&rar_path).unwrap(),
            Some(ArchiveFormat::Rar5)
        );

        let (tx, _rx) = std::sync::mpsc::channel();
        extract_rar(&rar_path, &extract_dir, &tx).unwrap();
        let extracted_msi = extract_dir.join("HTKK").join("HTKK.msi");
        assert!(extracted_msi.is_file());
        assert_eq!(fs::read(&extracted_msi).unwrap(), b"dummy-msi-payload");

        let _ = fs::remove_dir_all(&base);
    }
}
