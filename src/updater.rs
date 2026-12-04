use crate::models::{
    AppManifest, InstalledToolInfo, LogLevel, Manifest, ToolKind, ToolManifest, WorkerEvent,
};
use crate::registry::{
    detect_installed_tool, find_htkk_datafiles_dir, resolve_htkk_target_datafiles_dir,
};
use chrono::Local;
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;
use zip::ZipArchive;

fn send_log(tx: &Sender<WorkerEvent>, level: LogLevel, msg: impl Into<String>) {
    let _ = tx.send(WorkerEvent::Log(level, msg.into()));
}

/// Thêm tham số `?t=<timestamp>` (hoặc `&t=<timestamp>`) để tránh cache CDN của GitHub Raw.
pub fn build_cache_busted_url(base_url: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sep = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{sep}t={ts}")
}

fn build_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("TaxUpdater/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Không thể khởi tạo HTTP client: {e}"))
}

pub fn fetch_manifest(raw_url: &str, tx: &Sender<WorkerEvent>) -> Result<Manifest, String> {
    let url = build_cache_busted_url(raw_url.trim());
    send_log(tx, LogLevel::Info, format!("Đang tải manifest từ: {url}"));

    let client = build_http_client()?;
    let resp = client
        .get(&url)
        .header("Cache-Control", "no-cache, no-store, must-revalidate")
        .header("Pragma", "no-cache")
        .send()
        .map_err(|e| format!("Lỗi kết nối khi tải manifest.json: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Máy chủ trả về mã lỗi HTTP {} khi tải manifest.json",
            resp.status()
        ));
    }

    let text = resp
        .text()
        .map_err(|e| format!("Không thể đọc nội dung manifest.json: {e}"))?;

    let manifest: Manifest = serde_json::from_str(&text)
        .map_err(|e| format!("Lỗi phân tích cú pháp JSON trong manifest.json: {e}"))?;

    send_log(
        tx,
        LogLevel::Success,
        format!(
            "Đã tải manifest thành công (App: {}, HTKK: {}, iTaxViewer: {})",
            manifest.app.version, manifest.htkk.version, manifest.itaxviewer.version
        ),
    );
    Ok(manifest)
}

fn temp_work_dir() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join("tax_updater");
    fs::create_dir_all(&dir).map_err(|e| format!("Không thể tạo thư mục tạm: {e}"))?;
    Ok(dir)
}

pub fn download_file(
    url: &str,
    dest_path: &Path,
    stage: &str,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    send_log(tx, LogLevel::Info, format!("Đang tải xuống: {url}"));

    let client = build_http_client()?;
    let mut resp = client
        .get(url)
        .send()
        .map_err(|e| format!("Lỗi kết nối khi tải file: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Tải file thất bại, HTTP status: {}",
            resp.status()
        ));
    }

    let total = resp.content_length();
    let mut file =
        File::create(dest_path).map_err(|e| format!("Không thể tạo file {}: {e}", dest_path.display()))?;

    let mut buffer = [0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    let mut last_report = Instant::now();

    let _ = tx.send(WorkerEvent::Progress {
        downloaded: 0,
        total,
        stage: stage.to_string(),
    });

    loop {
        let n = resp
            .read(&mut buffer)
            .map_err(|e| format!("Lỗi đọc dữ liệu tải về: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buffer[..n])
            .map_err(|e| format!("Lỗi ghi file {}: {e}", dest_path.display()))?;
        downloaded += n as u64;

        if last_report.elapsed() >= Duration::from_millis(120) {
            let _ = tx.send(WorkerEvent::Progress {
                downloaded,
                total,
                stage: stage.to_string(),
            });
            last_report = Instant::now();
        }
    }

    file.flush()
        .map_err(|e| format!("Lỗi flush file {}: {e}", dest_path.display()))?;

    let _ = tx.send(WorkerEvent::Progress {
        downloaded,
        total: total.or(Some(downloaded)),
        stage: stage.to_string(),
    });

    send_log(
        tx,
        LogLevel::Success,
        format!(
            "Đã tải xong ({:.2} MB) -> {}",
            downloaded as f64 / (1024.0 * 1024.0),
            dest_path.display()
        ),
    );
    Ok(())
}

pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_lowercase();
    if expected.is_empty() {
        return Ok(());
    }

    let mut file =
        File::open(path).map_err(|e| format!("Không thể mở file để kiểm tra SHA-256: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Lỗi đọc file khi tính SHA-256: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    if actual != expected {
        return Err(format!(
            "SHA-256 không khớp! Mong đợi: {expected}, thực tế: {actual}"
        ));
    }
    Ok(())
}

fn extract_zip(zip_path: &Path, extract_dir: &Path, tx: &Sender<WorkerEvent>) -> Result<(), String> {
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
    let mut archive =
        ZipArchive::new(file).map_err(|e| format!("File ZIP không hợp lệ: {e}"))?;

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

    send_log(tx, LogLevel::Success, "Giải nén hoàn tất.");
    Ok(())
}

fn find_installer(dir: &Path, keyword: Option<&str>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_lowercase());
        if matches!(ext.as_deref(), Some("exe" | "msi")) {
            candidates.push(path.to_path_buf());
        }
    }

    if let Some(kw) = keyword.map(|k| k.trim().to_lowercase()).filter(|k| !k.is_empty()) {
        if let Some(found) = candidates.iter().find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_lowercase().contains(&kw))
                .unwrap_or(false)
        }) {
            return Some(found.clone());
        }
    }

    candidates.into_iter().next()
}

fn run_installer(
    installer_path: &Path,
    silent_args: &[String],
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    let ext = installer_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    send_log(
        tx,
        LogLevel::Info,
        format!(
            "Đang chạy trình cài đặt: {} (tham số: {:?})",
            installer_path.display(),
            silent_args
        ),
    );

    let status = if ext == "msi" {
        let mut cmd = Command::new("msiexec.exe");
        cmd.arg("/i").arg(installer_path);
        if silent_args.is_empty() {
            cmd.args(["/qn", "/norestart"]);
        } else {
            cmd.args(silent_args);
        }
        cmd.status()
            .map_err(|e| format!("Không thể khởi chạy msiexec: {e}"))?
    } else {
        let mut cmd = Command::new(installer_path);
        if !silent_args.is_empty() {
            cmd.args(silent_args);
        }
        cmd.status()
            .map_err(|e| format!("Không thể khởi chạy trình cài đặt: {e}"))?
    };

    if status.success() {
        send_log(tx, LogLevel::Success, "Cài đặt hoàn tất thành công.");
        Ok(())
    } else {
        Err(format!(
            "Trình cài đặt kết thúc với mã lỗi: {:?}",
            status.code()
        ))
    }
}

const HTKK_BACKUP_ROOT: &str = r"C:\HTKK_Backup";

fn opt_log(tx: Option<&Sender<WorkerEvent>>, level: LogLevel, msg: impl Into<String>) {
    if let Some(sender) = tx {
        send_log(sender, level, msg);
    }
}

/// Tính tổng số file và tổng dung lượng (bytes) trong thư mục (đệ quy).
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

/// Sao lưu thư mục `DataFiles` sang `backup_root\DataFiles_YYYYMMDD_HHMMSS` và đối chiếu số file + dung lượng.
pub fn backup_datafiles_to_root(
    src_dir: &Path,
    backup_root: &Path,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<Option<PathBuf>, String> {
    let (src_files, src_bytes) = dir_stats(src_dir)?;
    if src_files == 0 {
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

    let (dst_files, dst_bytes) = dir_stats(&backup_dir)?;
    if dst_files != src_files || dst_bytes != src_bytes {
        return Err(format!(
            "CHỐT CHẶN AN TOÀN: Đối chiếu sao lưu DataFiles không khớp! Gốc: {src_files} file ({src_bytes} bytes), Bản sao lưu: {dst_files} file ({dst_bytes} bytes). Dừng thao tác để bảo vệ dữ liệu HTKK."
        ));
    }

    opt_log(
        tx,
        LogLevel::Success,
        format!(
            "Sao lưu & đối chiếu DataFiles thành công: {dst_files} file ({dst_bytes} bytes) tại {}",
            backup_dir.display()
        ),
    );
    Ok(Some(backup_dir))
}

/// Tìm thư mục backup mới nhất trong `backup_root`.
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

/// Khôi phục `DataFiles` từ bản sao lưu nếu thư mục đích trống hoặc thiếu dữ liệu, vẫn giữ nguyên bản sao lưu.
pub fn restore_datafiles_from_backup(
    backup_dir: &Path,
    target_dir: &Path,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<bool, String> {
    let (bak_files, bak_bytes) = dir_stats(backup_dir)?;
    if bak_files == 0 {
        return Ok(false);
    }

    let (cur_files, cur_bytes) = if target_dir.is_dir() {
        dir_stats(target_dir)?
    } else {
        (0, 0)
    };

    if cur_files < bak_files || cur_bytes < bak_bytes {
        opt_log(
            tx,
            LogLevel::Info,
            format!(
                "DataFiles sau cài đặt ({cur_files} file, {cur_bytes} bytes) thiếu dữ liệu so với bản sao lưu ({bak_files} file, {bak_bytes} bytes). Đang khôi phục từ {} -> {}...",
                backup_dir.display(),
                target_dir.display()
            ),
        );

        copy_dir_recursive(backup_dir, target_dir)?;

        let (after_files, after_bytes) = dir_stats(target_dir)?;
        if after_files < bak_files || after_bytes < bak_bytes {
            return Err(format!(
                "Khôi phục DataFiles chưa đầy đủ! Đích: {after_files} file ({after_bytes} bytes), Sao lưu: {bak_files} file ({bak_bytes} bytes). Bản sao lưu vẫn được giữ nguyên tại {}.",
                backup_dir.display()
            ));
        }

        opt_log(
            tx,
            LogLevel::Success,
            format!(
                "Đã khôi phục DataFiles thành công ({after_files} file, {after_bytes} bytes). Bản sao lưu vẫn được giữ lại tại {}.",
                backup_dir.display()
            ),
        );
        Ok(true)
    } else {
        opt_log(
            tx,
            LogLevel::Info,
            format!(
                "Thư mục DataFiles mới đã có đầy đủ dữ liệu ({cur_files} file, {cur_bytes} bytes). Bản sao lưu vẫn được giữ tại {}.",
                backup_dir.display()
            ),
        );
        Ok(false)
    }
}

fn backup_htkk_datafiles(
    info: &InstalledToolInfo,
    tx: &Sender<WorkerEvent>,
) -> Result<Option<PathBuf>, String> {
    let Some(src_dir) = find_htkk_datafiles_dir(Some(info)) else {
        send_log(
            tx,
            LogLevel::Info,
            "Không tìm thấy thư mục DataFiles của HTKK trên máy, bỏ qua bước sao lưu.",
        );
        return Ok(None);
    };

    backup_datafiles_to_root(&src_dir, Path::new(HTKK_BACKUP_ROOT), Some(tx))
}

fn close_htkk_processes(tx: &Sender<WorkerEvent>) {
    send_log(
        tx,
        LogLevel::Info,
        "Đang kiểm tra và đóng tiến trình HTKK.exe (nếu đang chạy)...",
    );
    match Command::new("taskkill")
        .args(["/F", "/IM", "HTKK.exe"])
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                send_log(tx, LogLevel::Success, "Đã đóng tiến trình HTKK.exe.");
            } else {
                // Mã thoát 128 trên Windows thường là "không tìm thấy tiến trình"
                send_log(tx, LogLevel::Info, "Không có tiến trình HTKK.exe nào đang chạy.");
            }
        }
        Err(e) => {
            send_log(
                tx,
                LogLevel::Warning,
                format!("Không thể chạy taskkill cho HTKK.exe: {e}"),
            );
        }
    }
}

fn run_uninstall_command(
    kind: ToolKind,
    info: &InstalledToolInfo,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    let name = kind.display_name();
    let cmd_str = info
        .quiet_uninstall_string
        .as_deref()
        .or(info.uninstall_string.as_deref())
        .ok_or_else(|| {
            format!("Không tìm thấy lệnh gỡ cài đặt (UninstallString) trong Registry cho {name}.")
        })?;

    send_log(
        tx,
        LogLevel::Info,
        format!("Đang gỡ cài đặt {name} bằng lệnh: {cmd_str}"),
    );

    let status = Command::new("cmd")
        .args(["/C", cmd_str])
        .status()
        .map_err(|e| format!("Không thể chạy lệnh gỡ cài đặt {name}: {e}"))?;

    if status.success() {
        send_log(tx, LogLevel::Success, format!("Đã gỡ cài đặt {name}."));
        Ok(())
    } else {
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "Lệnh gỡ cài đặt {name} kết thúc với mã: {:?}.",
                status.code()
            ),
        );
        Ok(())
    }
}

pub fn install_or_update_tool(
    kind: ToolKind,
    tool: &ToolManifest,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    let name = kind.display_name();
    send_log(
        tx,
        LogLevel::Info,
        format!("=== Bắt đầu cài đặt / cập nhật {name} v{} ===", tool.version),
    );

    let mut htkk_old_info: Option<InstalledToolInfo> = None;
    let mut htkk_backup_dir: Option<PathBuf> = None;

    if kind == ToolKind::Htkk {
        let old_info = detect_installed_tool(ToolKind::Htkk);
        // CHỐT CHẶN AN TOÀN: Phải sao lưu & đối chiếu thành công trước khi làm bất kỳ thao tác gỡ/cài nào.
        htkk_backup_dir = backup_htkk_datafiles(&old_info, tx)?;
        htkk_old_info = Some(old_info);
    }

    let work_dir = temp_work_dir()?;
    let pkg_type = tool.package_type.trim().to_lowercase();
    let stage = format!("Đang tải {name} v{}", tool.version);

    let installer_path = if pkg_type == "zip" {
        let zip_path = work_dir.join(format!("{name}_{}.zip", tool.version));
        download_file(&tool.download_url, &zip_path, &stage, tx)?;

        let extract_dir = work_dir.join(format!("{name}_extracted"));
        extract_zip(&zip_path, &extract_dir, tx)?;

        let found = find_installer(&extract_dir, tool.installer_keyword.as_deref()).ok_or_else(
            || {
                format!(
                    "Không tìm thấy file cài đặt (.exe/.msi) trong gói ZIP của {name}."
                )
            },
        )?;
        found
    } else {
        let ext = if pkg_type == "msi" { "msi" } else { "exe" };
        let exe_path = work_dir.join(format!("{name}_{}.{ext}", tool.version));
        download_file(&tool.download_url, &exe_path, &stage, tx)?;
        exe_path
    };

    if kind == ToolKind::Htkk {
        close_htkk_processes(tx);
        if let Some(old_info) = &htkk_old_info {
            if old_info.installed
                && (old_info.quiet_uninstall_string.is_some()
                    || old_info.uninstall_string.is_some())
            {
                let _ = tx.send(WorkerEvent::Progress {
                    downloaded: 1,
                    total: Some(1),
                    stage: "Đang gỡ HTKK phiên bản cũ...".to_string(),
                });
                run_uninstall_command(ToolKind::Htkk, old_info, tx)?;
            }
        }
    }

    let _ = tx.send(WorkerEvent::Progress {
        downloaded: 1,
        total: Some(1),
        stage: format!("Đang cài đặt {name}..."),
    });

    run_installer(&installer_path, &tool.silent_args, tx)?;

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);

    if kind == ToolKind::Htkk {
        let restore_src = htkk_backup_dir
            .or_else(|| find_latest_backup_dir(Path::new(HTKK_BACKUP_ROOT)));
        if let Some(bak_dir) = restore_src {
            let target_dir = resolve_htkk_target_datafiles_dir(Some(&htkk));
            restore_datafiles_from_backup(&bak_dir, &target_dir, Some(tx))?;
        }
    }

    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    Ok(())
}

pub fn uninstall_tool(
    kind: ToolKind,
    info: &InstalledToolInfo,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    if kind == ToolKind::Htkk {
        // CHỐT CHẶN AN TOÀN: Backup & đối chiếu trước khi gỡ HTKK
        let _ = backup_htkk_datafiles(info, tx)?;
        close_htkk_processes(tx);
    }

    run_uninstall_command(kind, info, tx)?;

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);
    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    Ok(())
}

pub fn perform_self_update(app: &AppManifest, tx: &Sender<WorkerEvent>) -> Result<(), String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("=== Bắt đầu tự cập nhật ứng dụng lên v{} ===", app.version),
    );

    let work_dir = temp_work_dir()?;
    let new_exe = work_dir.join("tax_updater_new.exe");
    download_file(
        &app.download_url,
        &new_exe,
        &format!("Đang tải Tax Updater v{}", app.version),
        tx,
    )?;

    if !app.sha256.trim().is_empty() {
        send_log(tx, LogLevel::Info, "Đang kiểm tra mã băm SHA-256...");
        verify_sha256(&new_exe, &app.sha256)?;
        send_log(tx, LogLevel::Success, "SHA-256 hợp lệ.");
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Không thể xác định đường dẫn file chạy hiện tại: {e}"))?;
    let old_exe = current_exe.with_extension("exe.old");

    if old_exe.exists() {
        let _ = fs::remove_file(&old_exe);
    }

    send_log(tx, LogLevel::Info, "Đang thay thế file thực thi và khởi động lại...");

    // Trên Windows, tiến trình đang chạy có thể đổi tên chính file .exe của nó, sau đó chép file mới vào vị trí cũ.
    if fs::rename(&current_exe, &old_exe).is_ok() {
        if let Err(e) = fs::copy(&new_exe, &current_exe) {
            let _ = fs::rename(&old_exe, &current_exe);
            return Err(format!("Không thể chép file cập nhật mới: {e}"));
        }
        let _ = fs::remove_file(&new_exe);
        Command::new(&current_exe)
            .spawn()
            .map_err(|e| format!("Đã cập nhật nhưng không thể tự khởi động lại: {e}"))?;
    } else {
        // Fallback: dùng cmd chờ 2 giây rồi ghi đè và khởi chạy lại
        let script = format!(
            "timeout /t 2 /nobreak >nul & move /Y \"{}\" \"{}\" & start \"\" \"{}\"",
            new_exe.display(),
            current_exe.display(),
            current_exe.display()
        );
        Command::new("cmd")
            .args(["/C", &script])
            .spawn()
            .map_err(|e| format!("Không thể khởi chạy tiến trình thay thế file: {e}"))?;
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

    #[test]
    fn test_cache_busted_url() {
        let u1 = build_cache_busted_url("https://raw.githubusercontent.com/a/b/main/manifest.json");
        assert!(u1.contains("?t="));

        let u2 = build_cache_busted_url("https://example.com/manifest.json?foo=bar");
        assert!(u2.contains("&t="));
    }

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

        // Restore vào thư mục mới còn trống
        fs::create_dir_all(&new_target).unwrap();
        let restored = restore_datafiles_from_backup(&backup_dir, &new_target, None).unwrap();
        assert!(restored);
        assert_eq!(dir_stats(&new_target).unwrap(), (2, 29));
        // Bản backup vẫn được giữ nguyên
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
}
