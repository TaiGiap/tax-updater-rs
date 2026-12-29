pub mod archive;
pub mod backup;
pub mod download;
pub mod install;
pub mod self_update;

use crate::models::{LogLevel, WorkerEvent};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use std::time::{SystemTime, UNIX_EPOCH};

pub use download::{
    check_gdt_portal, fetch_manifest, is_valid_real_sha256,
};
pub use install::{
    install_direct_from_gdt_with_options, install_or_update_tool_with_options,
    uninstall_tool_with_options, InstallOutcome, ToolOpError,
};
pub use self_update::{cleanup_old_executable, perform_self_update};

pub(crate) fn send_log(tx: &Sender<WorkerEvent>, level: LogLevel, msg: impl Into<String>) {
    let _ = tx.send(WorkerEvent::Log(level, msg.into()));
}

pub(crate) fn opt_log(
    tx: Option<&Sender<WorkerEvent>>,
    level: LogLevel,
    msg: impl Into<String>,
) {
    if let Some(sender) = tx {
        send_log(sender, level, msg);
    }
}

/// Thư mục gốc lưu trữ staging dành riêng cho quyền Administrator (`%ProgramData%\TaxUpdater\staging`).
pub fn staging_root_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("TaxUpdater").join("staging")
}

/// Thiết lập ACL chỉ cho phép `SYSTEM` (`*S-1-5-18`) và `Administrators` (`*S-1-5-32-544`)
/// có toàn quyền; gỡ bỏ toàn bộ quyền kế thừa từ `Users` để tránh tiến trình quyền thường tráo file.
/// Dùng Well-Known SID nên hoạt động đồng nhất trên Windows 7 SP1 / 10 / 11 mọi ngôn ngữ.
pub fn apply_admin_only_acl(dir: &Path) -> Result<(), String> {
    let output = Command::new("icacls")
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .output()
        .map_err(|e| format!("Không thể chạy icacls để bảo vệ thư mục {}: {e}", dir.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "Không thể thiết lập quyền chỉ Admin/SYSTEM cho {} (mã thoát: {:?}): {} {}",
            dir.display(),
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

/// Tạo thư mục staging cô lập theo phiên (`%ProgramData%\TaxUpdater\staging\<session_id>`)
/// và khóa ACL chỉ cho `Administrators` và `SYSTEM` ghi/đọc. Tuyệt đối KHÔNG fallback về `%TEMP%`.
pub fn create_admin_staging_session(prefix: &str) -> Result<PathBuf, String> {
    let root = staging_root_dir();
    let app_dir = root.parent().unwrap_or(&root);

    fs::create_dir_all(&root).map_err(|e| {
        format!(
            "Không thể tạo thư mục làm việc an toàn {} (hãy chạy ứng dụng bằng Run as administrator): {e}",
            root.display()
        )
    })?;

    // Khóa quyền trên thư mục gốc TaxUpdater và thư mục staging trước khi tạo thư mục phiên
    apply_admin_only_acl(app_dir)?;
    apply_admin_only_acl(&root)?;

    let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let safe_prefix: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let session_dir = root.join(format!("{safe_prefix}_{stamp}_{pid}_{nanos}"));

    fs::create_dir_all(&session_dir).map_err(|e| {
        format!(
            "Không thể tạo thư mục phiên staging {}: {e}",
            session_dir.display()
        )
    })?;
    if let Err(e) = apply_admin_only_acl(&session_dir) {
        let _ = fs::remove_dir_all(&session_dir);
        return Err(e);
    }

    Ok(session_dir)
}

/// RAII guard tự động dọn sạch thư mục staging khi kết thúc phiên (thành công hoặc lỗi).
pub struct StagingSession {
    path: PathBuf,
    keep_on_drop: bool,
}

impl StagingSession {
    pub fn create(prefix: &str) -> Result<Self, String> {
        let path = create_admin_staging_session(prefix)?;
        Ok(Self {
            path,
            keep_on_drop: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Giữ lại thư mục khi tiến trình con `.cmd` tự cập nhật sẽ dọn dẹp sau khi thay thế `.exe`.
    pub fn disarm_cleanup(&mut self) {
        self.keep_on_drop = true;
    }
}

impl Drop for StagingSession {
    fn drop(&mut self) {
        if !self.keep_on_drop && self.path.exists() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
