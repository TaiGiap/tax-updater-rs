use chrono::Local;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// URL mặc định của file manifest.json trên GitHub.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/TaiGiap/tax-updater-rs/main/manifest.json";

/// URL trang trợ giúp / tải bộ cài của Cổng Dịch vụ công Thuế (GDT).
pub const GDT_HELP_URL: &str = "https://dichvucong.gdt.gov.vn/tthc/homelogin/trogiup/views";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub app: AppManifest,
    pub htkk: ToolManifest,
    pub itaxviewer: ToolManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppManifest {
    pub version: String,
    pub download_url: String,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolManifest {
    pub version: String,
    pub download_url: String,
    pub package_type: String,
    pub sha256: String,
    #[serde(default)]
    pub installer_keyword: Option<String>,
    #[serde(default)]
    pub silent_args: Vec<String>,
    #[serde(default)]
    pub uninstall_silent_args: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct InstalledToolInfo {
    pub installed: bool,
    pub display_name: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub detection_source: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Htkk,
    ITaxViewer,
}

impl ToolKind {
    pub fn display_name(self) -> &'static str {
        match self {
            ToolKind::Htkk => "HTKK",
            ToolKind::ITaxViewer => "iTaxViewer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

impl LogEntry {
    pub fn new(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GdtToolInfo {
    pub kind: ToolKind,
    pub version: String,
    pub download_url: String,
    pub package_type: String,
    pub filename: String,
}

#[derive(Debug, Clone)]
pub struct GdtDirectConfirm {
    pub tool: GdtToolInfo,
    pub local_version: Option<String>,
    pub manifest_version: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    pub allow_skip_backup: bool,
    pub allow_force_close: bool,
    pub allow_unverified_authenticode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub exe_path: String,
}

#[derive(Debug, Clone)]
pub enum PendingToolActionKind {
    InstallOrUpdate {
        htkk: ToolManifest,
        itaxviewer_after: Option<ToolManifest>,
    },
    InstallManifestSingle {
        kind: ToolKind,
        tool: ToolManifest,
    },
    InstallDirectFromGdt(GdtToolInfo),
    Uninstall {
        kind: ToolKind,
        info: InstalledToolInfo,
    },
}

#[derive(Debug, Clone)]
pub struct PendingToolAction {
    pub kind: PendingToolActionKind,
    pub options: InstallOptions,
}

#[derive(Debug, Clone)]
pub enum WorkerEvent {
    Log(LogLevel, String),
    Progress {
        downloaded: u64,
        total: Option<u64>,
        stage: String,
    },
    ManifestLoaded(Result<Manifest, String>),
    GdtCheckFinished(Result<Vec<GdtToolInfo>, String>),
    InstalledRefreshed {
        htkk: InstalledToolInfo,
        itaxviewer: InstalledToolInfo,
    },
    ToolProcessesRunning {
        action: PendingToolAction,
        tool_name: String,
        processes: Vec<RunningProcessInfo>,
    },
    HtkkDataFilesMissing {
        action: PendingToolAction,
        checked_paths: String,
    },
    AuthenticodeConfirmNeeded {
        action: PendingToolAction,
        tool_name: String,
        file_path: String,
        detail: String,
    },
    TaskFinished {
        level: LogLevel,
        message: String,
        reboot_required: bool,
    },
    SelfUpdateRestarting,
}

/// So sánh 2 chuỗi phiên bản dạng "5.2.6", "v1.0.0", "2.4.1.0".
pub fn compare_versions(local: &str, remote: &str) -> Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .split(['.', '-', '_'])
            .filter_map(|part| {
                let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
                if digits.is_empty() {
                    None
                } else {
                    digits.parse::<u64>().ok()
                }
            })
            .collect()
    };

    let a = parse_parts(local);
    let b = parse_parts(remote);
    let max_len = a.len().max(b.len());

    for i in 0..max_len {
        let va = *a.get(i).unwrap_or(&0);
        let vb = *b.get(i).unwrap_or(&0);
        match va.cmp(&vb) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }

    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compare_versions() {
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_versions("v1.2.0", "1.2"), Ordering::Equal);
        assert_eq!(compare_versions("5.2.6", "5.2.5"), Ordering::Greater);
        assert_eq!(compare_versions("2.4.1", "2.4.1.0"), Ordering::Equal);
        assert_eq!(compare_versions("2.4.1", "2.4.1.1"), Ordering::Less);
        assert_eq!(compare_versions("5.8.9", "5.8.7"), Ordering::Greater);
        assert_eq!(compare_versions("2.9.6", "2.9.3"), Ordering::Greater);
    }

    #[test]
    fn test_manifest_deserialize() {
        let json = r#"{
          "app": {
            "version": "1.0.0",
            "download_url": "https://github.com/owner/repo/releases/download/v1.0.0/tax_updater.exe",
            "sha256": ""
          },
          "htkk": {
            "version": "5.2.6",
            "download_url": "https://example.com/HTKK_v5.2.6.zip",
            "package_type": "zip",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "installer_keyword": "setup",
            "silent_args": ["/SILENT"]
          },
          "itaxviewer": {
            "version": "2.4.1",
            "download_url": "https://example.com/iTaxViewer_2.4.1.exe",
            "package_type": "exe",
            "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "silent_args": []
          }
        }"#;

        let manifest: Manifest = serde_json::from_str(json).expect("should parse manifest");
        assert_eq!(manifest.app.version, "1.0.0");
        assert_eq!(manifest.htkk.package_type, "zip");
        assert_eq!(manifest.htkk.installer_keyword.as_deref(), Some("setup"));
        assert_eq!(manifest.itaxviewer.silent_args.len(), 0);
    }
}
