use crate::models::{InstalledToolInfo, ToolKind};
use std::path::{Path, PathBuf};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::{HKEY, RegKey};

const UNINSTALL_SUBKEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];

fn matches_tool(display_name: &str, kind: ToolKind) -> bool {
    let lower = display_name.to_lowercase();
    match kind {
        ToolKind::Htkk => {
            lower.contains("htkk") || lower.contains("hỗ trợ kê khai") || lower.contains("ho tro ke khai")
        }
        ToolKind::ITaxViewer => lower.contains("itaxviewer") || lower.contains("itax viewer"),
    }
}

fn read_opt_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn scan_hive(hive: HKEY, kind: ToolKind) -> Option<InstalledToolInfo> {
    let root = RegKey::predef(hive);
    for subkey_path in UNINSTALL_SUBKEYS {
        let Ok(uninstall_key) = root.open_subkey_with_flags(subkey_path, KEY_READ) else {
            continue;
        };

        for name in uninstall_key.enum_keys().flatten() {
            let Ok(app_key) = uninstall_key.open_subkey_with_flags(&name, KEY_READ) else {
                continue;
            };
            let Some(display_name) = read_opt_string(&app_key, "DisplayName") else {
                continue;
            };

            if matches_tool(&display_name, kind) {
                return Some(InstalledToolInfo {
                    installed: true,
                    display_name: Some(display_name),
                    version: read_opt_string(&app_key, "DisplayVersion"),
                    install_location: read_opt_string(&app_key, "InstallLocation"),
                    uninstall_string: read_opt_string(&app_key, "UninstallString"),
                    quiet_uninstall_string: read_opt_string(&app_key, "QuietUninstallString"),
                });
            }
        }
    }
    None
}

fn fallback_paths(kind: ToolKind) -> &'static [&'static str] {
    match kind {
        ToolKind::Htkk => &[
            r"C:\Program Files (x86)\HTKK",
            r"C:\Program Files\HTKK",
            r"C:\HTKK",
        ],
        ToolKind::ITaxViewer => &[
            r"C:\Program Files (x86)\iTaxViewer",
            r"C:\Program Files\iTaxViewer",
        ],
    }
}

/// Quét Windows Registry (HKLM, WOW6432Node, HKCU) và thư mục cài đặt phổ biến để lấy thông tin HTKK / iTaxViewer.
pub fn detect_installed_tool(kind: ToolKind) -> InstalledToolInfo {
    if let Some(info) = scan_hive(HKEY_LOCAL_MACHINE, kind)
        .or_else(|| scan_hive(HKEY_CURRENT_USER, kind))
    {
        return info;
    }

    for dir in fallback_paths(kind) {
        if Path::new(dir).exists() {
            return InstalledToolInfo {
                installed: true,
                display_name: Some(kind.display_name().to_string()),
                version: None,
                install_location: Some((*dir).to_string()),
                uninstall_string: None,
                quiet_uninstall_string: None,
            };
        }
    }

    InstalledToolInfo::default()
}

/// Tìm thư mục `DataFiles` hiện có của HTKK (ưu tiên `InstallLocation` từ Registry, sau đó các đường dẫn mặc định).
pub fn find_htkk_datafiles_dir(info: Option<&InstalledToolInfo>) -> Option<PathBuf> {
    if let Some(loc) = info.and_then(|i| i.install_location.as_deref()) {
        let candidate = Path::new(loc).join("DataFiles");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }

    for base in fallback_paths(ToolKind::Htkk) {
        let candidate = Path::new(base).join("DataFiles");
        if candidate.is_dir() {
            return Some(candidate);
        }
    }

    None
}

/// Xác định thư mục `DataFiles` đích của HTKK sau khi cài đặt bản mới.
pub fn resolve_htkk_target_datafiles_dir(info: Option<&InstalledToolInfo>) -> PathBuf {
    if let Some(loc) = info.and_then(|i| i.install_location.as_deref()) {
        return Path::new(loc).join("DataFiles");
    }

    for base in fallback_paths(ToolKind::Htkk) {
        if Path::new(base).is_dir() {
            return Path::new(base).join("DataFiles");
        }
    }

    PathBuf::from(r"C:\Program Files (x86)\HTKK\DataFiles")
}
