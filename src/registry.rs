use crate::models::{InstalledToolInfo, ToolKind};
use std::ffi::{c_void, OsStr};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use winreg::{HKEY, RegKey};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};

const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_WOW64_SUBKEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

/// Các cặp `(subkey, access_flags, nhãn)` để tiến trình 32-bit (`i686`) đọc đủ cả view 32-bit và 64-bit
/// trên Windows 64-bit, đồng thời vẫn hoạt động bình thường trên Windows 32-bit thuần.
fn registry_scan_targets() -> [(&'static str, u32, &'static str); 3] {
    [
        (UNINSTALL_SUBKEY, KEY_READ | KEY_WOW64_32KEY, "32-bit"),
        (UNINSTALL_SUBKEY, KEY_READ | KEY_WOW64_64KEY, "64-bit"),
        (UNINSTALL_WOW64_SUBKEY, KEY_READ, "WOW6432Node"),
    ]
}

fn normalize_name(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.'))
        .collect()
}

fn matches_tool(display_name: &str, kind: ToolKind) -> bool {
    let lower = display_name.to_lowercase();
    let norm = normalize_name(display_name);
    match kind {
        ToolKind::Htkk => {
            norm.contains("htkk")
                || lower.contains("hỗ trợ kê khai")
                || lower.contains("ho tro ke khai")
        }
        ToolKind::ITaxViewer => norm.contains("itaxviewer"),
    }
}

fn read_opt_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
}

fn read_raw_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Trích xuất đường dẫn thư mục cha từ chuỗi lệnh (vd: `"C:\Program Files (x86)\HTKK\unins000.exe" /SILENT` hoặc `C:\...\app.exe,0`).
fn extract_dir_from_command(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let exe_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        let before_comma = trimmed.split(',').next().unwrap_or(trimmed).trim();
        if let Some(idx) = before_comma.to_lowercase().find(".exe") {
            &before_comma[..idx + 4]
        } else {
            before_comma.split_whitespace().next().unwrap_or("")
        }
    };

    let p = Path::new(exe_part);
    if p.is_absolute() {
        p.parent()
            .map(|parent| parent.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    }
}

fn is_stale_registry_entry(
    install_location: Option<&str>,
    uninstall_string: Option<&str>,
    kind: ToolKind,
) -> bool {
    let has_main_exe = install_location
        .map(Path::new)
        .and_then(|p| find_main_executable(p, kind))
        .is_some();
    if has_main_exe {
        return false;
    }

    // Nếu InstallLocation đã xác định và thư mục tồn tại nhưng không có file .exe chính,
    // kiểm tra thêm xem UninstallString (nếu trỏ tới file .exe cục bộ) còn tồn tại không.
    if let Some(unins) = uninstall_string {
        let lower = unins.to_lowercase();
        if lower.contains("msiexec") {
            return false;
        }
        let exe_path = if let Some(rest) = unins.trim().strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            unins.split_whitespace().next().unwrap_or("")
        };
        if !exe_path.is_empty() && Path::new(exe_path).is_file() {
            return false;
        }
        // Nếu UninstallString là .exe nhưng file không còn và file .exe chính cũng không còn -> mục Registry rác
        if let Some(loc) = install_location {
            if !loc.is_empty() {
                return true;
            }
        }
    }

    false
}

fn scan_hive(hive: HKEY, hive_label: &str, kind: ToolKind) -> Option<InstalledToolInfo> {
    let root = RegKey::predef(hive);
    let mut seen_entries: Vec<String> = Vec::new();

    for (subkey_path, flags, view_label) in registry_scan_targets() {
        let Ok(uninstall_key) = root.open_subkey_with_flags(subkey_path, flags) else {
            continue;
        };

        for name in uninstall_key.enum_keys().flatten() {
            let Ok(app_key) = uninstall_key.open_subkey_with_flags(&name, flags) else {
                continue;
            };
            let Some(display_name) = read_opt_string(&app_key, "DisplayName") else {
                continue;
            };

            let dedup_id = format!("{}\\{}", name.to_lowercase(), display_name.to_lowercase());
            if seen_entries.contains(&dedup_id) {
                continue;
            }
            seen_entries.push(dedup_id);

            if matches_tool(&display_name, kind) {
                let uninstall_string = read_raw_string(&app_key, "UninstallString");
                let quiet_uninstall_string = read_raw_string(&app_key, "QuietUninstallString");
                let display_icon = read_raw_string(&app_key, "DisplayIcon");

                let install_location = read_opt_string(&app_key, "InstallLocation")
                    .or_else(|| read_opt_string(&app_key, "Inno Setup: App Path"))
                    .or_else(|| {
                        uninstall_string
                            .as_deref()
                            .and_then(extract_dir_from_command)
                    })
                    .or_else(|| {
                        display_icon
                            .as_deref()
                            .and_then(extract_dir_from_command)
                    });

                if is_stale_registry_entry(
                    install_location.as_deref(),
                    uninstall_string.as_deref(),
                    kind,
                ) {
                    continue;
                }

                let registry_version = read_opt_string(&app_key, "DisplayVersion");
                let mut source = format!(
                    "Registry ({hive_label}\\{subkey_path}\\{name} [{view_label}])"
                );

                let (version, ver_suffix) = resolve_version_with_priority(
                    install_location.as_deref().map(Path::new),
                    registry_version,
                    kind,
                );
                if let Some(sfx) = ver_suffix {
                    source.push_str(&format!(" + {sfx}"));
                }

                return Some(InstalledToolInfo {
                    installed: true,
                    display_name: Some(display_name),
                    version,
                    install_location,
                    uninstall_string,
                    quiet_uninstall_string,
                    detection_source: Some(source),
                });
            }
        }
    }
    None
}

pub fn fallback_paths(kind: ToolKind) -> &'static [&'static str] {
    match kind {
        ToolKind::Htkk => &[
            r"C:\Program Files (x86)\HTKK",
            r"C:\Program Files\HTKK",
            r"C:\HTKK",
        ],
        ToolKind::ITaxViewer => &[
            r"C:\Program Files (x86)\iTaxViewer",
            r"C:\Program Files (x86)\iTax Viewer",
            r"C:\Program Files\iTaxViewer",
            r"C:\Program Files\iTax Viewer",
            r"C:\iTaxViewer",
            r"C:\iTax Viewer",
        ],
    }
}

fn find_matching_program_files_dir(kind: ToolKind) -> Option<PathBuf> {
    for dir in fallback_paths(kind) {
        let p = Path::new(dir);
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }

    for pf_root in [r"C:\Program Files (x86)", r"C:\Program Files"] {
        let Ok(entries) = fs::read_dir(pf_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(folder_name) = path.file_name().and_then(|n| n.to_str()) {
                if matches_tool(folder_name, kind) {
                    return Some(path);
                }
            }
        }
    }

    None
}

/// Kiểm tra một thư mục có thực sự chứa tệp thực thi chính (`HTKK.exe` / `iTaxViewer.exe`) hay chỉ là thư mục rác/còn sót.
pub fn detect_tool_in_dir(dir: &Path, kind: ToolKind) -> Option<InstalledToolInfo> {
    if !dir.is_dir() {
        return None;
    }
    // Bắt buộc phải có tệp thực thi chính thì mới coi là đã cài đặt hợp lệ
    find_main_executable(dir, kind)?;

    let unins = dir.join("unins000.exe");
    let uninstall_string = if unins.is_file() {
        Some(format!("\"{}\"", unins.display()))
    } else {
        None
    };
    let dir_str = dir.to_string_lossy().to_string();
    let (version, ver_suffix) = resolve_version_with_priority(Some(dir), None, kind);
    let mut source = format!("Thư mục ({dir_str})");
    if let Some(sfx) = ver_suffix {
        source.push_str(&format!(" + {sfx}"));
    }

    Some(InstalledToolInfo {
        installed: true,
        display_name: Some(kind.display_name().to_string()),
        version,
        install_location: Some(dir_str),
        uninstall_string,
        quiet_uninstall_string: None,
        detection_source: Some(source),
    })
}

/// Quét Windows Registry (HKLM, WOW6432Node, HKCU) và thư mục cài đặt phổ biến để lấy thông tin HTKK / iTaxViewer.
pub fn detect_installed_tool(kind: ToolKind) -> InstalledToolInfo {
    if let Some(info) = scan_hive(HKEY_LOCAL_MACHINE, "HKLM", kind)
        .or_else(|| scan_hive(HKEY_CURRENT_USER, "HKCU", kind))
    {
        return info;
    }

    if let Some(dir) = find_matching_program_files_dir(kind) {
        if let Some(info) = detect_tool_in_dir(&dir, kind) {
            return info;
        }
    }

    InstalledToolInfo::default()
}

/// Tìm thư mục `DataFiles` hiện có của HTKK (kiểm tra `<install_dir>\DataFiles`, `<install_dir>\Project\DataFiles`
/// hoặc quét nhẹ thư mục con của `<install_dir>`), trả về `(Some(dir), checked_paths)`.
pub fn find_htkk_datafiles_dir_with_checked(
    info: Option<&InstalledToolInfo>,
) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut base_dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !base_dirs
            .iter()
            .any(|b| b.to_string_lossy().eq_ignore_ascii_case(&p.to_string_lossy()))
        {
            base_dirs.push(p);
        }
    };

    if let Some(loc) = info.and_then(|i| i.install_location.as_deref()) {
        push_unique(PathBuf::from(loc));
    }
    for base in fallback_paths(ToolKind::Htkk) {
        push_unique(PathBuf::from(base));
    }
    if let Some(dir) = find_matching_program_files_dir(ToolKind::Htkk) {
        push_unique(dir);
    }

    let mut checked: Vec<PathBuf> = Vec::new();
    for base in &base_dirs {
        for sub in [base.join("DataFiles"), base.join("Project").join("DataFiles")] {
            checked.push(sub.clone());
            if sub.is_dir() {
                return (Some(sub), checked);
            }
        }
    }

    // Quét nhẹ thư mục con (max_depth = 3) của các thư mục gốc hiện có để tìm thư mục tên `DataFiles`
    for base in &base_dirs {
        if !base.is_dir() {
            continue;
        }
        for entry in WalkDir::new(base).min_depth(1).max_depth(3).into_iter().flatten() {
            if !entry.file_type().is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                if name.eq_ignore_ascii_case("datafiles") {
                    let found = entry.path().to_path_buf();
                    checked.push(found.clone());
                    return (Some(found), checked);
                }
            }
        }
    }

    (None, checked)
}

/// Tìm thư mục `DataFiles` hiện có của HTKK (ưu tiên `InstallLocation` từ Registry, sau đó các đường dẫn mặc định).
pub fn find_htkk_datafiles_dir(info: Option<&InstalledToolInfo>) -> Option<PathBuf> {
    find_htkk_datafiles_dir_with_checked(info).0
}

/// Xác định thư mục `DataFiles` đích của HTKK sau khi cài đặt bản mới.
pub fn resolve_htkk_target_datafiles_dir(info: Option<&InstalledToolInfo>) -> PathBuf {
    if let Some(existing) = find_htkk_datafiles_dir(info) {
        return existing;
    }

    if let Some(loc) = info.and_then(|i| i.install_location.as_deref()) {
        let project_dir = Path::new(loc).join("Project");
        if project_dir.is_dir() {
            return project_dir.join("DataFiles");
        }
        return Path::new(loc).join("DataFiles");
    }

    if let Some(dir) = find_matching_program_files_dir(ToolKind::Htkk) {
        return dir.join("DataFiles");
    }

    PathBuf::from(r"C:\Program Files (x86)\HTKK\DataFiles")
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Tìm tệp thực thi chính (`HTKK.exe` hoặc `iTaxViewer.exe`) trong thư mục cài đặt (hoặc thư mục con gần nhất).
pub fn find_main_executable(install_dir: &Path, kind: ToolKind) -> Option<PathBuf> {
    if !install_dir.is_dir() {
        return None;
    }

    let target_name = match kind {
        ToolKind::Htkk => "htkk.exe",
        ToolKind::ITaxViewer => "itaxviewer.exe",
    };

    let direct = install_dir.join(match kind {
        ToolKind::Htkk => "HTKK.exe",
        ToolKind::ITaxViewer => "iTaxViewer.exe",
    });
    if direct.is_file() {
        return Some(direct);
    }

    for entry in WalkDir::new(install_dir).max_depth(2).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if name.eq_ignore_ascii_case(target_name) {
                return Some(entry.path().to_path_buf());
            }
        }
    }

    None
}

/// Làm sạch chuỗi phiên bản trích từ tài nguyên Windows hoặc XML (vd: `"2, 9, 0, 0 "` -> `"2.9.0.0"`).
pub fn clean_version_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }

    let normalized = if trimmed.contains(',') {
        trimmed
            .split(',')
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(".")
    } else {
        trimmed.to_string()
    };

    let final_str = normalized.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

unsafe fn query_version_string(buf: &[u8], sub_block: &str) -> Option<String> {
    let wide_block = to_wide_null(OsStr::new(sub_block));
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = VerQueryValueW(
        buf.as_ptr() as *const c_void,
        wide_block.as_ptr(),
        &mut ptr,
        &mut len,
    );
    if ok == 0 || ptr.is_null() || len == 0 {
        return None;
    }
    let slice = std::slice::from_raw_parts(ptr as *const u16, len as usize);
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let raw = String::from_utf16_lossy(&slice[..end]);
    clean_version_string(&raw)
}

/// Đọc phiên bản (`FileVersion` / `ProductVersion` / `VS_FIXEDFILEINFO`) từ file `.exe` qua Win32 Version API.
pub fn read_exe_file_version(exe_path: &Path) -> Option<String> {
    if !exe_path.is_file() {
        return None;
    }

    let wide_path = to_wide_null(exe_path.as_os_str());
    let mut dummy: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide_path.as_ptr(), &mut dummy) };
    if size == 0 {
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            wide_path.as_ptr(),
            0,
            size,
            buf.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        return None;
    }

    let mut lang_cps: Vec<(u16, u16)> = Vec::new();
    unsafe {
        let trans_block = to_wide_null(OsStr::new(r"\VarFileInfo\Translation"));
        let mut trans_ptr: *mut c_void = std::ptr::null_mut();
        let mut trans_bytes: u32 = 0;
        if VerQueryValueW(
            buf.as_ptr() as *const c_void,
            trans_block.as_ptr(),
            &mut trans_ptr,
            &mut trans_bytes,
        ) != 0
            && !trans_ptr.is_null()
            && trans_bytes >= 4
        {
            let count = (trans_bytes as usize) / 4;
            let pairs = std::slice::from_raw_parts(trans_ptr as *const u16, count * 2);
            for chunk in pairs.chunks_exact(2) {
                lang_cps.push((chunk[0], chunk[1]));
            }
        }
    }
    for fallback in [(0x0409, 0x04B0), (0x042A, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)] {
        if !lang_cps.contains(&fallback) {
            lang_cps.push(fallback);
        }
    }

    for (lang, cp) in lang_cps {
        for key_name in ["FileVersion", "ProductVersion"] {
            let block = format!(r"\StringFileInfo\{lang:04X}{cp:04X}\{key_name}");
            if let Some(ver) = unsafe { query_version_string(&buf, &block) } {
                return Some(ver);
            }
        }
    }

    unsafe {
        let root_block = to_wide_null(OsStr::new(r"\"));
        let mut fixed_ptr: *mut c_void = std::ptr::null_mut();
        let mut fixed_len: u32 = 0;
        if VerQueryValueW(
            buf.as_ptr() as *const c_void,
            root_block.as_ptr(),
            &mut fixed_ptr,
            &mut fixed_len,
        ) != 0
            && !fixed_ptr.is_null()
            && (fixed_len as usize) >= std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            let info = &*(fixed_ptr as *const VS_FIXEDFILEINFO);
            let ms = info.dwFileVersionMS;
            let ls = info.dwFileVersionLS;
            let major = (ms >> 16) & 0xffff;
            let minor = ms & 0xffff;
            let build = (ls >> 16) & 0xffff;
            let rev = ls & 0xffff;
            if major == 0 && minor == 0 && build == 0 && rev == 0 {
                return None;
            }
            if rev == 0 {
                return Some(format!("{major}.{minor}.{build}"));
            }
            return Some(format!("{major}.{minor}.{build}.{rev}"));
        }
    }

    None
}

/// Giải mã nội dung file XML hỗ trợ UTF-8 (có/không BOM), UTF-16LE và UTF-16BE.
pub fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&bytes[3..]).into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Trích xuất giá trị văn bản bên trong thẻ XML `<tag_name>...</tag_name>` (không phân biệt hoa/thường).
pub fn extract_xml_tag_value(xml_content: &str, tag_name: &str) -> Option<String> {
    let lower_xml = xml_content.to_lowercase();
    let lower_tag = tag_name.to_lowercase();
    let open_prefix = format!("<{lower_tag}");
    let close_tag = format!("</{lower_tag}>");

    let mut search_from = 0usize;
    while let Some(rel_start) = lower_xml[search_from..].find(&open_prefix) {
        let tag_start = search_from + rel_start;
        let after_prefix = tag_start + open_prefix.len();
        let next_ch = lower_xml[after_prefix..].chars().next();

        if !matches!(next_ch, Some('>' | ' ' | '\t' | '\r' | '\n' | '/')) {
            search_from = after_prefix;
            continue;
        }

        let Some(rel_gt) = lower_xml[after_prefix..].find('>') else {
            return None;
        };
        let gt_pos = after_prefix + rel_gt;
        if lower_xml[..gt_pos].trim_end().ends_with('/') {
            search_from = gt_pos + 1;
            continue;
        }

        let content_start = gt_pos + 1;
        let Some(rel_end) = lower_xml[content_start..].find(&close_tag) else {
            return None;
        };
        let raw_inner = &xml_content[content_start..content_start + rel_end];
        if raw_inner.contains('<') {
            return None;
        }
        return clean_version_string(raw_inner);
    }

    None
}

/// Đọc phiên bản từ tệp XML cấu hình nội bộ của HTKK (`AutoUpdate\AppSchedulerCf.xml`) hoặc iTaxViewer (`update\latest.xml`).
pub fn read_xml_config_version(install_dir: &Path, kind: ToolKind) -> Option<(String, &'static str)> {
    let (rel_path, tag_name, file_label) = match kind {
        ToolKind::Htkk => (
            Path::new("AutoUpdate").join("AppSchedulerCf.xml"),
            "AppVersion",
            "AppSchedulerCf.xml",
        ),
        ToolKind::ITaxViewer => (
            Path::new("update").join("latest.xml"),
            "pkgver",
            "latest.xml",
        ),
    };

    let xml_path = install_dir.join(rel_path);
    if !xml_path.is_file() {
        return None;
    }

    let bytes = fs::read(&xml_path).ok()?;
    let content = decode_xml_bytes(&bytes);
    let ver = extract_xml_tag_value(&content, tag_name)?;
    Some((ver, file_label))
}

/// Lấy phiên bản theo thứ tự ưu tiên:
/// 1. Tệp XML cấu hình nội bộ (`AppSchedulerCf.xml` / `latest.xml`)
/// 2. `DisplayVersion` trong Windows Registry
/// 3. `FileVersion` / `ProductVersion` của tệp `.exe`
fn resolve_version_with_priority(
    install_dir: Option<&Path>,
    registry_display_version: Option<String>,
    kind: ToolKind,
) -> (Option<String>, Option<String>) {
    if let Some(dir) = install_dir {
        if let Some((xml_ver, xml_file)) = read_xml_config_version(dir, kind) {
            return (Some(xml_ver), Some(format!("XML ({xml_file})")));
        }
    }

    if let Some(reg_ver) = registry_display_version.as_deref().and_then(clean_version_string) {
        return (Some(reg_ver), None);
    }

    if let Some(dir) = install_dir {
        if let Some(exe) = find_main_executable(dir, kind) {
            if let Some(exe_ver) = read_exe_file_version(&exe) {
                let exe_name = exe
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("exe");
                return (Some(exe_ver), Some(format!("FileVersion ({exe_name})")));
            }
        }
    }

    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_tool_variants() {
        assert!(matches_tool("HTKK 5.8.6", ToolKind::Htkk));
        assert!(matches_tool("Phần mềm Hỗ trợ kê khai", ToolKind::Htkk));
        assert!(matches_tool("iTaxViewer 2.9.0", ToolKind::ITaxViewer));
        assert!(matches_tool("iTax Viewer", ToolKind::ITaxViewer));
        assert!(matches_tool("itax-viewer", ToolKind::ITaxViewer));
        assert!(!matches_tool("Google Chrome", ToolKind::ITaxViewer));
    }

    #[test]
    fn test_extract_dir_from_command() {
        assert_eq!(
            extract_dir_from_command(r#""C:\Program Files (x86)\HTKK\unins000.exe" /SILENT"#).as_deref(),
            Some(r"C:\Program Files (x86)\HTKK")
        );
        assert_eq!(
            extract_dir_from_command(r"C:\Program Files (x86)\iTax Viewer\iTaxViewer.exe,0").as_deref(),
            Some(r"C:\Program Files (x86)\iTax Viewer")
        );
    }

    #[test]
    fn test_clean_version_string() {
        assert_eq!(clean_version_string("  2.9.0 \0 "), Some("2.9.0".to_string()));
        assert_eq!(
            clean_version_string("2, 9, 0, 0"),
            Some("2.9.0.0".to_string())
        );
        assert_eq!(clean_version_string("   \0  "), None);
    }

    #[test]
    fn test_read_exe_file_version_missing_and_invalid() {
        assert_eq!(
            read_exe_file_version(Path::new(r"C:\non_existent_12345\iTaxViewer.exe")),
            None
        );

        let dummy = std::env::temp_dir().join("tax_updater_dummy_no_ver.exe");
        fs::write(&dummy, b"not a valid PE file").unwrap();
        assert_eq!(read_exe_file_version(&dummy), None);
        let _ = fs::remove_file(&dummy);

        let cmd_exe = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd_exe.is_file() {
            let ver = read_exe_file_version(cmd_exe);
            assert!(ver.is_some());
        }
    }

    #[test]
    fn test_extract_xml_tag_value() {
        let htkk_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Config>
  <AppVersion> 5.8.5 </AppVersion>
</Config>"#;
        assert_eq!(
            extract_xml_tag_value(htkk_xml, "AppVersion"),
            Some("5.8.5".to_string())
        );

        let itax_xml = r#"<update><pkgver>2.8.3</pkgver></update>"#;
        assert_eq!(
            extract_xml_tag_value(itax_xml, "pkgver"),
            Some("2.8.3".to_string())
        );

        assert_eq!(
            extract_xml_tag_value("<AppVersion>   </AppVersion>", "AppVersion"),
            None
        );
        assert_eq!(extract_xml_tag_value("<Other>1.0</Other>", "pkgver"), None);
    }

    #[test]
    fn test_read_xml_config_version_and_priority() {
        let base = std::env::temp_dir().join("tax_updater_xml_ver_test");
        let _ = fs::remove_dir_all(&base);

        // HTKK UTF-8
        let htkk_dir = base.join("HTKK");
        fs::create_dir_all(htkk_dir.join("AutoUpdate")).unwrap();
        fs::write(
            htkk_dir.join("AutoUpdate").join("AppSchedulerCf.xml"),
            "<Root><AppVersion>5.8.5</AppVersion></Root>",
        )
        .unwrap();

        assert_eq!(
            read_xml_config_version(&htkk_dir, ToolKind::Htkk),
            Some(("5.8.5".to_string(), "AppSchedulerCf.xml"))
        );

        // Ưu tiên XML hơn DisplayVersion
        let (ver, src) = resolve_version_with_priority(
            Some(&htkk_dir),
            Some("5.0.0".to_string()),
            ToolKind::Htkk,
        );
        assert_eq!(ver, Some("5.8.5".to_string()));
        assert_eq!(src, Some("XML (AppSchedulerCf.xml)".to_string()));

        // iTaxViewer UTF-16LE BOM
        let itax_dir = base.join("iTax Viewer");
        fs::create_dir_all(itax_dir.join("update")).unwrap();
        let text = "<update><pkgver>2.8.3</pkgver></update>";
        let mut utf16le = vec![0xFFu8, 0xFEu8];
        for u in text.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(itax_dir.join("update").join("latest.xml"), utf16le).unwrap();

        assert_eq!(
            read_xml_config_version(&itax_dir, ToolKind::ITaxViewer),
            Some(("2.8.3".to_string(), "latest.xml"))
        );

        // Thiếu file XML -> fallback sang DisplayVersion
        let missing_dir = base.join("MissingXml");
        let (ver2, src2) = resolve_version_with_priority(
            Some(&missing_dir),
            Some("2.9.0".to_string()),
            ToolKind::ITaxViewer,
        );
        assert_eq!(ver2, Some("2.9.0".to_string()));
        assert_eq!(src2, None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_detect_tool_in_dir_requires_main_executable() {
        let base = std::env::temp_dir().join("tax_updater_leftover_dir_test");
        let _ = fs::remove_dir_all(&base);

        // Thư mục còn sót lại sau gỡ cài đặt: chỉ có AutoUpdate\AppSchedulerCf.xml, không có HTKK.exe
        let htkk_dir = base.join("HTKK");
        fs::create_dir_all(htkk_dir.join("AutoUpdate")).unwrap();
        fs::write(
            htkk_dir.join("AutoUpdate").join("AppSchedulerCf.xml"),
            "<Root><AppVersion>5.8.6</AppVersion></Root>",
        )
        .unwrap();

        assert!(detect_tool_in_dir(&htkk_dir, ToolKind::Htkk).is_none());

        // Khi có HTKK.exe hợp lệ -> nhận diện đã cài đặt kèm phiên bản từ XML
        fs::write(htkk_dir.join("HTKK.exe"), b"dummy-exe").unwrap();
        let detected = detect_tool_in_dir(&htkk_dir, ToolKind::Htkk).expect("should detect");
        assert!(detected.installed);
        assert_eq!(detected.version, Some("5.8.6".to_string()));

        let _ = fs::remove_dir_all(&base);
    }
}
