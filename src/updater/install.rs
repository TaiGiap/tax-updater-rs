use super::archive::{detect_archive_format, extract_rar, extract_zip, ArchiveFormat};
use super::backup::{
    backup_htkk_datafiles_checked, restore_htkk_session_backup,
};
use super::download::{
    download_file, verify_sha256_required, MIN_INSTALLER_SIZE_BYTES,
};
use super::{opt_log, send_log, StagingSession};
use crate::models::{
    compare_versions, GdtToolInfo, InstallOptions, InstalledToolInfo, LogLevel,
    RunningProcessInfo, ToolKind, ToolManifest, WorkerEvent,
};
use crate::registry::{
    decode_xml_bytes, detect_installed_tool, fallback_paths, resolve_htkk_target_datafiles_dir,
};
use std::cmp::Ordering;
use std::ffi::{c_void, OsStr};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::Sender;
use walkdir::WalkDir;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOpError {
    RunningProcesses {
        processes: Vec<RunningProcessInfo>,
    },
    MissingHtkkDataFiles {
        checked_paths: String,
    },
    AuthenticodeWarning {
        file_path: String,
        detail: String,
    },
    UserCancelled {
        message: String,
        backup_dir: Option<PathBuf>,
    },
    Failed(String),
}

impl std::fmt::Display for ToolOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolOpError::RunningProcesses { processes } => write!(
                f,
                "Phát hiện {} tiến trình đang chạy trong thư mục cài đặt.",
                processes.len()
            ),
            ToolOpError::MissingHtkkDataFiles { checked_paths } => write!(
                f,
                "Phát hiện HTKK đang cài đặt nhưng không tìm thấy thư mục DataFiles (đã kiểm tra: {checked_paths})."
            ),
            ToolOpError::AuthenticodeWarning { file_path, detail } => {
                write!(f, "Cảnh báo chữ ký số ({file_path}): {detail}")
            }
            ToolOpError::UserCancelled { message, .. } => write!(f, "{message}"),
            ToolOpError::Failed(msg) => write!(f, "{msg}"),
        }
    }
}

/// Yêu cầu cài đặt thống nhất cho cả luồng chuẩn từ `manifest.json` (`expected_sha256: Some(...)`)
/// lẫn luồng cài trực tiếp từ Cổng Thuế (`expected_sha256: None`).
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub kind: ToolKind,
    pub version: String,
    pub download_url: String,
    pub package_type: String,
    pub installer_keyword: Option<String>,
    pub silent_args: Vec<String>,
    pub uninstall_silent_args: Vec<String>,
    pub expected_sha256: Option<String>,
}

/// Kết quả xác minh sau khi chạy bộ cài.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    Verified {
        installed_version: String,
    },
    RebootRequired {
        installed_version: Option<String>,
        exit_code: i32,
        message: String,
    },
    Unverified {
        message: String,
    },
}

/// Phân loại mã thoát của trình cài đặt (.exe / .msi).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerExitClass {
    Success,
    SuccessRebootRequired,
    UserCancelled,
    Failed,
}

/// Phân loại mã thoát: `0` = thành công, `3010`/`1641` = thành công cần khởi động lại,
/// `1602` (MSI) / `2` / `5` (Inno Setup) = người dùng hủy (không retry), còn lại là lỗi.
pub fn classify_installer_exit_code(code: Option<i32>) -> InstallerExitClass {
    match code {
        Some(0) => InstallerExitClass::Success,
        Some(3010) | Some(1641) => InstallerExitClass::SuccessRebootRequired,
        Some(1602) | Some(2) | Some(5) => InstallerExitClass::UserCancelled,
        _ => InstallerExitClass::Failed,
    }
}

/// Kết quả thực thi `run_installer` trước bước khôi phục & xác minh phiên bản.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallerRunResult {
    Success(Option<i32>),
    RebootRequired(i32),
    UserCancelled(i32),
    Failed {
        last_code: Option<i32>,
        detail: String,
    },
}

/// Trạng thái kiểm tra chữ ký số Authenticode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticodeStatus {
    Valid {
        signer: Option<String>,
    },
    Unsigned,
    ExpiredOrUntrusted {
        signer: Option<String>,
        status_code: i32,
        reason: String,
    },
    TamperedOrInvalid {
        signer: Option<String>,
        status_code: i32,
        reason: String,
    },
}

impl AuthenticodeStatus {
    pub fn summary(&self) -> String {
        match self {
            AuthenticodeStatus::Valid { signer } => match signer.as_deref() {
                Some(s) if !s.is_empty() => format!("Hợp lệ - Ký bởi {s}"),
                _ => "Hợp lệ".to_string(),
            },
            AuthenticodeStatus::Unsigned => "Không có chữ ký số".to_string(),
            AuthenticodeStatus::ExpiredOrUntrusted {
                signer,
                status_code,
                reason,
            } => {
                let who = signer
                    .as_deref()
                    .map(|s| format!(" (Người ký: {s})"))
                    .unwrap_or_default();
                format!("Chữ ký không hợp lệ hoặc hết hạn{who}: {reason} (0x{:08X})", *status_code as u32)
            }
            AuthenticodeStatus::TamperedOrInvalid {
                signer,
                status_code,
                reason,
            } => {
                let who = signer
                    .as_deref()
                    .map(|s| format!(" (Người ký: {s})"))
                    .unwrap_or_default();
                format!(
                    "Chữ ký bị hỏng/giả mạo{who}: {reason} (0x{:08X})",
                    *status_code as u32
                )
            }
        }
    }
}

// Hằng số HRESULT chuẩn Windows SDK (WinTrust / Crypto)
const ERROR_SUCCESS_HR: i32 = 0;
const TRUST_E_PROVIDER_UNKNOWN_HR: i32 = 0x800B_0001u32 as i32;
const TRUST_E_ACTION_UNKNOWN_HR: i32 = 0x800B_0002u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN_HR: i32 = 0x800B_0003u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED_HR: i32 = 0x800B_0004u32 as i32;
const TRUST_E_NOSIGNATURE_HR: i32 = 0x800B_0100u32 as i32;
const CERT_E_EXPIRED_HR: i32 = 0x800B_0101u32 as i32;
const CERT_E_UNTRUSTEDROOT_HR: i32 = 0x800B_0109u32 as i32;
const CERT_E_CHAINING_HR: i32 = 0x800B_010Au32 as i32;
const CERT_E_REVOKED_HR: i32 = 0x800B_010Cu32 as i32;
const TRUST_E_EXPLICIT_DISTRUST_HR: i32 = 0x800B_0111u32 as i32;
const TRUST_E_BAD_DIGEST_HR: i32 = 0x8009_6010u32 as i32;
const TRUST_E_CERT_SIGNATURE_HR: i32 = 0x8009_6004u32 as i32;

pub fn classify_authenticode_hresult(hr: i32, signer: Option<String>) -> AuthenticodeStatus {
    match hr {
        ERROR_SUCCESS_HR => AuthenticodeStatus::Valid { signer },
        TRUST_E_NOSIGNATURE_HR | TRUST_E_SUBJECT_FORM_UNKNOWN_HR | TRUST_E_PROVIDER_UNKNOWN_HR => {
            AuthenticodeStatus::Unsigned
        }
        TRUST_E_BAD_DIGEST_HR => AuthenticodeStatus::TamperedOrInvalid {
            signer,
            status_code: hr,
            reason: "Nội dung tệp không khớp chữ ký số (TRUST_E_BAD_DIGEST — có dấu hiệu bị sửa đổi/hỏng)".to_string(),
        },
        TRUST_E_CERT_SIGNATURE_HR => AuthenticodeStatus::TamperedOrInvalid {
            signer,
            status_code: hr,
            reason: "Chữ ký chứng chỉ không hợp lệ (TRUST_E_CERT_SIGNATURE)".to_string(),
        },
        CERT_E_REVOKED_HR => AuthenticodeStatus::TamperedOrInvalid {
            signer,
            status_code: hr,
            reason: "Chứng chỉ ký số đã bị thu hồi (CERT_E_REVOKED)".to_string(),
        },
        TRUST_E_EXPLICIT_DISTRUST_HR => AuthenticodeStatus::TamperedOrInvalid {
            signer,
            status_code: hr,
            reason: "Chứng chỉ ký số bị hệ thống đánh dấu không tin cậy (TRUST_E_EXPLICIT_DISTRUST)".to_string(),
        },
        CERT_E_EXPIRED_HR => AuthenticodeStatus::ExpiredOrUntrusted {
            signer,
            status_code: hr,
            reason: "Chứng chỉ ký số đã hết hạn (CERT_E_EXPIRED)".to_string(),
        },
        CERT_E_UNTRUSTEDROOT_HR | CERT_E_CHAINING_HR | TRUST_E_SUBJECT_NOT_TRUSTED_HR => {
            AuthenticodeStatus::ExpiredOrUntrusted {
                signer,
                status_code: hr,
                reason: "Chuỗi chứng chỉ không được tin cậy trên máy này".to_string(),
            }
        }
        TRUST_E_ACTION_UNKNOWN_HR => AuthenticodeStatus::ExpiredOrUntrusted {
            signer,
            status_code: hr,
            reason: "Hệ thống không hỗ trợ hành động kiểm tra chữ ký".to_string(),
        },
        _ => AuthenticodeStatus::ExpiredOrUntrusted {
            signer,
            status_code: hr,
            reason: "Không thể xác minh chữ ký số".to_string(),
        },
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Trích xuất tên đơn vị ký (Signer Subject Display Name) từ chữ ký Authenticode nhúng trong `.exe`/`.msi`.
pub fn extract_authenticode_signer(path: &Path) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let wide = to_wide_null(path.as_os_str());
    let mut enc_type = 0u32;
    let mut content_type = 0u32;
    let mut format_type = 0u32;
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut msg: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut enc_type,
            &mut content_type,
            &mut format_type,
            &mut store,
            &mut msg,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || store.is_null() || msg.is_null() {
        unsafe {
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
        }
        return None;
    }

    let mut result: Option<String> = None;
    unsafe {
        let mut signer_info_size = 0u32;
        if CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            std::ptr::null_mut(),
            &mut signer_info_size,
        ) != 0
            && signer_info_size > 0
        {
            let mut buf = vec![0u8; signer_info_size as usize];
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                buf.as_mut_ptr() as *mut c_void,
                &mut signer_info_size,
            ) != 0
            {
                let si = &*(buf.as_ptr() as *const CMSG_SIGNER_INFO);
                let mut cert_info: CERT_INFO = std::mem::zeroed();
                cert_info.Issuer = si.Issuer;
                cert_info.SerialNumber = si.SerialNumber;

                let cert_ctx = CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    &cert_info as *const _ as *const c_void,
                    std::ptr::null(),
                );
                if !cert_ctx.is_null() {
                    let mut name_buf = vec![0u16; 256];
                    let chars = CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    );
                    if chars > 1 {
                        let s = String::from_utf16_lossy(&name_buf[..(chars - 1) as usize])
                            .trim()
                            .to_string();
                        if !s.is_empty() {
                            result = Some(s);
                        }
                    }
                    CertFreeCertificateContext(cert_ctx);
                }
            }
        }

        CertCloseStore(store, 0);
        CryptMsgClose(msg);
    }

    result
}

/// Kiểm tra chữ ký số Authenticode qua `WinVerifyTrust` (`wintrust.dll`),
/// tương thích Windows 7 SP1 32/64-bit và Windows 10/11.
pub fn verify_authenticode_signature(path: &Path) -> AuthenticodeStatus {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let signer = extract_authenticode_signer(path);
    let wide = to_wide_null(path.as_os_str());
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    let hr = unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide.as_ptr();

        let mut wt_data: WINTRUST_DATA = std::mem::zeroed();
        wt_data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        wt_data.dwUIChoice = WTD_UI_NONE;
        wt_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        wt_data.dwUnionChoice = WTD_CHOICE_FILE;
        wt_data.Anonymous.pFile = &mut file_info;
        wt_data.dwStateAction = WTD_STATEACTION_VERIFY;
        wt_data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let verify_hr = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut wt_data as *mut _ as *mut c_void,
        );

        wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut wt_data as *mut _ as *mut c_void,
        );

        verify_hr
    };

    classify_authenticode_hresult(hr, signer)
}

const PREREQ_PATH_KEYWORDS: &[&str] = &[
    "issetupprerequisites",
    "prerequisites",
    "dotnetfx",
    "vcredist",
    "redist",
];

fn is_prerequisite_path(rel_path: &Path) -> bool {
    let lower = rel_path.to_string_lossy().to_lowercase();
    PREREQ_PATH_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

pub fn find_installer(
    dir: &Path,
    keyword: Option<&str>,
    tool_hint: Option<&str>,
) -> Option<PathBuf> {
    let kw = keyword
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty());
    let hint = tool_hint
        .map(|h| h.trim().to_lowercase())
        .filter(|h| !h.is_empty());

    let mut candidates: Vec<(u8, usize, u8, u8, u8, String, PathBuf)> = Vec::new();

    for entry in WalkDir::new(dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_lowercase());
        let Some(ext_str) = ext.as_deref() else {
            continue;
        };
        if !matches!(ext_str, "exe" | "msi") {
            continue;
        }

        let rel = path.strip_prefix(dir).unwrap_or(path);
        let depth = rel.components().count();
        let file_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_lowercase())
            .unwrap_or_default();
        let rel_lower = rel.to_string_lossy().to_lowercase();

        let prereq_rank: u8 = if is_prerequisite_path(rel) { 1 } else { 0 };
        let is_htkk_hint = hint.as_deref().map(|h| h == "htkk").unwrap_or(false);
        let setup_rank: u8 = if is_htkk_hint && file_lower == "htkk.msi" {
            0
        } else if file_lower == "setup.exe" {
            1
        } else if kw.as_deref().map(|k| file_lower.contains(k)).unwrap_or(false) {
            2
        } else {
            3
        };
        let tool_rank: u8 = if hint
            .as_deref()
            .map(|h| file_lower.contains(h) || rel_lower.contains(h))
            .unwrap_or(false)
        {
            0
        } else {
            1
        };
        let ext_rank: u8 = if is_htkk_hint {
            if ext_str == "msi" {
                0
            } else {
                1
            }
        } else if ext_str == "exe" {
            0
        } else {
            1
        };

        candidates.push((
            prereq_rank,
            depth,
            setup_rank,
            tool_rank,
            ext_rank,
            rel_lower,
            path.to_path_buf(),
        ));
    }

    candidates.sort_by(|a, b| (a.0, a.1, a.2, a.3, a.4, &a.5).cmp(&(b.0, b.1, b.2, b.3, b.4, &b.5)));
    candidates.into_iter().next().map(|c| c.6)
}

fn is_msi_compatible_arg(arg: &str) -> bool {
    let lower = arg.trim().to_lowercase();
    lower.starts_with("/q")
        || lower == "/passive"
        || lower == "/norestart"
        || lower.starts_with("/l")
        || lower.contains('=')
}

/// Xây dựng danh sách các bộ cờ cài đặt im lặng theo thứ tự ưu tiên (cờ từ manifest trước, sau đó cờ chuẩn).
pub fn build_silent_install_candidates(ext: &str, manifest_args: &[String]) -> Vec<Vec<String>> {
    let mut candidates: Vec<Vec<String>> = Vec::new();
    let mut push_unique = |args: Vec<String>| {
        if !args.is_empty() && !candidates.contains(&args) {
            candidates.push(args);
        }
    };

    if ext.eq_ignore_ascii_case("msi") {
        let msi_manifest: Vec<String> = manifest_args
            .iter()
            .filter(|a| is_msi_compatible_arg(a))
            .cloned()
            .collect();
        if !msi_manifest.is_empty() {
            push_unique(msi_manifest);
        }
        push_unique(vec!["/qn".to_string(), "/norestart".to_string()]);
        push_unique(vec!["/qb!".to_string(), "/norestart".to_string()]);
    } else {
        if !manifest_args.is_empty() {
            push_unique(manifest_args.to_vec());
        }
        push_unique(vec![
            "/VERYSILENT".to_string(),
            "/SUPPRESSMSGBOXES".to_string(),
            "/NORESTART".to_string(),
        ]);
        push_unique(vec!["/SILENT".to_string()]);
        push_unique(vec!["/S".to_string()]);
        push_unique(vec!["/qn".to_string()]);
    }

    candidates
}

fn is_tool_at_least_version(kind: ToolKind, target_version: &str) -> bool {
    let info = detect_installed_tool(kind);
    if !info.installed {
        return false;
    }
    match info.version.as_deref() {
        Some(v) => compare_versions(v, target_version) != Ordering::Less,
        None => false,
    }
}

fn invoke_installer_once(
    installer_path: &Path,
    ext: &str,
    args: &[String],
) -> Result<Option<i32>, String> {
    let status = if ext == "msi" {
        let mut cmd = Command::new("msiexec.exe");
        cmd.arg("/i").arg(installer_path);
        cmd.args(args);
        cmd.status()
            .map_err(|e| format!("Không thể khởi chạy msiexec: {e}"))?
    } else {
        let mut cmd = Command::new(installer_path);
        if !args.is_empty() {
            cmd.args(args);
        }
        cmd.status()
            .map_err(|e| format!("Không thể khởi chạy trình cài đặt: {e}"))?
    };

    Ok(status.code())
}

fn run_installer(
    kind: ToolKind,
    target_version: &str,
    installer_path: &Path,
    silent_args: &[String],
    tx: &Sender<WorkerEvent>,
) -> InstallerRunResult {
    let ext = installer_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    let candidates = build_silent_install_candidates(&ext, silent_args);
    let mut last_code: Option<i32> = None;

    for (idx, args) in candidates.iter().enumerate() {
        send_log(
            tx,
            LogLevel::Info,
            format!(
                "Đang chạy cài đặt im lặng (thử #{}) : {} (tham số: {:?})",
                idx + 1,
                installer_path.display(),
                args
            ),
        );

        let code = match invoke_installer_once(installer_path, &ext, args) {
            Ok(c) => c,
            Err(e) => {
                return InstallerRunResult::Failed {
                    last_code,
                    detail: e,
                };
            }
        };
        last_code = code;

        match classify_installer_exit_code(code) {
            InstallerExitClass::Success => {
                send_log(
                    tx,
                    LogLevel::Info,
                    "Tiến trình cài đặt im lặng đã kết thúc (mã thoát: 0). Đang quét lại để xác minh phiên bản...",
                );
                return InstallerRunResult::Success(code);
            }
            InstallerExitClass::SuccessRebootRequired => {
                let c = code.unwrap_or(3010);
                send_log(
                    tx,
                    LogLevel::Warning,
                    format!(
                        "Trình cài đặt đã hoàn tất nhưng yêu cầu khởi động lại máy tính (mã thoát: {c}). Không chạy lại bộ cài."
                    ),
                );
                return InstallerRunResult::RebootRequired(c);
            }
            InstallerExitClass::UserCancelled => {
                let c = code.unwrap_or(1602);
                send_log(
                    tx,
                    LogLevel::Warning,
                    format!(
                        "Người dùng đã hủy quá trình cài đặt (mã thoát: {c}). Dừng ngay và không thử lại."
                    ),
                );
                return InstallerRunResult::UserCancelled(c);
            }
            InstallerExitClass::Failed => {
                if is_tool_at_least_version(kind, target_version) {
                    send_log(
                        tx,
                        LogLevel::Warning,
                        format!(
                            "Trình cài đặt kết thúc với mã {code:?}, nhưng quét lại thấy {} đạt phiên bản mục tiêu v{target_version}.",
                            kind.display_name()
                        ),
                    );
                    return InstallerRunResult::Success(code);
                }

                send_log(
                    tx,
                    LogLevel::Warning,
                    format!(
                        "Cài đặt im lặng với tham số {:?} kết thúc với mã {code:?}.",
                        args
                    ),
                );
            }
        }
    }

    send_log(
        tx,
        LogLevel::Warning,
        format!(
            "Cài đặt im lặng chưa hoàn tất (mã cuối: {last_code:?}). Chuyển sang chạy trình cài đặt ở chế độ bình thường (có giao diện)..."
        ),
    );

    let fallback_code = match invoke_installer_once(installer_path, &ext, &[]) {
        Ok(c) => c,
        Err(e) => {
            return InstallerRunResult::Failed {
                last_code,
                detail: e,
            };
        }
    };

    match classify_installer_exit_code(fallback_code) {
        InstallerExitClass::Success => {
            send_log(
                tx,
                LogLevel::Info,
                format!(
                    "Tiến trình cài đặt chế độ bình thường đã kết thúc (mã thoát: {fallback_code:?}). Đang quét lại để xác minh phiên bản..."
                ),
            );
            InstallerRunResult::Success(fallback_code)
        }
        InstallerExitClass::SuccessRebootRequired => {
            let c = fallback_code.unwrap_or(3010);
            send_log(
                tx,
                LogLevel::Warning,
                format!(
                    "Trình cài đặt đã hoàn tất nhưng yêu cầu khởi động lại máy tính (mã thoát: {c})."
                ),
            );
            InstallerRunResult::RebootRequired(c)
        }
        InstallerExitClass::UserCancelled => {
            let c = fallback_code.unwrap_or(1602);
            send_log(
                tx,
                LogLevel::Warning,
                format!("Người dùng đã hủy trình cài đặt (mã thoát: {c})."),
            );
            InstallerRunResult::UserCancelled(c)
        }
        InstallerExitClass::Failed => {
            if is_tool_at_least_version(kind, target_version) {
                InstallerRunResult::Success(fallback_code)
            } else {
                InstallerRunResult::Failed {
                    last_code: fallback_code,
                    detail: format!(
                        "Trình cài đặt kết thúc với mã lỗi: {fallback_code:?} và chưa phát hiện {} v{target_version} trên máy.",
                        kind.display_name()
                    ),
                }
            }
        }
    }
}

/// Chuẩn hóa đường dẫn Windows để so sánh tiền tố thư mục (không phân biệt hoa/thường, bỏ tiền tố `\\?\`).
pub fn normalize_windows_path_for_prefix(path: &str) -> String {
    let normalized = path
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_lowercase();
    let stripped = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
    stripped.trim_end_matches('\\').to_string()
}

/// Kiểm tra đường dẫn tệp thực thi của tiến trình có nằm BÊN TRONG một trong các thư mục cài đặt mục tiêu hay không.
pub fn is_process_target_in_dirs(exe_path: &str, target_dirs: &[PathBuf]) -> bool {
    let norm_exe = normalize_windows_path_for_prefix(exe_path);
    if norm_exe.is_empty() {
        return false;
    }
    target_dirs.iter().any(|dir| {
        let norm_dir = normalize_windows_path_for_prefix(&dir.to_string_lossy());
        if norm_dir.is_empty() {
            return false;
        }
        let prefix = format!("{norm_dir}\\");
        norm_exe.starts_with(&prefix)
    })
}

fn candidate_process_names(kind: ToolKind) -> &'static [&'static str] {
    match kind {
        ToolKind::Htkk => &["htkk.exe"],
        ToolKind::ITaxViewer => &["itaxviewer.exe", "javaw.exe", "java.exe"],
    }
}

fn resolve_target_process_dirs(kind: ToolKind, info: &InstalledToolInfo) -> Vec<PathBuf> {
    if let Some(loc) = info.install_location.as_deref() {
        let trimmed = loc.trim();
        if !trimmed.is_empty() {
            return vec![PathBuf::from(trimmed)];
        }
    }
    fallback_paths(kind).iter().map(PathBuf::from).collect()
}

struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// Chỉ LIỆT KÊ các tiến trình đang chạy nằm bên trong thư mục cài đặt của HTKK / iTaxViewer (KHÔNG tắt).
pub fn find_running_tool_processes(
    kind: ToolKind,
    info: &InstalledToolInfo,
) -> Vec<RunningProcessInfo> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let target_dirs = resolve_target_process_dirs(kind, info);
    let candidate_names = candidate_process_names(kind);
    let self_pid = std::process::id();
    let mut found = Vec::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return found;
    }
    let _snap_guard = OwnedHandle(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };

    while ok != 0 {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != self_pid {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name_lower =
                String::from_utf16_lossy(&entry.szExeFile[..name_len]).to_lowercase();

            if candidate_names.contains(&exe_name_lower.as_str()) {
                let handle = OwnedHandle(unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                });
                if !handle.0.is_null() {
                    let mut buf = vec![0u16; 1024];
                    let mut len = buf.len() as u32;
                    let queried = unsafe {
                        QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len)
                    };
                    if queried != 0 && len > 0 {
                        let full_path = String::from_utf16_lossy(&buf[..len as usize]);
                        if is_process_target_in_dirs(&full_path, &target_dirs) {
                            found.push(RunningProcessInfo {
                                pid,
                                exe_path: full_path,
                            });
                        }
                    }
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    found
}

/// Chỉ đóng các tiến trình có tệp thực thi nằm BÊN TRONG thư mục cài đặt HTKK / iTaxViewer
/// (chỉ được gọi khi người dùng đã chọn "Buộc đóng & Tiếp tục").
pub fn close_tool_processes_for_info(
    kind: ToolKind,
    info: &InstalledToolInfo,
    tx: &Sender<WorkerEvent>,
) {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    let target_dirs = resolve_target_process_dirs(kind, info);
    let candidate_names = candidate_process_names(kind);
    let self_pid = std::process::id();

    send_log(
        tx,
        LogLevel::Info,
        format!(
            "Đang kiểm tra các tiến trình thuộc thư mục cài đặt {}...",
            kind.display_name()
        ),
    );

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        send_log(
            tx,
            LogLevel::Warning,
            "Không thể chụp danh sách tiến trình (CreateToolhelp32Snapshot thất bại). Bỏ qua bước đóng tiến trình.",
        );
        return;
    }
    let _snap_guard = OwnedHandle(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    let mut terminated_count: usize = 0;

    while ok != 0 {
        let pid = entry.th32ProcessID;
        if pid != 0 && pid != self_pid {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name_lower =
                String::from_utf16_lossy(&entry.szExeFile[..name_len]).to_lowercase();

            if candidate_names.contains(&exe_name_lower.as_str()) {
                let raw_handle = unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, pid)
                };
                let (handle, can_terminate) = if !raw_handle.is_null() {
                    (OwnedHandle(raw_handle), true)
                } else {
                    let query_only =
                        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                    (OwnedHandle(query_only), false)
                };

                if !handle.0.is_null() {
                    let mut buf = vec![0u16; 1024];
                    let mut len = buf.len() as u32;
                    let queried = unsafe {
                        QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len)
                    };
                    if queried != 0 && len > 0 {
                        let full_path = String::from_utf16_lossy(&buf[..len as usize]);
                        if is_process_target_in_dirs(&full_path, &target_dirs) {
                            if can_terminate {
                                let term_ok = unsafe { TerminateProcess(handle.0, 1) };
                                if term_ok != 0 {
                                    terminated_count += 1;
                                    send_log(
                                        tx,
                                        LogLevel::Success,
                                        format!("Đã dừng tiến trình PID {pid}: {full_path}"),
                                    );
                                } else {
                                    send_log(
                                        tx,
                                        LogLevel::Warning,
                                        format!("Không thể dừng tiến trình PID {pid}: {full_path}"),
                                    );
                                }
                            } else {
                                send_log(
                                    tx,
                                    LogLevel::Warning,
                                    format!(
                                        "Phát hiện tiến trình PID {pid} ({full_path}) nhưng không đủ quyền dừng."
                                    ),
                                );
                            }
                        } else {
                            send_log(
                                tx,
                                LogLevel::Info,
                                format!(
                                    "Bỏ qua tiến trình PID {pid} nằm ngoài thư mục cài đặt {}: {full_path}",
                                    kind.display_name()
                                ),
                            );
                        }
                    }
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }

    if terminated_count == 0 {
        send_log(
            tx,
            LogLevel::Info,
            format!(
                "Không có tiến trình {} nào đang chạy bên trong thư mục cài đặt mục tiêu.",
                kind.display_name()
            ),
        );
    }
}

/// Tách chuỗi lệnh Windows (vd: `"C:\Program Files (x86)\iTax Viewer\unins000.exe" /SILENT`) thành `(exe, args)`.
pub fn split_windows_command(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        let exe = rest[..end_quote].trim().to_string();
        let after = rest[end_quote + 1..].trim();
        let args = if after.is_empty() {
            Vec::new()
        } else {
            after.split_whitespace().map(|s| s.to_string()).collect()
        };
        if exe.is_empty() {
            None
        } else {
            Some((exe, args))
        }
    } else if let Some(idx) = trimmed.to_lowercase().find(".exe") {
        let split_at = idx + 4;
        let exe = trimmed[..split_at].trim().to_string();
        let after = trimmed[split_at..].trim();
        let args = if after.is_empty() {
            Vec::new()
        } else {
            after.split_whitespace().map(|s| s.to_string()).collect()
        };
        Some((exe, args))
    } else {
        let mut parts = trimmed.split_whitespace();
        let exe = parts.next()?.to_string();
        let args = parts.map(|s| s.to_string()).collect();
        Some((exe, args))
    }
}

fn is_msiexec_command(exe_path: &str) -> bool {
    Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| {
            let lower = n.to_lowercase();
            lower == "msiexec.exe" || lower == "msiexec"
        })
        .unwrap_or(false)
}

/// Chuẩn hóa tham số gỡ cài đặt cho `msiexec.exe`:
/// chuyển `/i` hoặc `/I{GUID}` thành `/x {GUID}` và thêm `/qn /norestart` khi chạy im lặng.
pub fn normalize_msiexec_uninstall_args(args: &[String], silent: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for arg in args {
        let trimmed = arg.trim();
        let lower = trimmed.to_lowercase();

        if lower == "/i" || lower == "/x" {
            out.push("/x".to_string());
        } else if lower.starts_with("/i{") || lower.starts_with("/x{") {
            out.push("/x".to_string());
            out.push(trimmed[2..].to_string());
        } else if !silent && (lower.starts_with("/q") || lower == "/passive" || lower == "/norestart")
        {
            continue;
        } else {
            out.push(trimmed.to_string());
        }
    }

    if silent {
        if !out.iter().any(|a| a.to_lowercase().starts_with("/q")) {
            out.push("/qn".to_string());
        }
        if !out.iter().any(|a| a.eq_ignore_ascii_case("/norestart")) {
            out.push("/norestart".to_string());
        }
    }

    out
}

fn is_inno_uninstaller(exe_path: &str) -> bool {
    Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_lowercase().starts_with("unins"))
        .unwrap_or(false)
}

fn ensure_inno_silent_args(args: &mut Vec<String>) {
    let has_silent = args.iter().any(|a| {
        let u = a.to_uppercase();
        u == "/SILENT" || u == "/VERYSILENT"
    });
    if !has_silent {
        args.push("/VERYSILENT".to_string());
    }
    for flag in ["/SUPPRESSMSGBOXES", "/NORESTART"] {
        if !args.iter().any(|a| a.eq_ignore_ascii_case(flag)) {
            args.push(flag.to_string());
        }
    }
}

fn strip_silent_args(args: &[String]) -> Vec<String> {
    args.iter()
        .filter(|a| {
            let u = a.to_uppercase();
            !matches!(
                u.as_str(),
                "/VERYSILENT" | "/SILENT" | "/SUPPRESSMSGBOXES" | "/NORESTART"
            )
        })
        .cloned()
        .collect()
}

fn execute_uninstall_step(
    cmd_str: &str,
    silent: bool,
    manifest_silent_args: &[String],
    tx: &Sender<WorkerEvent>,
    name: &str,
) -> Result<Option<i32>, String> {
    if let Some((exe, mut args)) = split_windows_command(cmd_str) {
        if is_msiexec_command(&exe) {
            args = normalize_msiexec_uninstall_args(&args, silent);
        } else if silent {
            if !manifest_silent_args.is_empty() {
                args = manifest_silent_args.to_vec();
            } else if is_inno_uninstaller(&exe) {
                ensure_inno_silent_args(&mut args);
            }
        } else {
            args = strip_silent_args(&args);
        }

        send_log(
            tx,
            LogLevel::Info,
            format!(
                "Đang chạy trình gỡ cài đặt {name} ({}): \"{}\" {}",
                if silent { "im lặng" } else { "bình thường" },
                exe,
                args.join(" ")
            ),
        );

        let status = Command::new(&exe)
            .args(&args)
            .status()
            .map_err(|e| format!("Không thể chạy trình gỡ cài đặt {name} ({exe}): {e}"))?;
        return Ok(status.code());
    }

    send_log(
        tx,
        LogLevel::Info,
        format!("Đang gỡ cài đặt {name} bằng lệnh: {cmd_str}"),
    );
    let status = Command::new("cmd")
        .args(["/C", cmd_str])
        .status()
        .map_err(|e| format!("Không thể chạy lệnh gỡ cài đặt {name}: {e}"))?;
    Ok(status.code())
}

fn run_uninstall_command(
    kind: ToolKind,
    info: &InstalledToolInfo,
    silent: bool,
    manifest_silent_args: &[String],
    allow_force_close: bool,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    let name = kind.display_name();
    let silent_cmd = info
        .quiet_uninstall_string
        .as_deref()
        .or(info.uninstall_string.as_deref())
        .ok_or_else(|| {
            format!("Không tìm thấy lệnh gỡ cài đặt (UninstallString) trong Registry cho {name}.")
        })?;

    if allow_force_close {
        close_tool_processes_for_info(kind, info, tx);
    }

    let code = execute_uninstall_step(silent_cmd, silent, manifest_silent_args, tx, name)?;
    if matches!(
        classify_installer_exit_code(code),
        InstallerExitClass::Success | InstallerExitClass::SuccessRebootRequired
    ) {
        send_log(
            tx,
            LogLevel::Success,
            format!("Đã gỡ cài đặt {name} (mã thoát: {code:?})."),
        );
        return Ok(());
    }

    let after = detect_installed_tool(kind);
    if !after.installed {
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "Lệnh gỡ cài đặt {name} kết thúc với mã {code:?}, nhưng không còn phát hiện {name} trên máy."
            ),
        );
        return Ok(());
    }

    if silent && classify_installer_exit_code(code) != InstallerExitClass::UserCancelled {
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "Gỡ cài đặt im lặng {name} kết thúc với mã thoát {code:?} và phần mềm vẫn còn trên máy. Đang chạy lại trình gỡ ở chế độ bình thường..."
            ),
        );

        let normal_cmd = info.uninstall_string.as_deref().unwrap_or(silent_cmd);
        let code2 = execute_uninstall_step(normal_cmd, false, &[], tx, name)?;
        let after2 = detect_installed_tool(kind);

        if matches!(
            classify_installer_exit_code(code2),
            InstallerExitClass::Success | InstallerExitClass::SuccessRebootRequired
        ) {
            send_log(
                tx,
                LogLevel::Success,
                format!("Đã gỡ cài đặt {name} ở chế độ bình thường (mã thoát: {code2:?})."),
            );
            return Ok(());
        }
        if !after2.installed {
            send_log(
                tx,
                LogLevel::Warning,
                format!(
                    "Trình gỡ cài đặt {name} kết thúc với mã {code2:?}, nhưng không còn phát hiện {name} trên máy."
                ),
            );
            return Ok(());
        }

        return Err(format!(
            "Gỡ cài đặt {name} thất bại (mã thoát im lặng: {code:?}, mã thoát bình thường: {code2:?}) và phần mềm vẫn chưa được gỡ khỏi hệ thống."
        ));
    }

    Err(format!(
        "Gỡ cài đặt {name} bị hủy hoặc thất bại (mã thoát: {code:?}) và phần mềm vẫn chưa được gỡ khỏi hệ thống."
    ))
}

/// Đồng bộ thẻ `<AppVersion>` trong `<install_dir>\AutoUpdate\AppSchedulerCf.xml` theo phiên bản mới vừa cài.
pub fn sync_htkk_app_scheduler_version(
    install_dir: &Path,
    target_version: &str,
    tx: Option<&Sender<WorkerEvent>>,
) -> Result<bool, String> {
    let xml_path = install_dir.join("AutoUpdate").join("AppSchedulerCf.xml");
    if !xml_path.is_file() {
        return Ok(false);
    }

    let bytes =
        fs::read(&xml_path).map_err(|e| format!("Không thể đọc {}: {e}", xml_path.display()))?;
    let is_utf16le = bytes.starts_with(&[0xFF, 0xFE]);
    let content = decode_xml_bytes(&bytes);
    let lower = content.to_lowercase();

    let Some(open_start) = lower.find("<appversion") else {
        return Ok(false);
    };
    let Some(rel_gt) = lower[open_start..].find('>') else {
        return Ok(false);
    };
    let value_start = open_start + rel_gt + 1;
    let Some(rel_close) = lower[value_start..].find("</appversion>") else {
        return Ok(false);
    };
    let value_end = value_start + rel_close;

    let current_val = content[value_start..value_end].trim();
    if current_val == target_version.trim() {
        return Ok(false);
    }

    let updated = format!(
        "{}{}{}",
        &content[..value_start],
        target_version.trim(),
        &content[value_end..]
    );

    if is_utf16le {
        let mut out = vec![0xFFu8, 0xFEu8];
        for u in updated.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&xml_path, out)
            .map_err(|e| format!("Không thể ghi {}: {e}", xml_path.display()))?;
    } else {
        fs::write(&xml_path, updated.as_bytes())
            .map_err(|e| format!("Không thể ghi {}: {e}", xml_path.display()))?;
    }

    opt_log(
        tx,
        LogLevel::Info,
        format!(
            "Đã đồng bộ <AppVersion> trong {} thành v{}.",
            xml_path.display(),
            target_version.trim()
        ),
    );
    Ok(true)
}

/// Xác minh trung thực phiên bản sau khi cài đặt: chỉ trả về `Verified` khi quét lại đọc được
/// phiên bản `Some(v)` với `v >= target_version`.
pub fn verify_post_install_version(
    installed: &InstalledToolInfo,
    target_version: &str,
    exit_code: Option<i32>,
    tool_name: &str,
) -> InstallOutcome {
    if !installed.installed {
        return InstallOutcome::Unverified {
            message: format!(
                "Cảnh báo: Chưa xác nhận được phiên bản mới sau khi cài {tool_name} v{target_version} (mã thoát trình cài: {exit_code:?}, chưa phát hiện {tool_name} trên máy). Vui lòng bấm 'Quét lại máy' hoặc kiểm tra thủ công."
            ),
        };
    }

    match installed.version.as_deref() {
        Some(actual) if compare_versions(actual, target_version) != Ordering::Less => {
            InstallOutcome::Verified {
                installed_version: actual.to_string(),
            }
        }
        Some(actual) => InstallOutcome::Unverified {
            message: format!(
                "Cảnh báo: Chưa xác nhận được phiên bản mới sau khi cài {tool_name} v{target_version} (trên máy đang đọc được v{actual}, mã thoát trình cài: {exit_code:?}). Vui lòng kiểm tra lại hoặc bấm 'Quét lại máy'."
            ),
        },
        None => InstallOutcome::Unverified {
            message: format!(
                "Cảnh báo: Chưa xác nhận được phiên bản mới sau khi cài {tool_name} v{target_version} (không đọc được số phiên bản, mã thoát trình cài: {exit_code:?}). Vui lòng kiểm tra lại hoặc bấm 'Quét lại máy'."
            ),
        },
    }
}

fn format_backup_note(session_backup_dir: Option<&Path>) -> String {
    match session_backup_dir {
        Some(bak) => format!(" Bản sao lưu DataFiles được giữ an toàn tại: {}.", bak.display()),
        None => String::new(),
    }
}

/// Xử lý thống nhất bước khôi phục `DataFiles` (KỂ CẢ KHI CÀI LỖI HOẶC BỊ HỦY) và xác minh phiên bản sau cài.
pub fn finalize_after_installer<F>(
    kind: ToolKind,
    target_version: &str,
    run_result: InstallerRunResult,
    session_backup_dir: Option<&Path>,
    post_info: &InstalledToolInfo,
    tx: Option<&Sender<WorkerEvent>>,
    resolve_target_dir: F,
) -> Result<InstallOutcome, ToolOpError>
where
    F: FnOnce(&InstalledToolInfo) -> PathBuf,
{
    let name = kind.display_name();
    let backup_note = format_backup_note(session_backup_dir);

    // Luôn khôi phục DataFiles từ ĐÚNG session_backup_dir của phiên hiện tại ở MỌI nhánh kết quả
    let restore_err: Option<String> = if kind == ToolKind::Htkk {
        if session_backup_dir.is_some() {
            let target_dir = resolve_target_dir(post_info);
            restore_htkk_session_backup(session_backup_dir, &target_dir, tx).err()
        } else {
            let _ = restore_htkk_session_backup(None, Path::new(""), tx);
            None
        }
    } else {
        None
    };

    if let Some(ref re) = restore_err {
        opt_log(
            tx,
            LogLevel::Error,
            format!("Lỗi khôi phục DataFiles: {re}{backup_note}"),
        );
    }

    match run_result {
        InstallerRunResult::UserCancelled(code) => {
            let restore_status = match restore_err {
                None if session_backup_dir.is_some() => " Đã khôi phục lại DataFiles từ bản sao lưu phiên này.",
                Some(ref re) => {
                    return Err(ToolOpError::UserCancelled {
                        message: format!(
                            "Người dùng đã hủy cài đặt {name} v{target_version} (mã thoát: {code}). Lỗi khi khôi phục DataFiles: {re}.{backup_note}"
                        ),
                        backup_dir: session_backup_dir.map(Path::to_path_buf),
                    });
                }
                None => "",
            };
            Err(ToolOpError::UserCancelled {
                message: format!(
                    "Người dùng đã hủy cài đặt {name} v{target_version} (mã thoát: {code}).{restore_status}{backup_note}"
                ),
                backup_dir: session_backup_dir.map(Path::to_path_buf),
            })
        }
        InstallerRunResult::Failed { last_code, detail } => {
            let restore_status = match restore_err {
                None if session_backup_dir.is_some() => " Đã khôi phục lại DataFiles từ bản sao lưu phiên này.",
                Some(ref re) => {
                    return Err(ToolOpError::Failed(format!(
                        "{detail} (mã cuối: {last_code:?}). Lỗi khi khôi phục DataFiles: {re}.{backup_note}"
                    )));
                }
                None => "",
            };
            Err(ToolOpError::Failed(format!(
                "{detail} (mã cuối: {last_code:?}).{restore_status}{backup_note}"
            )))
        }
        InstallerRunResult::RebootRequired(code) => {
            if let Some(re) = restore_err {
                return Err(ToolOpError::Failed(format!(
                    "Cài đặt {name} v{target_version} đã xong (cần khởi động lại, mã {code}) nhưng khôi phục DataFiles lỗi: {re}.{backup_note}"
                )));
            }
            let ver_note = post_info
                .version
                .as_deref()
                .map(|v| format!(" (phát hiện v{v})"))
                .unwrap_or_default();
            Ok(InstallOutcome::RebootRequired {
                installed_version: post_info.version.clone(),
                exit_code: code,
                message: format!(
                    "Đã hoàn tất cài đặt {name} v{target_version}{ver_note} — Cần khởi động lại máy tính để hoàn tất (mã thoát: {code}).{backup_note}"
                ),
            })
        }
        InstallerRunResult::Success(exit_code) => {
            if let Some(re) = restore_err {
                return Err(ToolOpError::Failed(format!(
                    "Lỗi khôi phục DataFiles sau khi cài {name}: {re}.{backup_note}"
                )));
            }
            let outcome = verify_post_install_version(post_info, target_version, exit_code, name);
            match outcome {
                InstallOutcome::Verified { installed_version } => {
                    Ok(InstallOutcome::Verified { installed_version })
                }
                InstallOutcome::Unverified { message } => Ok(InstallOutcome::Unverified {
                    message: format!("{message}{backup_note}"),
                }),
                other => Ok(other),
            }
        }
    }
}

/// Kiểm tra xem có tiến trình nào thuộc thư mục cài đặt đang chạy không.
/// Nếu có và `!allow_force_close`, trả về `ToolOpError::RunningProcesses` để người dùng lưu dữ liệu & tự đóng.
fn check_or_close_running_processes(
    kind: ToolKind,
    info: &InstalledToolInfo,
    allow_force_close: bool,
    tx: &Sender<WorkerEvent>,
) -> Result<(), ToolOpError> {
    let running = find_running_tool_processes(kind, info);
    if running.is_empty() {
        return Ok(());
    }

    if !allow_force_close {
        let list = running
            .iter()
            .map(|p| format!("PID {} ({})", p.pid, p.exe_path))
            .collect::<Vec<_>>()
            .join("; ");
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "Phát hiện {} đang chạy: {list}. Chờ người dùng lưu dữ liệu và đóng phần mềm trước khi tiếp tục...",
                kind.display_name()
            ),
        );
        return Err(ToolOpError::RunningProcesses { processes: running });
    }

    send_log(
        tx,
        LogLevel::Warning,
        format!(
            "Người dùng đã chọn buộc đóng {} trước khi sao lưu & cập nhật.",
            kind.display_name()
        ),
    );
    close_tool_processes_for_info(kind, info, tx);
    Ok(())
}

/// Hàm cài đặt thống nhất duy nhất dùng chung cho cả `manifest.json` và Cổng Dịch vụ công Thuế.
/// Sử dụng thư mục staging chỉ Admin/SYSTEM được ghi tại `%ProgramData%\TaxUpdater\staging\<session_id>`.
pub fn execute_install_tool(
    req: &InstallRequest,
    opts: InstallOptions,
    tx: &Sender<WorkerEvent>,
) -> Result<InstallOutcome, ToolOpError> {
    let kind = req.kind;
    let name = kind.display_name();

    // Kiểm tra sớm tiến trình đang chạy để tránh tải hàng chục MB rồi mới nhắc đóng phần mềm
    let initial_info = detect_installed_tool(kind);
    check_or_close_running_processes(kind, &initial_info, opts.allow_force_close, tx)?;

    if req.expected_sha256.is_some() {
        send_log(
            tx,
            LogLevel::Info,
            format!(
                "=== Bắt đầu cài đặt / cập nhật {name} v{} (xác minh SHA-256 từ manifest.json) ===",
                req.version
            ),
        );
    } else {
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "=== Bắt đầu cài đặt trực tiếp {name} v{} từ Cổng Thuế (chưa có SHA-256 đối chiếu trên manifest.json) ===",
                req.version
            ),
        );
    }

    // Bước 0: Tạo thư mục staging cô lập chỉ Admin/SYSTEM có quyền ghi (tuyệt đối KHÔNG dùng %TEMP%)
    let staging = StagingSession::create(&format!("install_{name}")).map_err(ToolOpError::Failed)?;
    let work_dir = staging.path();
    send_log(
        tx,
        LogLevel::Info,
        format!("Đã tạo thư mục làm việc an toàn (chỉ Admin/SYSTEM): {}", work_dir.display()),
    );

    let pkg_type = req.package_type.trim().to_lowercase();
    let url_lower = req.download_url.to_lowercase();
    let download_ext = if pkg_type == "rar" || url_lower.ends_with(".rar") {
        "rar"
    } else if pkg_type == "zip" || url_lower.ends_with(".zip") {
        "zip"
    } else if pkg_type == "msi" || url_lower.ends_with(".msi") {
        "msi"
    } else {
        "exe"
    };

    let tag_prefix = if req.expected_sha256.is_some() {
        ""
    } else {
        "_gdt"
    };
    let downloaded_path = work_dir.join(format!("{name}{tag_prefix}_{}.{download_ext}", req.version));
    let stage = format!("Đang tải {name} v{}", req.version);

    // Bước 1: Tải xuống (download_file đã chặn Content-Type HTML & nội dung bắt đầu bằng <!doctype/<html)
    download_file(&req.download_url, &downloaded_path, &stage, tx)
        .map_err(ToolOpError::Failed)?;

    // Bước 2: Kiểm tra toàn vẹn theo chế độ
    if let Some(expected) = req.expected_sha256.as_deref() {
        send_log(tx, LogLevel::Info, format!("Đang xác minh SHA-256 cho {name}..."));
        verify_sha256_required(&downloaded_path, expected).map_err(|e| {
            send_log(tx, LogLevel::Error, &e);
            ToolOpError::Failed(e)
        })?;
        send_log(tx, LogLevel::Success, format!("SHA-256 của {name} hợp lệ."));
    } else {
        let file_size = fs::metadata(&downloaded_path)
            .map_err(|e| {
                ToolOpError::Failed(format!("Không thể kiểm tra kích thước tệp đã tải: {e}"))
            })?
            .len();
        if file_size <= MIN_INSTALLER_SIZE_BYTES {
            let _ = fs::remove_file(&downloaded_path);
            return Err(ToolOpError::Failed(format!(
                "Lỗi an toàn: Tệp tải về cho {name} quá nhỏ ({file_size} bytes <= 1 MB). Đã hủy và xóa tệp tạm."
            )));
        }
        send_log(
            tx,
            LogLevel::Success,
            format!(
                "Kiểm tra kích thước tệp hợp lệ: {:.2} MB (> 1 MB).",
                file_size as f64 / (1024.0 * 1024.0)
            ),
        );
    }

    // Bước 3: Kiểm tra magic bytes & giải nén thử 100% vào thư mục staging Admin
    let detected_archive = detect_archive_format(&downloaded_path).map_err(ToolOpError::Failed)?;
    let installer_path = if let Some(fmt) = detected_archive {
        send_log(
            tx,
            LogLevel::Info,
            format!("Kiểm tra magic bytes hợp lệ: {}.", fmt.label()),
        );
        let extract_dir = work_dir.join(format!("{name}{tag_prefix}_extracted"));
        let _ = tx.send(WorkerEvent::Progress {
            downloaded: 1,
            total: Some(1),
            stage: format!("Đang kiểm tra & giải nén thử {name} v{}...", req.version),
        });
        let extract_res = match fmt {
            ArchiveFormat::Zip => extract_zip(&downloaded_path, &extract_dir, tx),
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                extract_rar(&downloaded_path, &extract_dir, tx)
            }
        };
        if let Err(e) = extract_res {
            return Err(ToolOpError::Failed(format!(
                "Giải nén thử thất bại ({e}). Chưa gỡ bản cũ và chưa thay đổi DataFiles."
            )));
        }

        let found = find_installer(&extract_dir, req.installer_keyword.as_deref(), Some(name))
            .ok_or_else(|| {
                ToolOpError::Failed(format!(
                    "Không tìm thấy bộ cài (.exe/.msi) hợp lệ trong gói {} của {name}. Chưa gỡ bản cũ và chưa thay đổi DataFiles.",
                    fmt.label()
                ))
            })?;
        send_log(
            tx,
            LogLevel::Success,
            format!(
                "Đã giải nén thử thành công 100% và chọn bộ cài đặt: {}",
                found.display()
            ),
        );
        found
    } else if req.expected_sha256.is_none() || matches!(pkg_type.as_str(), "zip" | "rar") {
        return Err(ToolOpError::Failed(format!(
            "Lỗi an toàn: Tệp tải về cho {name} không có chữ ký định dạng ZIP / RAR4 / RAR5 hợp lệ. Chưa gỡ bản cũ và chưa thay đổi DataFiles."
        )));
    } else {
        downloaded_path
    };

    // Bước 4: Kiểm tra chữ ký số Authenticode
    let auth_status = verify_authenticode_signature(&installer_path);
    match &auth_status {
        AuthenticodeStatus::Valid { .. } => {
            send_log(
                tx,
                LogLevel::Success,
                format!("[Authenticode] {}: {}", installer_path.display(), auth_status.summary()),
            );
        }
        AuthenticodeStatus::Unsigned => {
            send_log(
                tx,
                LogLevel::Warning,
                format!("[Authenticode] {}: {}", installer_path.display(), auth_status.summary()),
            );
            if req.expected_sha256.is_none() && !opts.allow_unverified_authenticode {
                return Err(ToolOpError::AuthenticodeWarning {
                    file_path: installer_path.display().to_string(),
                    detail: "Bộ cài không có chữ ký số Authenticode. Vì bản này chưa có mã SHA-256 đối chiếu trên manifest.json, vui lòng xác nhận trước khi chạy với quyền Administrator.".to_string(),
                });
            }
        }
        AuthenticodeStatus::ExpiredOrUntrusted { .. } => {
            send_log(
                tx,
                LogLevel::Warning,
                format!("[Authenticode] {}: {}", installer_path.display(), auth_status.summary()),
            );
            if req.expected_sha256.is_none() && !opts.allow_unverified_authenticode {
                return Err(ToolOpError::AuthenticodeWarning {
                    file_path: installer_path.display().to_string(),
                    detail: format!(
                        "{}. Vui lòng xác nhận nếu bạn tin tưởng nguồn tải trực tiếp từ Cổng Thuế.",
                        auth_status.summary()
                    ),
                });
            }
        }
        AuthenticodeStatus::TamperedOrInvalid { .. } => {
            let msg = format!(
                "LỖI BẢO MẬT (Authenticode): {}. Đã chặn cài đặt ngay lập tức!",
                auth_status.summary()
            );
            send_log(tx, LogLevel::Error, &msg);
            if req.expected_sha256.is_none() {
                return Err(ToolOpError::Failed(msg));
            }
        }
    }

    // Bước 5: Xác nhận lại không còn tiến trình nào đang chạy TRƯỚC KHI sao lưu DataFiles
    let old_info = detect_installed_tool(kind);
    check_or_close_running_processes(kind, &old_info, opts.allow_force_close, tx)?;

    // Bước 6: Sao lưu DataFiles (chỉ sau khi đã xác nhận không còn tiến trình HTKK đang chạy)
    let session_backup_dir: Option<PathBuf> = if kind == ToolKind::Htkk {
        backup_htkk_datafiles_checked(&old_info, opts.allow_skip_backup, tx)?
    } else {
        None
    };

    // Bước 7: Gỡ bản cũ (nếu có) — nếu thất bại, vẫn báo đầy đủ đường dẫn session_backup_dir
    if old_info.installed
        && (old_info.quiet_uninstall_string.is_some() || old_info.uninstall_string.is_some())
    {
        let _ = tx.send(WorkerEvent::Progress {
            downloaded: 1,
            total: Some(1),
            stage: format!("Đang gỡ {name} phiên bản cũ..."),
        });
        if let Err(e) = run_uninstall_command(
            kind,
            &old_info,
            true,
            &req.uninstall_silent_args,
            opts.allow_force_close,
            tx,
        ) {
            return Err(ToolOpError::Failed(format!(
                "{e}{}",
                format_backup_note(session_backup_dir.as_deref())
            )));
        }
    }

    // Bước 8: Cài đặt bản mới từ thư mục staging chỉ Admin được ghi
    let _ = tx.send(WorkerEvent::Progress {
        downloaded: 1,
        total: Some(1),
        stage: format!("Đang cài đặt {name} v{}...", req.version),
    });
    let run_result = run_installer(kind, &req.version, &installer_path, &req.silent_args, tx);

    // Bước 9: Khôi phục DataFiles (ở CẢ nhánh thành công, reboot, hủy, lẫn lỗi) & xác minh phiên bản
    let post_info = detect_installed_tool(kind);
    let outcome = finalize_after_installer(
        kind,
        &req.version,
        run_result,
        session_backup_dir.as_deref(),
        &post_info,
        Some(tx),
        |info| resolve_htkk_target_datafiles_dir(Some(info)),
    );

    if let Ok(InstallOutcome::Verified {
        ref installed_version,
    }) = outcome
    {
        if kind == ToolKind::Htkk {
            let install_dir = post_info
                .install_location
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| {
                    resolve_htkk_target_datafiles_dir(Some(&post_info))
                        .parent()
                        .map(Path::to_path_buf)
                });
            if let Some(dir) = install_dir {
                if let Err(e) = sync_htkk_app_scheduler_version(&dir, installed_version, Some(tx)) {
                    send_log(tx, LogLevel::Warning, e);
                }
            }
        }
    }

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);
    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    outcome
}

pub fn install_or_update_tool_with_options(
    kind: ToolKind,
    tool: &ToolManifest,
    opts: InstallOptions,
    tx: &Sender<WorkerEvent>,
) -> Result<InstallOutcome, ToolOpError> {
    let req = InstallRequest {
        kind,
        version: tool.version.clone(),
        download_url: tool.download_url.clone(),
        package_type: tool.package_type.clone(),
        installer_keyword: tool.installer_keyword.clone(),
        silent_args: tool.silent_args.clone(),
        uninstall_silent_args: tool.uninstall_silent_args.clone(),
        expected_sha256: Some(tool.sha256.clone()),
    };
    execute_install_tool(&req, opts, tx)
}

pub fn install_direct_from_gdt_with_options(
    gdt: &GdtToolInfo,
    opts: InstallOptions,
    tx: &Sender<WorkerEvent>,
) -> Result<InstallOutcome, ToolOpError> {
    let silent_args = if gdt.kind == ToolKind::Htkk {
        vec!["/SILENT".to_string()]
    } else {
        Vec::new()
    };
    let installer_keyword = if gdt.kind == ToolKind::Htkk {
        Some("setup".to_string())
    } else {
        None
    };
    let req = InstallRequest {
        kind: gdt.kind,
        version: gdt.version.clone(),
        download_url: gdt.download_url.clone(),
        package_type: gdt.package_type.clone(),
        installer_keyword,
        silent_args,
        uninstall_silent_args: Vec::new(),
        expected_sha256: None,
    };
    execute_install_tool(&req, opts, tx)
}

pub fn uninstall_tool_with_options(
    kind: ToolKind,
    info: &InstalledToolInfo,
    opts: InstallOptions,
    tx: &Sender<WorkerEvent>,
) -> Result<(), ToolOpError> {
    // Yêu cầu lưu & đóng phần mềm trước khi sao lưu DataFiles và gỡ cài đặt
    check_or_close_running_processes(kind, info, opts.allow_force_close, tx)?;

    let session_backup_dir = if kind == ToolKind::Htkk {
        backup_htkk_datafiles_checked(info, opts.allow_skip_backup, tx)?
    } else {
        None
    };

    if let Err(e) = run_uninstall_command(kind, info, true, &[], opts.allow_force_close, tx) {
        return Err(ToolOpError::Failed(format!(
            "{e}{}",
            format_backup_note(session_backup_dir.as_deref())
        )));
    }

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);
    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_classify_installer_exit_code() {
        assert_eq!(classify_installer_exit_code(Some(0)), InstallerExitClass::Success);
        assert_eq!(
            classify_installer_exit_code(Some(3010)),
            InstallerExitClass::SuccessRebootRequired
        );
        assert_eq!(
            classify_installer_exit_code(Some(1641)),
            InstallerExitClass::SuccessRebootRequired
        );
        assert_eq!(
            classify_installer_exit_code(Some(1602)),
            InstallerExitClass::UserCancelled
        );
        assert_eq!(
            classify_installer_exit_code(Some(2)),
            InstallerExitClass::UserCancelled
        );
        assert_eq!(
            classify_installer_exit_code(Some(5)),
            InstallerExitClass::UserCancelled
        );
        assert_eq!(
            classify_installer_exit_code(Some(1603)),
            InstallerExitClass::Failed
        );
        assert_eq!(
            classify_installer_exit_code(None),
            InstallerExitClass::Failed
        );
    }

    #[test]
    fn test_classify_authenticode_hresult() {
        assert!(matches!(
            classify_authenticode_hresult(ERROR_SUCCESS_HR, Some("Tong cuc Thue".into())),
            AuthenticodeStatus::Valid { .. }
        ));
        assert_eq!(
            classify_authenticode_hresult(TRUST_E_NOSIGNATURE_HR, None),
            AuthenticodeStatus::Unsigned
        );
        assert!(matches!(
            classify_authenticode_hresult(TRUST_E_BAD_DIGEST_HR, Some("Fake".into())),
            AuthenticodeStatus::TamperedOrInvalid { .. }
        ));
        assert!(matches!(
            classify_authenticode_hresult(CERT_E_EXPIRED_HR, Some("Old".into())),
            AuthenticodeStatus::ExpiredOrUntrusted { .. }
        ));
    }

    #[test]
    fn test_find_installer_skips_prerequisites() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_find_inst_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let prereq_dir = base
            .join("ISSetupPrerequisites")
            .join("{3B599710-8114-4F91-B56D-A6E299E57B5F}");
        let sub_dir = base.join("HTKK_5.8.6");
        fs::create_dir_all(&prereq_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();

        let prereq_exe = prereq_dir.join("dotNetFx35setup.exe");
        let main_exe = sub_dir.join("setup.exe");
        fs::write(&prereq_exe, b"prereq").unwrap();
        fs::write(&main_exe, b"main").unwrap();

        let chosen = find_installer(&base, Some("setup"), Some("HTKK"));
        assert_eq!(chosen, Some(main_exe));

        let root_exe = base.join("setup.exe");
        fs::write(&root_exe, b"root").unwrap();
        let chosen_root = find_installer(&base, Some("setup"), Some("HTKK"));
        assert_eq!(chosen_root, Some(root_exe));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_find_installer_prefers_htkk_msi() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_htkk_msi_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let prereq_dir = base
            .join("ISSetupPrerequisites")
            .join("{3B599710-8114-4F91-B56D-A6E299E57B5F}");
        fs::create_dir_all(&prereq_dir).unwrap();
        fs::write(prereq_dir.join("dotNetFx35setup.exe"), b"prereq").unwrap();
        fs::write(base.join("setup.exe"), b"setup").unwrap();
        let msi_path = base.join("HTKK.msi");
        fs::write(&msi_path, b"msi").unwrap();

        let chosen = find_installer(&base, Some("setup"), Some("HTKK"));
        assert_eq!(chosen, Some(msi_path));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_split_windows_command_and_inno_args() {
        let (exe, args) =
            split_windows_command(r#""C:\Program Files (x86)\iTax Viewer\unins000.exe" /SILENT"#)
                .unwrap();
        assert_eq!(exe, r"C:\Program Files (x86)\iTax Viewer\unins000.exe");
        assert_eq!(args, vec!["/SILENT"]);
        assert!(is_inno_uninstaller(&exe));

        let mut silent_args = args.clone();
        ensure_inno_silent_args(&mut silent_args);
        assert!(silent_args.contains(&"/SUPPRESSMSGBOXES".to_string()));
        assert!(silent_args.contains(&"/NORESTART".to_string()));

        let normal_args = strip_silent_args(&silent_args);
        assert!(normal_args.is_empty());
    }

    #[test]
    fn test_build_silent_install_candidates() {
        let exe_with_manifest = build_silent_install_candidates("exe", &["/SILENT".to_string()]);
        assert_eq!(exe_with_manifest[0], vec!["/SILENT".to_string()]);
        assert!(exe_with_manifest.contains(&vec![
            "/VERYSILENT".to_string(),
            "/SUPPRESSMSGBOXES".to_string(),
            "/NORESTART".to_string(),
        ]));
        assert!(exe_with_manifest.contains(&vec!["/S".to_string()]));
        assert_eq!(
            exe_with_manifest
                .iter()
                .filter(|c| *c == &vec!["/SILENT".to_string()])
                .count(),
            1
        );

        let exe_empty = build_silent_install_candidates("exe", &[]);
        assert_eq!(
            exe_empty[0],
            vec![
                "/VERYSILENT".to_string(),
                "/SUPPRESSMSGBOXES".to_string(),
                "/NORESTART".to_string(),
            ]
        );

        let msi_empty = build_silent_install_candidates("msi", &[]);
        assert_eq!(
            msi_empty[0],
            vec!["/qn".to_string(), "/norestart".to_string()]
        );

        let msi_with_exe_flag = build_silent_install_candidates("msi", &["/SILENT".to_string()]);
        assert_eq!(
            msi_with_exe_flag[0],
            vec!["/qn".to_string(), "/norestart".to_string()]
        );
    }

    #[test]
    fn test_normalize_msiexec_uninstall_args() {
        let (exe, args) =
            split_windows_command("MsiExec.exe /I{53B9335C-0849-4958-9E88-84E55F97929D}")
                .unwrap();
        assert!(is_msiexec_command(&exe));

        let silent_args = normalize_msiexec_uninstall_args(&args, true);
        assert_eq!(
            silent_args,
            vec![
                "/x".to_string(),
                "{53B9335C-0849-4958-9E88-84E55F97929D}".to_string(),
                "/qn".to_string(),
                "/norestart".to_string(),
            ]
        );

        let normal_args = normalize_msiexec_uninstall_args(&silent_args, false);
        assert_eq!(
            normal_args,
            vec![
                "/x".to_string(),
                "{53B9335C-0849-4958-9E88-84E55F97929D}".to_string(),
            ]
        );
    }

    #[test]
    fn test_sync_htkk_app_scheduler_version() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_sync_xml_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let auto_dir = base.join("AutoUpdate");
        fs::create_dir_all(&auto_dir).unwrap();
        let xml_path = auto_dir.join("AppSchedulerCf.xml");
        fs::write(&xml_path, "<Root><AppVersion>5.8.5</AppVersion></Root>").unwrap();

        let changed = sync_htkk_app_scheduler_version(&base, "5.8.6", None).unwrap();
        assert!(changed);
        assert_eq!(
            fs::read_to_string(&xml_path).unwrap(),
            "<Root><AppVersion>5.8.6</AppVersion></Root>"
        );
        assert!(!sync_htkk_app_scheduler_version(&base, "5.8.6", None).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_is_process_target_in_dirs() {
        let itax_dirs = vec![
            PathBuf::from(r"C:\Program Files (x86)\iTax Viewer"),
            PathBuf::from(r"C:\Program Files (x86)\iTaxViewer"),
        ];
        let htkk_dirs = vec![PathBuf::from(r"C:\Program Files (x86)\HTKK")];

        assert!(is_process_target_in_dirs(
            r"C:\Program Files (x86)\iTax Viewer\jre\bin\javaw.exe",
            &itax_dirs
        ));
        assert!(is_process_target_in_dirs(
            r"\\?\c:\program files (x86)\itaxviewer\iTaxViewer.exe",
            &itax_dirs
        ));
        assert!(is_process_target_in_dirs(
            r"C:\Program Files (x86)\HTKK\Project\HTKK.exe",
            &htkk_dirs
        ));

        assert!(!is_process_target_in_dirs(
            r"C:\Program Files\Java\jre1.8.0_401\bin\javaw.exe",
            &itax_dirs
        ));
        assert!(!is_process_target_in_dirs(
            r"C:\Program Files (x86)\iTax Viewer Extra\jre\bin\javaw.exe",
            &itax_dirs
        ));
        assert!(!is_process_target_in_dirs(
            r"C:\eToken\TokenManager\javaw.exe",
            &itax_dirs
        ));
        assert!(!is_process_target_in_dirs("", &itax_dirs));
    }

    #[test]
    fn test_verify_post_install_version() {
        let missing = InstalledToolInfo {
            installed: false,
            ..Default::default()
        };
        assert!(matches!(
            verify_post_install_version(&missing, "5.8.9", Some(0), "HTKK"),
            InstallOutcome::Unverified { .. }
        ));

        let unknown_ver = InstalledToolInfo {
            installed: true,
            version: None,
            ..Default::default()
        };
        assert!(matches!(
            verify_post_install_version(&unknown_ver, "5.8.9", Some(0), "HTKK"),
            InstallOutcome::Unverified { .. }
        ));

        let older_ver = InstalledToolInfo {
            installed: true,
            version: Some("5.8.7".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            verify_post_install_version(&older_ver, "5.8.9", Some(0), "HTKK"),
            InstallOutcome::Unverified { .. }
        ));

        let exact_ver = InstalledToolInfo {
            installed: true,
            version: Some("5.8.9".to_string()),
            ..Default::default()
        };
        assert_eq!(
            verify_post_install_version(&exact_ver, "5.8.9", Some(0), "HTKK"),
            InstallOutcome::Verified {
                installed_version: "5.8.9".to_string()
            }
        );

        let newer_ver = InstalledToolInfo {
            installed: true,
            version: Some("5.9.0".to_string()),
            ..Default::default()
        };
        assert_eq!(
            verify_post_install_version(&newer_ver, "5.8.9", Some(0), "HTKK"),
            InstallOutcome::Verified {
                installed_version: "5.9.0".to_string()
            }
        );
    }

    #[test]
    fn test_finalize_restores_session_backup_on_failure_and_cancel() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_finalize_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bak_dir = base.join("HTKK_Backup").join("DataFiles_20261229_081500");
        let target_dir = base.join("HTKK_New").join("DataFiles");

        fs::create_dir_all(bak_dir.join("0100999888")).unwrap();
        fs::write(bak_dir.join("0100999888").join("tokhai.xml"), b"<xml>safe</xml>").unwrap();

        let post_missing = InstalledToolInfo::default();

        // Nhánh lỗi run_installer -> vẫn khôi phục DataFiles và ghi rõ đường dẫn backup
        let err_res = finalize_after_installer(
            ToolKind::Htkk,
            "5.8.9",
            InstallerRunResult::Failed {
                last_code: Some(1603),
                detail: "MSI error 1603".to_string(),
            },
            Some(&bak_dir),
            &post_missing,
            None,
            |_| target_dir.clone(),
        );
        match err_res {
            Err(ToolOpError::Failed(msg)) => {
                assert!(msg.contains(&bak_dir.display().to_string()));
                assert!(target_dir.join("0100999888").join("tokhai.xml").is_file());
            }
            other => panic!("Expected Failed with backup restore, got {other:?}"),
        }

        // Xóa target_dir rồi thử nhánh UserCancelled (1602) -> vẫn khôi phục lại DataFiles và ghi rõ đường dẫn backup
        let _ = fs::remove_dir_all(&target_dir);
        let cancel_res = finalize_after_installer(
            ToolKind::Htkk,
            "5.8.9",
            InstallerRunResult::UserCancelled(1602),
            Some(&bak_dir),
            &post_missing,
            None,
            |_| target_dir.clone(),
        );
        match cancel_res {
            Err(ToolOpError::UserCancelled {
                message,
                backup_dir,
            }) => {
                assert_eq!(backup_dir, Some(bak_dir.clone()));
                assert!(message.contains(&bak_dir.display().to_string()));
                assert!(target_dir.join("0100999888").join("tokhai.xml").is_file());
            }
            other => panic!("Expected UserCancelled with backup restore, got {other:?}"),
        }

        // Nhánh RebootRequired (3010) -> trả về RebootRequired không báo lỗi
        let reboot_res = finalize_after_installer(
            ToolKind::Htkk,
            "5.8.9",
            InstallerRunResult::RebootRequired(3010),
            Some(&bak_dir),
            &post_missing,
            None,
            |_| target_dir.clone(),
        );
        assert!(matches!(
            reboot_res,
            Ok(InstallOutcome::RebootRequired { exit_code: 3010, .. })
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
