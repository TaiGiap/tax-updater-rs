use crate::models::{
    compare_versions, AppManifest, GdtToolInfo, InstalledToolInfo, LogLevel, Manifest, ToolKind,
    ToolManifest, WorkerEvent, GDT_HELP_URL,
};
use crate::registry::{
    decode_xml_bytes, detect_installed_tool, fallback_paths,
    find_htkk_datafiles_dir_with_checked, resolve_htkk_target_datafiles_dir,
};
use chrono::Local;
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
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

pub fn is_likely_html_payload(chunk: &[u8]) -> bool {
    let preview_len = chunk.len().min(512);
    let text = String::from_utf8_lossy(&chunk[..preview_len]);
    let trimmed = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let lower = trimmed.to_lowercase();
    lower.starts_with("<!doctype") || lower.starts_with("<html")
}

pub const MIN_INSTALLER_SIZE_BYTES: u64 = 1 * 1024 * 1024;

pub fn is_valid_real_sha256(s: &str) -> bool {
    let trimmed = s.trim();
    is_valid_sha256_hex(trimmed) && !trimmed.chars().all(|c| c == '0')
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_basic_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_html_attr(tag_attrs: &str, attr_name: &str) -> Option<String> {
    let lower = tag_attrs.to_lowercase();
    let bytes = lower.as_bytes();
    let name_bytes = attr_name.as_bytes();
    let mut pos = 0;

    while pos + name_bytes.len() <= bytes.len() {
        let Some(rel) = lower[pos..].find(attr_name) else {
            break;
        };
        let start = pos + rel;
        let before_ok = start == 0
            || bytes[start - 1].is_ascii_whitespace()
            || bytes[start - 1] == b'/'
            || bytes[start - 1] == b'"'
            || bytes[start - 1] == b'\'';
        let mut cursor = start + name_bytes.len();
        if before_ok {
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'=' {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() {
                    let quote = bytes[cursor];
                    if quote == b'"' || quote == b'\'' {
                        cursor += 1;
                        if let Some(end_rel) = tag_attrs[cursor..].find(quote as char) {
                            return Some(decode_basic_html_entities(
                                &tag_attrs[cursor..cursor + end_rel],
                            ));
                        }
                        return None;
                    } else {
                        let end = tag_attrs[cursor..]
                            .find(|c: char| c.is_ascii_whitespace() || c == '>')
                            .map(|e| cursor + e)
                            .unwrap_or(tag_attrs.len());
                        return Some(decode_basic_html_entities(&tag_attrs[cursor..end]));
                    }
                }
            }
        }
        pos = start + name_bytes.len();
    }
    None
}

fn has_css_class(tag_attrs: &str, class_name: &str) -> bool {
    extract_html_attr(tag_attrs, "class")
        .map(|cls| cls.split_ascii_whitespace().any(|c| c.eq_ignore_ascii_case(class_name)))
        .unwrap_or(false)
}

fn extract_link_text_div(inner_html: &str) -> Option<String> {
    let lower = inner_html.to_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<div") {
        let tag_start = pos + rel;
        let Some(gt_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let attrs_start = tag_start + 4;
        let attrs_end = tag_start + gt_rel;
        let attrs = &inner_html[attrs_start..attrs_end];
        if has_css_class(attrs, "link-text") {
            let content_start = attrs_end + 1;
            if let Some(close_rel) = lower[content_start..].find("</div>") {
                let raw = &inner_html[content_start..content_start + close_rel];
                let cleaned = collapse_whitespace(&decode_basic_html_entities(&strip_html_tags(raw)));
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
        pos = attrs_end + 1;
    }
    None
}

/// Phân tích HTML trang Cổng Dịch vụ công Thuế (GDT) để lấy chính xác link Fshare của
/// `Phần mềm HTKK` và `iTaxViewer` (từ `<a class="link-item">` có `<div class="link-text">`).
/// Loại bỏ tuyệt đối `HTKK_DLL`, `iTaxViewer_DLL`, `CT SigningHub`, `eSigner` và các mục khác.
pub fn parse_gdt_portal_links(html: &str) -> Vec<(ToolKind, String)> {
    let lower = html.to_lowercase();
    let mut pos = 0;
    let mut htkk_url: Option<String> = None;
    let mut itax_url: Option<String> = None;

    while let Some(rel) = lower[pos..].find("<a") {
        let tag_start = pos + rel;
        let after_a = lower.as_bytes().get(tag_start + 2).copied();
        if !matches!(after_a, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>')) {
            pos = tag_start + 2;
            continue;
        }
        let Some(gt_rel) = lower[tag_start..].find('>') else {
            break;
        };
        let attrs_end = tag_start + gt_rel;
        let attrs = &html[tag_start + 2..attrs_end];
        let body_start = attrs_end + 1;
        let Some(close_rel) = lower[body_start..].find("</a>") else {
            break;
        };
        let body_end = body_start + close_rel;
        let inner = &html[body_start..body_end];
        pos = body_end + 4;

        if !has_css_class(attrs, "link-item") {
            continue;
        }
        let Some(href) = extract_html_attr(attrs, "href") else {
            continue;
        };
        let href = href.trim().to_string();
        if !href.to_lowercase().contains("fshare.vn") {
            continue;
        }

        let Some(title) = extract_link_text_div(inner) else {
            continue;
        };
        let title_lower = title.to_lowercase();
        if title_lower.contains("dll") {
            continue;
        }

        if htkk_url.is_none() && title_lower == "phần mềm htkk" {
            htkk_url = Some(href);
        } else if itax_url.is_none() && title_lower == "itaxviewer" {
            itax_url = Some(href);
        }
    }

    let mut out = Vec::new();
    if let Some(u) = htkk_url {
        out.push((ToolKind::Htkk, u));
    }
    if let Some(u) = itax_url {
        out.push((ToolKind::ITaxViewer, u));
    }
    out
}

/// Tách số phiên bản đầu tiên khớp mẫu `\d+\.\d+(?:\.\d+)+` (ví dụ `5.8.9`, `2.9.6`, `1.2.3.4`).
pub fn extract_version_from_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    while i < n {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut segments = 0usize;
        let mut valid_end = start;

        loop {
            let seg_start = i;
            while i < n && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == seg_start {
                break;
            }
            segments += 1;
            valid_end = i;

            if i + 1 < n && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                i += 1;
            } else {
                break;
            }
        }

        if segments >= 3 {
            return Some(text[start..valid_end].to_string());
        }
        i = valid_end.max(start + 1);
    }

    None
}

/// Tách tên tệp từ header `Content-Disposition` (ưu tiên `filename*=UTF-8''...`, sau đó `filename="..."`).
pub fn extract_filename_from_content_disposition(cd: &str) -> Option<String> {
    let lower = cd.to_lowercase();
    let raw_name = if let Some(idx) = lower.find("filename*=utf-8''") {
        let start = idx + "filename*=utf-8''".len();
        let end = cd[start..]
            .find([';', '\r', '\n'])
            .map(|r| start + r)
            .unwrap_or(cd.len());
        percent_decode(cd[start..end].trim().trim_matches('"'))
    } else if let Some(idx) = lower.find("filename=") {
        let start = idx + "filename=".len();
        let rest = cd[start..].trim_start();
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"').unwrap_or(quoted.len());
            percent_decode(&quoted[..end])
        } else {
            let end = rest.find([';', '\r', '\n']).unwrap_or(rest.len());
            percent_decode(rest[..end].trim())
        }
    } else {
        return None;
    };

    let basename = raw_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&raw_name)
        .trim();
    if basename.is_empty() {
        None
    } else {
        Some(basename.to_string())
    }
}

/// Tách tên tệp từ `Content-Disposition` hoặc đường dẫn URL cuối cùng sau redirect.
pub fn extract_filename_from_cd_or_url(
    content_disposition: Option<&str>,
    final_url: &str,
) -> Option<String> {
    if let Some(cd) = content_disposition {
        if let Some(name) = extract_filename_from_content_disposition(cd) {
            return Some(name);
        }
    }

    let without_frag = final_url.split('#').next().unwrap_or(final_url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let last_seg = without_query.rsplit('/').next()?;
    let decoded = percent_decode(last_seg).trim().to_string();
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

fn infer_package_type(filename: &str, content_type: Option<&str>) -> Option<String> {
    let lower_name = filename.to_lowercase();
    if lower_name.ends_with(".rar") {
        return Some("rar".to_string());
    }
    if lower_name.ends_with(".zip") {
        return Some("zip".to_string());
    }
    if let Some(ct) = content_type {
        let ct_lower = ct.to_lowercase();
        if ct_lower.contains("rar") {
            return Some("rar".to_string());
        }
        if ct_lower.contains("zip") {
            return Some("zip".to_string());
        }
    }
    None
}

fn is_html_content_type(content_type: Option<&str>) -> bool {
    content_type
        .map(|ct| {
            let l = ct.to_lowercase();
            l.contains("text/html") || l.contains("application/xhtml")
        })
        .unwrap_or(false)
}

fn probe_fshare_metadata(
    client: &Client,
    kind: ToolKind,
    fshare_url: &str,
    tx: &Sender<WorkerEvent>,
) -> Result<GdtToolInfo, String> {
    let name = kind.display_name();

    // Ưu tiên HEAD; nếu HEAD lỗi/không đủ metadata thì mở GET chỉ đọc headers rồi drop ngay (không tải body).
    let head_info: Option<(String, String, Option<String>)> = (|| {
        let resp = client.head(fshare_url).send().ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if is_html_content_type(ct.as_deref()) {
            return None;
        }
        let cd = resp
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let final_url = resp.url().as_str().to_string();
        let fname = extract_filename_from_cd_or_url(cd.as_deref(), &final_url)?;
        let ver = extract_version_from_text(&fname)?;
        Some((fname, ver, ct))
    })();

    let (filename, version, content_type) = if let Some(found) = head_info {
        found
    } else {
        send_log(
            tx,
            LogLevel::Info,
            format!("[Cổng Thuế] {name}: HEAD chưa đủ thông tin, đang đọc header bằng GET (không tải nội dung)..."),
        );
        let resp = client
            .get(fshare_url)
            .send()
            .map_err(|e| format!("{name}: Lỗi kết nối khi kiểm tra link Fshare ({fshare_url}): {e}"))?;
        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let cd = resp
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let final_url = resp.url().as_str().to_string();
        // Đóng luồng ngay lập tức, tuyệt đối không tải body
        drop(resp);

        if !status.is_success() {
            return Err(format!(
                "{name}: Link Fshare trả về HTTP {status} ({fshare_url})."
            ));
        }
        if is_html_content_type(ct.as_deref()) {
            return Err(format!(
                "{name}: Link Fshare ({fshare_url}) trả về trang HTML thay vì tệp cài đặt trực tiếp."
            ));
        }
        let fname = extract_filename_from_cd_or_url(cd.as_deref(), &final_url).ok_or_else(|| {
            format!("{name}: Không đọc được tên tệp từ header/URL cuối của Fshare.")
        })?;
        let ver = extract_version_from_text(&fname).ok_or_else(|| {
            format!("{name}: Không tách được số phiên bản từ tên tệp '{fname}'.")
        })?;
        (fname, ver, ct)
    };

    let package_type = infer_package_type(&filename, content_type.as_deref())
        .unwrap_or_else(|| "rar".to_string());

    Ok(GdtToolInfo {
        kind,
        version,
        download_url: fshare_url.to_string(),
        package_type,
        filename,
    })
}

/// Kiểm tra trực tiếp phiên bản và link tải mới nhất của HTKK & iTaxViewer từ Cổng Dịch vụ công Thuế.
pub fn check_gdt_portal(tx: &Sender<WorkerEvent>) -> Result<Vec<GdtToolInfo>, String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("[Cổng Thuế] Đang kết nối tới {GDT_HELP_URL}..."),
    );

    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("TaxUpdater/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Không thể khởi tạo HTTP client: {e}"))?;

    let resp = client
        .get(GDT_HELP_URL)
        .send()
        .map_err(|e| format!("Không thể kết nối tới Cổng Dịch vụ công Thuế: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Cổng Dịch vụ công Thuế trả về mã lỗi HTTP {}.",
            resp.status()
        ));
    }

    let html = resp
        .text()
        .map_err(|e| format!("Không thể đọc HTML từ Cổng Dịch vụ công Thuế: {e}"))?;

    let links = parse_gdt_portal_links(&html);
    if links.is_empty() {
        return Err(
            "Không tìm thấy liên kết 'Phần mềm HTKK' hoặc 'iTaxViewer' trên trang Cổng Dịch vụ công Thuế (có thể trang đã đổi cấu trúc HTML)."
                .to_string(),
        );
    }

    let mut results = Vec::new();
    let mut warnings = Vec::new();

    for (kind, url) in links {
        let name = kind.display_name();
        send_log(
            tx,
            LogLevel::Info,
            format!("[Cổng Thuế] Phát hiện link {name}: {url}. Đang đọc tên tệp & phiên bản..."),
        );
        match probe_fshare_metadata(&client, kind, &url, tx) {
            Ok(info) => {
                send_log(
                    tx,
                    LogLevel::Success,
                    format!(
                        "[Cổng Thuế] {name}: v{} ({}, tệp: {})",
                        info.version,
                        info.package_type.to_uppercase(),
                        info.filename
                    ),
                );
                results.push(info);
            }
            Err(e) => {
                send_log(tx, LogLevel::Warning, format!("[Cổng Thuế] {e}"));
                warnings.push(e);
            }
        }
    }

    if results.is_empty() {
        return Err(warnings.join(" | "));
    }

    Ok(results)
}

fn format_html_download_error(url: &str, detail: &str) -> String {
    if url.to_lowercase().contains("fshare.vn") {
        format!(
            "URL Fshare ({url}) trả về trang web HTML thay vì file cài đặt trực tiếp ({detail}). Vui lòng thay bằng link tải trực tiếp (direct link) trong manifest.json."
        )
    } else {
        format!(
            "Máy chủ trả về trang HTML thay vì file cài đặt ({detail}) cho URL: {url}. Vui lòng kiểm tra lại link tải trực tiếp."
        )
    }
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

    if let Some(ct) = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        let ct_lower = ct.to_lowercase();
        if ct_lower.contains("text/html") || ct_lower.contains("application/xhtml") {
            let msg = format_html_download_error(url, &format!("Content-Type: {ct}"));
            send_log(tx, LogLevel::Error, &msg);
            return Err(msg);
        }
    }

    let total = resp.content_length();
    let mut file =
        File::create(dest_path).map_err(|e| format!("Không thể tạo file {}: {e}", dest_path.display()))?;

    let mut buffer = [0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    let mut first_chunk = true;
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
        if first_chunk {
            first_chunk = false;
            if is_likely_html_payload(&buffer[..n]) {
                drop(file);
                let _ = fs::remove_file(dest_path);
                let msg = format_html_download_error(url, "nội dung bắt đầu bằng thẻ HTML");
                send_log(tx, LogLevel::Error, &msg);
                return Err(msg);
            }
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

/// Tính mã băm SHA-256 dạng chuỗi hex chữ thường cho tệp.
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Không thể mở file để tính SHA-256: {e}"))?;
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
    Ok(hex::encode(hasher.finalize()))
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

/// Bắt buộc xác minh SHA-256 của bộ cài; nếu thiếu/sai định dạng/không khớp sẽ xóa file tạm và trả về lỗi.
pub fn verify_sha256_required(path: &Path, expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_lowercase();
    if !is_valid_sha256_hex(&expected) {
        let _ = fs::remove_file(path);
        return Err(
            "Lỗi bảo mật: Mã SHA-256 của bộ cài bị thiếu hoặc không đúng định dạng 64 ký tự hex trong manifest."
                .to_string(),
        );
    }

    let actual = compute_file_sha256(path)?;
    if actual != expected {
        let _ = fs::remove_file(path);
        return Err(format!(
            "Lỗi bảo mật: Mã SHA-256 của bộ cài không khớp! Mong đợi: {expected}, thực tế: {actual}"
        ));
    }
    Ok(())
}

pub fn verify_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_lowercase();
    if expected.is_empty() {
        return Ok(());
    }
    if !is_valid_sha256_hex(&expected) {
        let _ = fs::remove_file(path);
        return Err("Lỗi bảo mật: Mã SHA-256 trong manifest không đúng định dạng 64 ký tự hex.".to_string());
    }

    let actual = compute_file_sha256(path)?;
    if actual != expected {
        let _ = fs::remove_file(path);
        return Err(format!(
            "SHA-256 không khớp! Mong đợi: {expected}, thực tế: {actual}"
        ));
    }
    Ok(())
}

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
    // Chặn ký tự ổ đĩa Windows dạng `C:...`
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
            send_log(tx, LogLevel::Info, format!("Thử giải nén RAR bằng 7-Zip: {sz}"));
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
            send_log(tx, LogLevel::Info, format!("Thử giải nén RAR bằng UnRAR: {ur}"));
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

fn extract_rar(rar_path: &Path, extract_dir: &Path, tx: &Sender<WorkerEvent>) -> Result<(), String> {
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
        let mut reader = rar_rs::ArchiveReader::open(rar_path)
            .map_err(|e| format!("Không thể mở file RAR: {e}"))?;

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
            // Nếu là lỗi Path Traversal thì dừng ngay, không chạy công cụ ngoài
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

fn find_installer(dir: &Path, keyword: Option<&str>, tool_hint: Option<&str>) -> Option<PathBuf> {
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
            if ext_str == "msi" { 0 } else { 1 }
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

    candidates.sort_by(|a, b| {
        (a.0, a.1, a.2, a.3, a.4, &a.5).cmp(&(b.0, b.1, b.2, b.3, b.4, &b.5))
    });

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
        // Luôn ưu tiên chuẩn msiexec `/qn /norestart` trước; bỏ qua các cờ dành riêng cho exe như `/SILENT`, `/VERYSILENT`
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
) -> Result<Option<i32>, String> {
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

        let code = invoke_installer_once(installer_path, &ext, args)?;
        last_code = code;

        if code == Some(0) {
            send_log(
                tx,
                LogLevel::Info,
                "Tiến trình cài đặt im lặng đã kết thúc (mã thoát: 0). Đang quét lại để xác minh phiên bản...",
            );
            return Ok(code);
        }

        if is_tool_at_least_version(kind, target_version) {
            send_log(
                tx,
                LogLevel::Warning,
                format!(
                    "Trình cài đặt kết thúc với mã {code:?}, nhưng quét lại thấy {} đạt phiên bản mục tiêu v{target_version}.",
                    kind.display_name()
                ),
            );
            return Ok(code);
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

    // Dự phòng an toàn: chạy bộ cài ở chế độ giao diện bình thường (không cờ im lặng)
    send_log(
        tx,
        LogLevel::Warning,
        format!(
            "Cài đặt im lặng chưa hoàn tất (mã cuối: {last_code:?}). Chuyển sang chạy trình cài đặt ở chế độ bình thường (có giao diện)..."
        ),
    );

    let fallback_code = invoke_installer_once(installer_path, &ext, &[])?;
    if fallback_code == Some(0) || is_tool_at_least_version(kind, target_version) {
        send_log(
            tx,
            LogLevel::Info,
            format!(
                "Tiến trình cài đặt chế độ bình thường đã kết thúc (mã thoát: {fallback_code:?}). Đang quét lại để xác minh phiên bản..."
            ),
        );
        Ok(fallback_code)
    } else {
        Err(format!(
            "Trình cài đặt kết thúc với mã lỗi: {fallback_code:?} và chưa phát hiện {} v{target_version} trên máy.",
            kind.display_name()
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileRecord {
    pub relative_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOpError {
    MissingHtkkDataFiles { checked_paths: String },
    Failed(String),
}

impl std::fmt::Display for ToolOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolOpError::MissingHtkkDataFiles { checked_paths } => write!(
                f,
                "Phát hiện HTKK đang cài đặt nhưng không tìm thấy thư mục DataFiles (đã kiểm tra: {checked_paths})."
            ),
            ToolOpError::Failed(msg) => write!(f, "{msg}"),
        }
    }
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

    // Đối chiếu từng tệp sau khi sao lưu (đường dẫn tương đối, kích thước và SHA-256)
    for rec in &src_records {
        let dst_file = backup_dir.join(&rec.relative_path);
        if !dst_file.is_file() {
            return Err(format!(
                "CHỐT CHẶN AN TOÀN: Thiếu tệp trong bản sao lưu DataFiles: {}. Dừng thao tác để bảo vệ dữ liệu HTKK.",
                rec.relative_path.display()
            ));
        }
        let dst_size = fs::metadata(&dst_file)
            .map_err(|e| format!("Lỗi đọc thông tin tệp sao lưu {}: {e}", dst_file.display()))?
            .len();
        let dst_hash = compute_file_sha256(&dst_file)?;
        if dst_size != rec.size_bytes || dst_hash != rec.sha256 {
            return Err(format!(
                "CHỐT CHẶN AN TOÀN: Tệp sao lưu {} bị sai lệch kích thước/SHA-256! Gốc: {} bytes ({}), Sao lưu: {} bytes ({}). Dừng thao tác.",
                rec.relative_path.display(),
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

fn handle_missing_htkk_datafiles(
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

fn backup_htkk_datafiles_checked(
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
/// Đảm bảo biên thư mục chính xác (vd `C:\iTax Viewer\` không khớp nhầm `C:\iTax Viewer Extra\`).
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

/// Chỉ đóng các tiến trình có tệp thực thi nằm BÊN TRONG thư mục cài đặt HTKK / iTaxViewer
/// (sử dụng Win32 API `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW` + `TerminateProcess`,
/// tương thích Windows 7 SP1 32/64-bit và Windows 10/11). Tuyệt đối KHÔNG `taskkill /IM javaw.exe` toàn cục.
fn close_tool_processes_for_info(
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
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
            let exe_name_lower = exe_name.to_lowercase();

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
                    let queried =
                        unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) };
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
                                        format!(
                                            "Không thể dừng tiến trình PID {pid}: {full_path}"
                                        ),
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
        } else if !silent
            && (lower.starts_with("/q") || lower == "/passive" || lower == "/norestart")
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

    close_tool_processes_for_info(kind, info, tx);

    let code = execute_uninstall_step(silent_cmd, silent, manifest_silent_args, tx, name)?;
    if code == Some(0) {
        send_log(tx, LogLevel::Success, format!("Đã gỡ cài đặt {name} (mã thoát: 0)."));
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

    if silent {
        send_log(
            tx,
            LogLevel::Warning,
            format!(
                "Gỡ cài đặt im lặng {name} kết thúc với mã thoát {code:?} và phần mềm vẫn còn trên máy. Đang chạy lại trình gỡ ở chế độ bình thường..."
            ),
        );

        let normal_cmd = info
            .uninstall_string
            .as_deref()
            .unwrap_or(silent_cmd);
        let code2 = execute_uninstall_step(normal_cmd, false, &[], tx, name)?;
        let after2 = detect_installed_tool(kind);

        if code2 == Some(0) {
            send_log(
                tx,
                LogLevel::Success,
                format!("Đã gỡ cài đặt {name} ở chế độ bình thường (mã thoát: 0)."),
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
        "Gỡ cài đặt {name} thất bại (mã thoát: {code:?}) và phần mềm vẫn chưa được gỡ khỏi hệ thống."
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

    let bytes = fs::read(&xml_path)
        .map_err(|e| format!("Không thể đọc {}: {e}", xml_path.display()))?;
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

/// Kết quả xác minh phiên bản sau khi chạy bộ cài.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    Verified { installed_version: String },
    Unverified { message: String },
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

/// Hàm cài đặt thống nhất duy nhất dùng chung cho cả `manifest.json` và Cổng Dịch vụ công Thuế.
/// Đảm bảo tải -> kiểm tra SHA-256 (hoặc > 1 MB + magic bytes) -> giải nén thử 100% -> tìm bộ cài
/// HOÀN TẤT TRƯỚC KHI sao lưu DataFiles -> dừng tiến trình theo đường dẫn -> gỡ bản cũ -> cài bản mới
/// -> khôi phục từ đúng `session_backup_dir` -> xác minh phiên bản sau cài đặt.
pub fn execute_install_tool(
    req: &InstallRequest,
    allow_skip_backup: bool,
    tx: &Sender<WorkerEvent>,
) -> Result<InstallOutcome, ToolOpError> {
    let kind = req.kind;
    let name = kind.display_name();

    if req.expected_sha256.is_some() {
        send_log(
            tx,
            LogLevel::Info,
            format!("=== Bắt đầu cài đặt / cập nhật {name} v{} (xác minh SHA-256 từ manifest.json) ===", req.version),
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

    let work_dir = temp_work_dir().map_err(ToolOpError::Failed)?;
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

    // Bước 2: Kiểm tra toàn vẹn theo chế độ (SHA-256 bắt buộc hoặc kiểm tra dung lượng > 1 MB)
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

    // Bước 3: Kiểm tra magic bytes & giải nén thử 100% vào thư mục tạm TRƯỚC KHI đụng tới bản đang cài / DataFiles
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
            let _ = fs::remove_dir_all(&extract_dir);
            let _ = fs::remove_file(&downloaded_path);
            return Err(ToolOpError::Failed(format!(
                "Giải nén thử thất bại ({e}). Chưa gỡ bản cũ và chưa thay đổi DataFiles."
            )));
        }

        let found = find_installer(
            &extract_dir,
            req.installer_keyword.as_deref(),
            Some(name),
        )
        .ok_or_else(|| {
            let _ = fs::remove_dir_all(&extract_dir);
            let _ = fs::remove_file(&downloaded_path);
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
        let _ = fs::remove_file(&downloaded_path);
        return Err(ToolOpError::Failed(format!(
            "Lỗi an toàn: Tệp tải về cho {name} không có chữ ký định dạng ZIP / RAR4 / RAR5 hợp lệ. Chưa gỡ bản cũ và chưa thay đổi DataFiles."
        )));
    } else {
        downloaded_path
    };

    // Bước 4: CHỈ SAU KHI gói cài đặt đã sẵn sàng & giải nén hợp lệ mới kiểm tra/sao lưu DataFiles
    let old_info = detect_installed_tool(kind);
    let session_backup_dir: Option<PathBuf> = if kind == ToolKind::Htkk {
        backup_htkk_datafiles_checked(&old_info, allow_skip_backup, tx)?
    } else {
        None
    };

    // Bước 5: Dừng tiến trình theo đúng đường dẫn cài đặt & gỡ bản cũ (nếu có)
    if old_info.installed
        && (old_info.quiet_uninstall_string.is_some() || old_info.uninstall_string.is_some())
    {
        let _ = tx.send(WorkerEvent::Progress {
            downloaded: 1,
            total: Some(1),
            stage: format!("Đang gỡ {name} phiên bản cũ..."),
        });
        run_uninstall_command(kind, &old_info, true, &req.uninstall_silent_args, tx)
            .map_err(ToolOpError::Failed)?;
    } else {
        close_tool_processes_for_info(kind, &old_info, tx);
    }

    // Bước 6: Cài đặt bản mới
    let _ = tx.send(WorkerEvent::Progress {
        downloaded: 1,
        total: Some(1),
        stage: format!("Đang cài đặt {name} v{}...", req.version),
    });
    let exit_code = run_installer(kind, &req.version, &installer_path, &req.silent_args, tx)
        .map_err(ToolOpError::Failed)?;

    // Bước 7: Khôi phục DataFiles CHỈ từ session_backup_dir của chính phiên này (tuyệt đối không đọc backup cũ)
    let post_info = detect_installed_tool(kind);
    if kind == ToolKind::Htkk {
        if session_backup_dir.is_some() {
            let target_dir = resolve_htkk_target_datafiles_dir(Some(&post_info));
            restore_htkk_session_backup(session_backup_dir.as_deref(), &target_dir, Some(tx))
                .map_err(ToolOpError::Failed)?;
        } else {
            let _ = restore_htkk_session_backup(None, Path::new(""), Some(tx));
        }
    }

    // Bước 8: Xác minh trung thực phiên bản thực tế sau khi cài
    let outcome = verify_post_install_version(&post_info, &req.version, exit_code, name);

    if kind == ToolKind::Htkk {
        if let InstallOutcome::Verified {
            ref installed_version,
        } = outcome
        {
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
                if let Err(e) = sync_htkk_app_scheduler_version(&dir, installed_version, Some(tx))
                {
                    send_log(tx, LogLevel::Warning, e);
                }
            }
        }
    }

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);
    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    Ok(outcome)
}

pub fn install_or_update_tool_with_options(
    kind: ToolKind,
    tool: &ToolManifest,
    allow_skip_backup: bool,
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
    execute_install_tool(&req, allow_skip_backup, tx)
}

#[allow(dead_code)]
pub fn install_or_update_tool(
    kind: ToolKind,
    tool: &ToolManifest,
    tx: &Sender<WorkerEvent>,
) -> Result<InstallOutcome, String> {
    install_or_update_tool_with_options(kind, tool, false, tx).map_err(|e| e.to_string())
}

pub fn install_direct_from_gdt_with_options(
    gdt: &GdtToolInfo,
    allow_skip_backup: bool,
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
    execute_install_tool(&req, allow_skip_backup, tx)
}

pub fn uninstall_tool_with_options(
    kind: ToolKind,
    info: &InstalledToolInfo,
    allow_skip_backup: bool,
    tx: &Sender<WorkerEvent>,
) -> Result<(), ToolOpError> {
    if kind == ToolKind::Htkk {
        // CHỐT CHẶN AN TOÀN: Backup & đối chiếu trước khi gỡ HTKK
        let _ = backup_htkk_datafiles_checked(info, allow_skip_backup, tx)?;
    }

    run_uninstall_command(kind, info, true, &[], tx).map_err(ToolOpError::Failed)?;

    let htkk = detect_installed_tool(ToolKind::Htkk);
    let itaxviewer = detect_installed_tool(ToolKind::ITaxViewer);
    let _ = tx.send(WorkerEvent::InstalledRefreshed { htkk, itaxviewer });

    Ok(())
}

#[allow(dead_code)]
pub fn uninstall_tool(
    kind: ToolKind,
    info: &InstalledToolInfo,
    tx: &Sender<WorkerEvent>,
) -> Result<(), String> {
    uninstall_tool_with_options(kind, info, false, tx).map_err(|e| e.to_string())
}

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

pub fn perform_self_update(app: &AppManifest, tx: &Sender<WorkerEvent>) -> Result<(), String> {
    send_log(
        tx,
        LogLevel::Info,
        format!("=== Bắt đầu tự cập nhật ứng dụng lên v{} ===", app.version),
    );

    let work_dir = temp_work_dir()?;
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

    if !app.sha256.trim().is_empty() {
        send_log(tx, LogLevel::Info, "Đang kiểm tra mã băm SHA-256...");
        verify_sha256(&downloaded_path, &app.sha256)?;
        send_log(tx, LogLevel::Success, "SHA-256 hợp lệ.");
    }

    let is_zip_payload = is_zip_url
        || detect_archive_format(&downloaded_path)? == Some(ArchiveFormat::Zip);

    let new_exe = if is_zip_payload {
        send_log(
            tx,
            LogLevel::Info,
            "Phát hiện gói tự cập nhật dạng ZIP, đang giải nén lấy tax_updater.exe...",
        );
        let extract_dir = work_dir.join("self_update_extracted");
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

        // Nếu có thêm setup.exe ở thư mục gốc, ưu tiên depth nhỏ nhất (gốc)
        let root_exe = base.join("setup.exe");
        fs::write(&root_exe, b"root").unwrap();
        let chosen_root = find_installer(&base, Some("setup"), Some("HTKK"));
        assert_eq!(chosen_root, Some(root_exe));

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
        let exe_with_manifest =
            build_silent_install_candidates("exe", &["/SILENT".to_string()]);
        assert_eq!(exe_with_manifest[0], vec!["/SILENT".to_string()]);
        assert!(exe_with_manifest.contains(&vec![
            "/VERYSILENT".to_string(),
            "/SUPPRESSMSGBOXES".to_string(),
            "/NORESTART".to_string(),
        ]));
        assert!(exe_with_manifest.contains(&vec!["/S".to_string()]));
        // Không bị trùng lặp /SILENT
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
        assert_eq!(msi_empty[0], vec!["/qn".to_string(), "/norestart".to_string()]);

        // Với .msi, cờ /SILENT của exe không được truyền vào msiexec
        let msi_with_exe_flag = build_silent_install_candidates("msi", &["/SILENT".to_string()]);
        assert_eq!(
            msi_with_exe_flag[0],
            vec!["/qn".to_string(), "/norestart".to_string()]
        );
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
        let updated = fs::read_to_string(&xml_path).unwrap();
        assert_eq!(updated, "<Root><AppVersion>5.8.6</AppVersion></Root>");

        let changed_again = sync_htkk_app_scheduler_version(&base, "5.8.6", None).unwrap();
        assert!(!changed_again);

        let _ = fs::remove_dir_all(&base);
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
    fn test_is_likely_html_payload() {
        assert!(is_likely_html_payload(b"<!DOCTYPE html><html>...</html>"));
        assert!(is_likely_html_payload(b"  \r\n<html><head></head></html>"));
        assert!(!is_likely_html_payload(b"PK\x03\x04\x14\x00\x00\x00"));
        assert!(!is_likely_html_payload(b"MZ\x90\x00\x03\x00\x00\x00"));
    }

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
        writer.add_bytes("HTKK/HTKK.msi", b"dummy-msi-payload", opts).unwrap();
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

    #[test]
    fn test_verify_sha256_required() {
        let base = std::env::temp_dir().join(format!(
            "tax_updater_sha_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let file_path = base.join("installer.exe");
        fs::write(&file_path, b"hello-tax-updater").unwrap();
        let actual = compute_file_sha256(&file_path).unwrap();

        // Khớp (không phân biệt hoa/thường + khoảng trắng)
        verify_sha256_required(&file_path, &format!("  {}  ", actual.to_uppercase())).unwrap();
        assert!(file_path.is_file());

        // Lệch mã băm -> xóa file tạm & báo lỗi
        let wrong = "0".repeat(64);
        assert!(verify_sha256_required(&file_path, &wrong).is_err());
        assert!(!file_path.exists());

        // Mã băm rỗng / sai định dạng -> xóa file tạm & báo lỗi
        fs::write(&file_path, b"hello-tax-updater").unwrap();
        assert!(verify_sha256_required(&file_path, "").is_err());
        assert!(!file_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_missing_datafiles_guard_policy() {
        // Chưa cài HTKK -> cho phép cài mới
        assert_eq!(
            handle_missing_htkk_datafiles(false, false, "C:\\HTKK\\DataFiles", None),
            Ok(None)
        );

        // Đã cài HTKK nhưng thiếu DataFiles & chưa xác nhận -> chặn
        assert_eq!(
            handle_missing_htkk_datafiles(true, false, "C:\\HTKK\\DataFiles", None),
            Err(ToolOpError::MissingHtkkDataFiles {
                checked_paths: "C:\\HTKK\\DataFiles".to_string()
            })
        );

        // Đã cài HTKK, thiếu DataFiles nhưng đã xác nhận bỏ qua -> cho phép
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

        // Giả lập thư mục đích sau khi cài lại: mất tokhai1.xml, tokhai2.xml bị sửa hỏng, nhưng có thêm new_config.ini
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
        // Tệp cấu hình mới hợp lệ vẫn được giữ nguyên
        assert_eq!(fs::read(target.join("new_config.ini")).unwrap(), b"keep-me=1");

        // Chạy restore lần nữa khi mọi tệp đã khớp SHA-256 -> trả về false (không cần chép bù)
        assert!(!restore_datafiles_from_backup(&backup_dir, &target, None).unwrap());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_extract_self_update_exe_from_zip() {
        use std::io::Write;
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
    fn test_parse_gdt_portal_links() {
        let sample_html = r#"
        <div class="link-container">
            <a href="https://www.fshare.vn/file/UR4VWJPQAWHC" target="_blank" class="link-item">
                <div><img src="/tthc/images/download.svg" class="link-icon"></div>
                <div>
                    <div class="link-text labelTitle">Phần mềm HTKK_DLL</div>
                    <div class="link-description labelTitle">Phần mềm hỗ trợ kê khai dành cho NNT có dữ liệu lớn</div>
                </div>
            </a>
            <a href="https://www.fshare.vn/file/Q6BRPYH7AJL4" target="_blank" class="link-item">
                <div><img src="/tthc/images/download.svg" class="link-icon"></div>
                <div>
                    <div class="link-text labelTitle">iTaxViewer_DLL</div>
                    <div class="link-description labelTitle">Ứng dung đọc hồ sơ thuế XML dành cho tờ khai có dung lượng lớn</div>
                </div>
            </a>
            <a href="https://www.fshare.vn/file/ZBBBFVUF8M4H" target="_blank" class="link-item">
                <div><img src="/tthc/images/download.svg" class="link-icon"></div>
                <div>
                    <div class="link-text labelTitle">CT SigningHub</div>
                    <div class="link-description labelTitle">Phần mềm hỗ trợ ký điện tử CT SigningHub</div>
                </div>
            </a>
            <a href="https://www.fshare.vn/file/ZBCI65TIS8F8" target="_blank" class="link-item">
                <div><img src="/tthc/images/download.svg" class="link-icon"></div>
                <div>
                    <div class="link-text labelTitle">Phần mềm HTKK</div>
                    <div class="link-description labelTitle">Phần mềm hỗ trợ kê khai</div>
                </div>
            </a>
            <a class="link-item" href="https://www.fshare.vn/file/IGEEHZB7TBQI" target="_blank">
                <div>
                    <div class="link-text labelTitle">eSigner</div>
                </div>
            </a>
            <a class="link-item" href="https://www.fshare.vn/file/QVVKWINDP32Q" target="_blank">
                <div>
                    <div class="link-text labelTitle">iTaxViewer</div>
                    <div class="link-description labelTitle">Ứng dụng đọc hồ sơ thuế XML</div>
                </div>
            </a>
        </div>
        "#;

        let links = parse_gdt_portal_links(sample_html);
        assert_eq!(
            links,
            vec![
                (
                    ToolKind::Htkk,
                    "https://www.fshare.vn/file/ZBCI65TIS8F8".to_string()
                ),
                (
                    ToolKind::ITaxViewer,
                    "https://www.fshare.vn/file/QVVKWINDP32Q".to_string()
                ),
            ]
        );
    }

    #[test]
    fn test_extract_filename_and_version() {
        let f1 = extract_filename_from_cd_or_url(
            Some(r#"attachment; filename="HTKK_5.8.9_signed.rar""#),
            "https://download034.fshare.vn/dl/abc/ignored.bin",
        )
        .unwrap();
        assert_eq!(f1, "HTKK_5.8.9_signed.rar");
        assert_eq!(extract_version_from_text(&f1).as_deref(), Some("5.8.9"));
        assert_eq!(infer_package_type(&f1, None).as_deref(), Some("rar"));

        let f2 = extract_filename_from_cd_or_url(
            Some("attachment; filename*=UTF-8''iTaxViewer2.9.6.zip"),
            "https://download042.fshare.vn/dl/xyz",
        )
        .unwrap();
        assert_eq!(f2, "iTaxViewer2.9.6.zip");
        assert_eq!(extract_version_from_text(&f2).as_deref(), Some("2.9.6"));
        assert_eq!(infer_package_type(&f2, None).as_deref(), Some("zip"));

        let f3 = extract_filename_from_cd_or_url(
            None,
            "https://download042.fshare.vn/dl/token/iTaxViewer%202.9.6.zip?foo=1",
        )
        .unwrap();
        assert_eq!(f3, "iTaxViewer 2.9.6.zip");
        assert_eq!(extract_version_from_text(&f3).as_deref(), Some("2.9.6"));
        assert_eq!(extract_version_from_text("installer_no_ver.exe"), None);
    }

    #[test]
    fn test_is_process_target_in_dirs() {
        let itax_dirs = vec![
            PathBuf::from(r"C:\Program Files (x86)\iTax Viewer"),
            PathBuf::from(r"C:\Program Files (x86)\iTaxViewer"),
        ];
        let htkk_dirs = vec![PathBuf::from(r"C:\Program Files (x86)\HTKK")];

        // Khớp tiến trình Java / exe bên trong thư mục iTax Viewer hoặc HTKK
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

        // Bỏ qua javaw.exe của hệ thống hoặc ứng dụng khác (chữ ký số, ngân hàng, thư mục gần giống)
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

        // Khi session_backup_dir là None -> KHÔNG được phép đọc stale_bak
        let did_restore = restore_htkk_session_backup(None, &target_dir, None).unwrap();
        assert!(!did_restore);
        assert!(!target_dir.join("old_stale.xml").exists());
        assert!(!target_dir.join("current.xml").exists());

        // Khi session_backup_dir là Some(current_bak) -> chỉ khôi phục từ current_bak
        let did_restore_cur =
            restore_htkk_session_backup(Some(&current_bak), &target_dir, None).unwrap();
        assert!(did_restore_cur);
        assert!(target_dir.join("current.xml").is_file());
        assert!(!target_dir.join("old_stale.xml").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
