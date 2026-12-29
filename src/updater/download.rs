use super::send_log;
use crate::models::{GdtToolInfo, LogLevel, Manifest, ToolKind, WorkerEvent, GDT_HELP_URL};
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MIN_INSTALLER_SIZE_BYTES: u64 = 1 * 1024 * 1024;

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

pub fn is_likely_html_payload(chunk: &[u8]) -> bool {
    let preview_len = chunk.len().min(512);
    let text = String::from_utf8_lossy(&chunk[..preview_len]);
    let trimmed = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let lower = trimmed.to_lowercase();
    lower.starts_with("<!doctype") || lower.starts_with("<html")
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn is_valid_real_sha256(s: &str) -> bool {
    let trimmed = s.trim();
    is_valid_sha256_hex(trimmed) && !trimmed.chars().all(|c| c == '0')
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

/// Bắt buộc xác minh SHA-256; nếu thiếu/sai định dạng/không khớp sẽ xóa file tạm và trả về lỗi.
pub fn verify_sha256_required(path: &Path, expected_hex: &str) -> Result<(), String> {
    let expected = expected_hex.trim().to_lowercase();
    if !is_valid_sha256_hex(&expected) {
        let _ = fs::remove_file(path);
        return Err(
            "Lỗi bảo mật: Mã SHA-256 bị thiếu hoặc không đúng định dạng 64 ký tự hex trong manifest."
                .to_string(),
        );
    }

    let actual = compute_file_sha256(path)?;
    if actual != expected {
        let _ = fs::remove_file(path);
        return Err(format!(
            "Lỗi bảo mật: Mã SHA-256 không khớp! Mong đợi: {expected}, thực tế: {actual}"
        ));
    }
    Ok(())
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
    let mut file = File::create(dest_path)
        .map_err(|e| format!("Không thể tạo file {}: {e}", dest_path.display()))?;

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
                let cleaned =
                    collapse_whitespace(&decode_basic_html_entities(&strip_html_tags(raw)));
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
        let resp = client.get(fshare_url).send().map_err(|e| {
            format!("{name}: Lỗi kết nối khi kiểm tra link Fshare ({fshare_url}): {e}")
        })?;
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
    fn test_is_likely_html_payload() {
        assert!(is_likely_html_payload(b"<!DOCTYPE html><html>...</html>"));
        assert!(is_likely_html_payload(b"  \r\n<html><head></head></html>"));
        assert!(!is_likely_html_payload(b"PK\x03\x04\x14\x00\x00\x00"));
        assert!(!is_likely_html_payload(b"MZ\x90\x00\x03\x00\x00\x00"));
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

        verify_sha256_required(&file_path, &format!("  {}  ", actual.to_uppercase())).unwrap();
        assert!(file_path.is_file());

        let wrong = "0".repeat(64);
        assert!(verify_sha256_required(&file_path, &wrong).is_err());
        assert!(!file_path.exists());

        fs::write(&file_path, b"hello-tax-updater").unwrap();
        assert!(verify_sha256_required(&file_path, "").is_err());
        assert!(!file_path.exists());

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
}
