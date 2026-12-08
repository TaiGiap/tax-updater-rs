#!/usr/bin/env python3
"""Tự động kiểm tra trang Tổng cục Thuế (GDT) bằng Playwright để cập nhật manifest.json và SHA-256."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Optional
from urllib.parse import unquote, urlparse

import requests
from bs4 import BeautifulSoup
from playwright.sync_api import BrowserContext, sync_playwright

GDT_URL = "https://dichvucong.gdt.gov.vn/tthc/homelogin/trogiup/views"
MANIFEST_PATH = Path(__file__).resolve().parents[2] / "manifest.json"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
MIN_VALID_SIZE_BYTES = 1 * 1024 * 1024  # > 1 MB
PLACEHOLDER_SHA256 = "0" * 64
VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)+")


def is_valid_real_sha256(value: str) -> bool:
    v = (value or "").strip().lower()
    return (
        len(v) == 64
        and all(c in "0123456789abcdef" for c in v)
        and v != PLACEHOLDER_SHA256
    )


def set_github_output(outputs: dict[str, str]) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        for k, v in outputs.items():
            print(f"[OUTPUT] {k}={v}")
        return

    with open(gh_out, "a", encoding="utf-8") as f:
        for k, v in outputs.items():
            if "\n" in v:
                delimiter = "EOF_TAX_UPDATER_OUT"
                f.write(f"{k}<<{delimiter}\n{v}\n{delimiter}\n")
            else:
                f.write(f"{k}={v}\n")


def find_gdt_links(html: str) -> tuple[Optional[str], Optional[str]]:
    soup = BeautifulSoup(html, "html.parser")
    htkk_url: Optional[str] = None
    itax_url: Optional[str] = None

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if "fshare.vn" not in href.lower():
            continue

        link_text = a.get_text(" ", strip=True)
        parent_tr = a.find_parent("tr")
        context_text = (
            parent_tr.get_text(" ", strip=True)
            if parent_tr is not None
            else (a.parent.get_text(" ", strip=True) if a.parent else link_text)
        )
        combined = f"{link_text} {context_text} {href}".lower()

        # Tuyệt đối loại bỏ các gói DLL
        if "dll" in combined:
            continue

        if htkk_url is None and ("htkk" in combined or "hỗ trợ kê khai" in combined):
            htkk_url = href
        elif itax_url is None and ("itaxviewer" in combined or "itax viewer" in combined):
            itax_url = href

    return htkk_url, itax_url


def fetch_gdt_html_playwright(context: BrowserContext) -> str:
    page = context.new_page()
    try:
        page.goto(GDT_URL, wait_until="domcontentloaded", timeout=45000)
        try:
            page.wait_for_selector("a[href*='fshare.vn']", timeout=15000)
        except Exception:
            page.wait_for_timeout(3000)
        return page.content()
    finally:
        page.close()


def extract_filename(resp: requests.Response, fallback_url: str) -> str:
    cd = resp.headers.get("Content-Disposition", "")
    if cd:
        m_utf8 = re.search(r"filename\*=UTF-8''([^;\r\n]+)", cd, re.IGNORECASE)
        if m_utf8:
            return unquote(m_utf8.group(1)).strip().strip('"')
        m_std = re.search(r'filename="?([^";\r\n]+)"?', cd, re.IGNORECASE)
        if m_std:
            return m_std.group(1).strip().strip('"')

    parsed = urlparse(resp.url or fallback_url)
    name = Path(unquote(parsed.path)).name
    return name or "installer.bin"


def inspect_downloaded_file(file_path: Path, filename: str, tool_label: str) -> tuple[str, str, str, Optional[str]]:
    size = file_path.stat().st_size
    if size <= MIN_VALID_SIZE_BYTES:
        raise RuntimeError(
            f"{tool_label}: Kích thước tệp quá nhỏ ({size} bytes <= 1 MB), không phải bộ cài hợp lệ."
        )

    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        head = f.read(512)
        head_text = head.decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n").lower()
        if head_text.startswith("<!doctype") or head_text.startswith("<html"):
            raise RuntimeError(
                f"{tool_label}: Nội dung tải về là trang HTML thay vì tệp cài đặt."
            )
        hasher.update(head)
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            hasher.update(chunk)

    ver_match = VERSION_RE.search(filename)
    if not ver_match:
        raise RuntimeError(
            f"{tool_label}: Không tách được số phiên bản từ tên tệp '{filename}'."
        )

    ext = Path(filename).suffix.lower().lstrip(".")
    pkg_type = ext if ext in {"zip", "rar", "exe", "msi"} else None
    return ver_match.group(0), filename, hasher.hexdigest(), pkg_type


def download_direct(url: str, tool_label: str) -> tuple[str, str, str, Optional[str]]:
    headers = {"User-Agent": USER_AGENT}
    with requests.get(url, headers=headers, stream=True, timeout=60, allow_redirects=True) as resp:
        resp.raise_for_status()
        ct = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" in ct or "application/xhtml" in ct:
            raise RuntimeError(
                f"{tool_label}: URL trả về trang HTML ({ct}) thay vì tệp cài đặt trực tiếp."
            )

        filename = extract_filename(resp, url)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_file = Path(tmpdir) / filename
            with open(tmp_file, "wb") as f:
                for chunk in resp.iter_content(chunk_size=64 * 1024):
                    if chunk:
                        f.write(chunk)
            return inspect_downloaded_file(tmp_file, filename, tool_label)


def download_via_playwright(
    context: BrowserContext, url: str, tool_label: str
) -> tuple[str, str, str, Optional[str]]:
    page = context.new_page()
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=45000)
        page.wait_for_timeout(2000)

        body_lower = page.content().lower()
        if any(
            marker in body_lower
            for marker in ("recaptcha", "hcaptcha", "cf-turnstile", "captcha")
        ):
            raise RuntimeError(
                f"{tool_label}: Trang Fshare yêu cầu xác minh CAPTCHA, không thể tải tự động."
            )

        slow_btn = page.locator(
            "button:has-text('Tải chậm'), a:has-text('Tải chậm'), button:has-text('Tải xuống miễn phí')"
        ).first
        if slow_btn.count() == 0:
            raise RuntimeError(
                f"{tool_label}: Không tìm thấy nút tải xuống miễn phí trên trang Fshare."
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            with page.expect_download(timeout=120000) as dl_info:
                slow_btn.click()
            dl = dl_info.value
            filename = dl.suggested_filename or "installer.bin"
            dest = Path(tmpdir) / filename
            dl.save_as(dest)
            return inspect_downloaded_file(dest, filename, tool_label)
    finally:
        page.close()


def main() -> int:
    if not MANIFEST_PATH.is_file():
        print(f"Không tìm thấy {MANIFEST_PATH}", file=sys.stderr)
        return 1

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            ignore_https_errors=True,
            accept_downloads=True,
            user_agent=USER_AGENT,
        )

        try:
            gdt_html = fetch_gdt_html_playwright(context)
            htkk_url, itax_url = find_gdt_links(gdt_html)
        except Exception as exc:
            browser.close()
            msg = f"Không thể truy cập hoặc phân tích trang GDT bằng Playwright ({GDT_URL}): {exc}"
            print(msg, file=sys.stderr)
            set_github_output(
                {
                    "changed": "false",
                    "alert_needed": "true",
                    "alert_title": "[Auto-Update] Không thể đọc liên kết tải từ trang Tổng cục Thuế",
                    "alert_body": msg,
                }
            )
            return 0

        if not htkk_url or not itax_url:
            browser.close()
            msg = (
                "Không tìm thấy đủ liên kết Fshare cho HTKK và iTaxViewer trên trang GDT "
                f"(HTKK={htkk_url}, iTaxViewer={itax_url})."
            )
            print(msg, file=sys.stderr)
            set_github_output(
                {
                    "changed": "false",
                    "alert_needed": "true",
                    "alert_title": "[Auto-Update] Trang GDT thay đổi cấu trúc - không tìm thấy link HTKK/iTaxViewer",
                    "alert_body": msg,
                }
            )
            return 0

        print(f"Link GDT tìm thấy -> HTKK: {htkk_url} | iTaxViewer: {itax_url}")

        cur_htkk = manifest.get("htkk", {})
        cur_itax = manifest.get("itaxviewer", {})

        same_urls = (
            cur_htkk.get("download_url") == htkk_url
            and cur_itax.get("download_url") == itax_url
        )
        valid_hashes = is_valid_real_sha256(cur_htkk.get("sha256", "")) and is_valid_real_sha256(
            cur_itax.get("sha256", "")
        )

        if same_urls and valid_hashes:
            browser.close()
            print("Không có thay đổi mới (URL và SHA-256 đều đã hợp lệ).")
            set_github_output({"changed": "false", "alert_needed": "false"})
            return 0

        errors: list[str] = []
        updated = False

        targets = [
            ("htkk", "HTKK", htkk_url, cur_htkk),
            ("itaxviewer", "iTaxViewer", itax_url, cur_itax),
        ]
        for _key, label, new_url, section in targets:
            needs_refresh = (section.get("download_url") != new_url) or (
                not is_valid_real_sha256(section.get("sha256", ""))
            )
            if not needs_refresh:
                continue

            try:
                try:
                    ver, fname, sha256, pkg_type = download_direct(new_url, label)
                except Exception as direct_err:
                    print(
                        f"{label}: Tải trực tiếp không thành công ({direct_err}), thử tải qua Playwright...",
                        file=sys.stderr,
                    )
                    ver, fname, sha256, pkg_type = download_via_playwright(
                        context, new_url, label
                    )

                section["version"] = ver
                section["download_url"] = new_url
                section["sha256"] = sha256
                if pkg_type:
                    section["package_type"] = pkg_type
                updated = True
                print(f"Đã cập nhật {label}: v{ver} ({fname}, sha256={sha256})")
            except Exception as exc:
                errors.append(f"- **{label}** (`{new_url}`): {exc}")

        browser.close()

    if updated:
        MANIFEST_PATH.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if errors:
        body = (
            "Workflow tự động kiểm tra trang Tổng cục Thuế phát hiện link Fshare mới hoặc cần cập nhật SHA-256, "
            "nhưng không thể tải tự động trên GitHub Actions (Fshare bật CAPTCHA hoặc chặn tải):\n\n"
            + "\n".join(errors)
            + f"\n\nLink Fshare phát hiện trên GDT:\n- HTKK: {htkk_url}\n- iTaxViewer: {itax_url}\n\n"
            + "Vui lòng tải tệp và cập nhật mã `sha256` thủ công vào `manifest.json`."
        )
        print(body, file=sys.stderr)
        set_github_output(
            {
                "changed": "true" if updated else "false",
                "alert_needed": "true",
                "alert_title": "[Auto-Update] Phát hiện link Fshare mới - cần cập nhật SHA-256 cho HTKK/iTaxViewer",
                "alert_body": body,
            }
        )
        return 0

    set_github_output({"changed": "true" if updated else "false", "alert_needed": "false"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
