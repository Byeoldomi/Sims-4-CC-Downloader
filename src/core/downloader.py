"""Sims 4 CC Downloader의 격리 다운로드 및 파일 충돌 해결 엔진 모듈.

모든 파일은 먼저 data/staging/ 임시 격리 폴더로 다운로드한 뒤,
security.py의 1~3단계 보안 검증(.package 단독 허용, .ts4script 원천 차단)을 통과한 파일만
지정된 Mods 폴더 또는 최대 5단계 이내의 하위 폴더(sub_folder)로 배치합니다.
배치 경로에 동일 파일명이 이미 존재하면 4가지 사용자 선택 방식
(백업 후 덮어쓰기, 완전 교체, 다른 이름으로 함께 저장, 다른 이름으로 저장 후 기존 파일 제거)으로
안전하게 충돌을 처리하며, 모든 작업 내역을 data/logs/에 JSONL 형식으로 기록합니다.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any, Iterator
import unicodedata
from urllib.parse import parse_qsl, parse_qs, unquote, urlencode, urljoin, urlparse, urlunparse
import uuid

import requests

from src.core.security import (
    ALLOWED_DOWNLOAD_EXTENSIONS,
    FileIntegrityResult,
    SecurityValidationError,
    SecurityValidator,
    UrlSecurityError,
    detect_extension_by_magic,
    is_disallowed_ip_address,
    is_windows_reserved_filename,
    validate_subfolder_relpath,
)
from src.storage.config import (
    AppConfig,
    BYTES_PER_MEGABYTE,
    ensure_data_directories,
    get_default_config,
)
from src.storage.database import DatabaseManager

# 리다이렉트 최대 허용 횟수 및 상태 코드
MAX_REDIRECT_HOPS: int = 5
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
DEFAULT_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "Sims4CCDownloader/1.1"
)

# 동일 파일명 충돌 시 허용되는 4가지 사용자 선택 액션
CONFLICT_BACKUP_OVERWRITE: str = "backup_overwrite"
CONFLICT_REPLACE_OVERWRITE: str = "replace_overwrite"
CONFLICT_RENAME_KEEP: str = "rename_keep"
CONFLICT_RENAME_REMOVE_OLD: str = "rename_remove_old"
VALID_CONFLICT_ACTIONS: frozenset[str] = frozenset(
    {
        CONFLICT_BACKUP_OVERWRITE,
        CONFLICT_REPLACE_OVERWRITE,
        CONFLICT_RENAME_KEEP,
        CONFLICT_RENAME_REMOVE_OLD,
    }
)

# 파일명 금지 문자 치환 패턴 (Windows 파일시스템 기준)
INVALID_FILENAME_PATTERN: re.Pattern[str] = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

# 서버가 파일 대신 웹페이지(HTML)를 반환했는지 판별하기 위한 MIME 타입 및 본문 접두사
HTML_CONTENT_TYPES: frozenset[str] = frozenset(
    {"text/html", "application/xhtml+xml"}
)
HTML_SNIFF_PREFIXES: tuple[bytes, ...] = (
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<body",
    b"<title",
    b"<meta",
    b"<script",
)
SIMFILESHARE_DOWNLOAD_PATH_PATTERN: re.Pattern[str] = re.compile(r"^/download/\d+/?$")
PATREON_POST_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"^/(?:(?:c|cw)/[^/]+/|[^/]+/)?posts(?:/|$)", flags=re.IGNORECASE
)
PATREON_POST_DOWNLOAD_URL_GUIDE: str = (
    "Patreon 게시글 주소는 직접 다운로드 링크가 아닙니다. "
    "게시글 안의 첨부파일에서 마우스 오른쪽 클릭 후 '링크 주소 복사'로 얻은 "
    "직접 링크(예: patreon.com/file?h=...)를 다운로드 URL에 입력해 주세요."
)
GOOGLE_DRIVE_FILE_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"^/file/(?:u/\d+/)?d/([A-Za-z0-9_-]+)(?:/.*)?$"
)
GOOGLE_DRIVE_FOLDER_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"^/drive/(?:u/\d+/)?folders/([A-Za-z0-9_-]+)(?:/.*)?$"
)
GOOGLE_DRIVE_FILE_ID_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{10,}$")
GOOGLE_DRIVE_HOSTS: frozenset[str] = frozenset(
    {"drive.google.com", "drive.usercontent.google.com"}
)
GOOGLE_DRIVE_FOLDER_URL_GUIDE: str = (
    "구글 드라이브 폴더 주소는 직접 다운로드할 수 없습니다. "
    "폴더 안의 개별 CC 파일(.package 또는 .zip)을 열어 "
    "파일 공유 링크를 다운로드 URL에 입력해 주세요."
)
GOOGLE_DRIVE_LOGIN_REQUIRED_GUIDE: str = (
    "구글 드라이브 파일이 비공개 상태이거나 로그인이 필요합니다. "
    "공유 설정이 '링크가 있는 모든 사용자'로 공개된 파일인지 확인해 주세요."
)
MEDIAFIRE_FOLDER_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"^/folder(?:/|$)", flags=re.IGNORECASE
)
MEDIAFIRE_DIRECT_HOST_PATTERN: re.Pattern[str] = re.compile(
    r"^download\d*\.mediafire\.com$", flags=re.IGNORECASE
)
MEDIAFIRE_HTML_MAX_READ_BYTES: int = 1024 * 1024  # 1MB
MEDIAFIRE_FOLDER_URL_GUIDE: str = (
    "MediaFire 폴더 주소는 직접 다운로드할 수 없습니다. "
    "폴더 안의 개별 CC 파일(.package 또는 .zip)을 열어 "
    "파일 공유 링크를 다운로드 URL에 입력해 주세요."
)


def is_patreon_post_url(url: str) -> bool:
    """주어진 URL이 실제 첨부파일 링크가 아닌 Patreon 게시글(웹페이지) 주소인지 판별합니다."""
    parsed = urlparse((url or "").strip())
    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    if hostname != "patreon.com" and not hostname.endswith(".patreon.com"):
        return False
    return bool(PATREON_POST_PATH_PATTERN.match(parsed.path))


def is_google_drive_folder_url(url: str) -> bool:
    """주어진 URL이 단일 파일이 아닌 구글 드라이브 폴더 주소인지 판별합니다."""
    parsed = urlparse((url or "").strip())
    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    if hostname != "drive.google.com":
        return False
    return bool(GOOGLE_DRIVE_FOLDER_PATH_PATTERN.match(parsed.path))


def _is_google_accounts_url(url: str) -> bool:
    """주어진 URL이 구글 로그인(accounts.google.com) 페이지인지 판별합니다."""
    parsed = urlparse((url or "").strip())
    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    return hostname == "accounts.google.com"


def _is_mediafire_host(hostname: str) -> bool:
    """호스트명이 MediaFire 공식 도메인(mediafire.com 및 하위 도메인)인지 판별합니다."""
    normalized: str = (hostname or "").strip().lower().rstrip(".")
    return normalized == "mediafire.com" or normalized.endswith(".mediafire.com")


def is_mediafire_folder_url(url: str) -> bool:
    """주어진 URL이 단일 파일이 아닌 MediaFire 폴더 주소인지 판별합니다."""
    parsed = urlparse((url or "").strip())
    if not _is_mediafire_host(parsed.hostname or ""):
        return False
    return bool(MEDIAFIRE_FOLDER_PATH_PATTERN.match(parsed.path))


def _build_google_drive_direct_download_url(url: str) -> str | None:
    """구글 드라이브 파일 보기/공유 링크를 직접 다운로드 주소(/uc?export=download&id=...)로 변환합니다.

    지원 형식:
    - https://drive.google.com/file/d/<FILE_ID>/view(?usp=sharing&resourcekey=...)
    - https://drive.google.com/file/u/<N>/d/<FILE_ID>/view
    - https://drive.google.com/open?id=<FILE_ID>
    - https://drive.google.com/uc?id=<FILE_ID> (export=download 누락 시)

    이미 직접 다운로드 주소(/uc?export=download&id=...)이거나 파일 링크가 아니면 None을 반환합니다.
    """
    parsed = urlparse((url or "").strip())
    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    if hostname != "drive.google.com":
        return None

    query_params = parse_qs(parsed.query, keep_blank_values=True)
    file_id: str = ""

    file_match = GOOGLE_DRIVE_FILE_PATH_PATTERN.match(parsed.path)
    if file_match:
        file_id = file_match.group(1).strip()
    elif parsed.path.rstrip("/") == "/open":
        file_id = (query_params.get("id") or [""])[0].strip()
    elif parsed.path.rstrip("/") == "/uc":
        export_vals = [v.strip().lower() for v in query_params.get("export", [])]
        if "download" in export_vals:
            return None
        file_id = (query_params.get("id") or [""])[0].strip()
    else:
        return None

    if not GOOGLE_DRIVE_FILE_ID_PATTERN.match(file_id):
        return None

    direct_params: list[tuple[str, str]] = [("export", "download"), ("id", file_id)]
    resourcekey: str = (query_params.get("resourcekey") or [""])[0].strip()
    if resourcekey:
        direct_params.append(("resourcekey", resourcekey))
    return f"https://drive.google.com/uc?{urlencode(direct_params)}"


class _GoogleDriveConfirmFormParser(HTMLParser):
    """구글 드라이브 바이러스 검사 안내 HTML 페이지에서 다운로드 확인 폼 정보를 추출합니다."""

    def __init__(self) -> None:
        super().__init__()
        self._in_target_form: bool = False
        self.form_action: str = ""
        self.hidden_inputs: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower_tag: str = tag.lower()
        attr_map: dict[str, str] = {
            k.lower(): (v or "").strip() for k, v in attrs if k
        }
        if lower_tag == "form" and not self.form_action:
            form_id: str = attr_map.get("id", "").lower()
            action: str = attr_map.get("action", "")
            action_lower: str = action.lower()
            is_drive_download_form: bool = form_id == "download-form" or (
                bool(action)
                and (
                    "drive.usercontent.google.com/download" in action_lower
                    or "drive.google.com/uc" in action_lower
                    or action_lower.startswith("/download")
                    or action_lower.startswith("/uc")
                )
            )
            if is_drive_download_form and action:
                self._in_target_form = True
                self.form_action = action
        elif lower_tag == "input" and self._in_target_form:
            input_type: str = attr_map.get("type", "").lower()
            name: str = attr_map.get("name", "")
            value: str = attr_map.get("value", "")
            if input_type == "hidden" and name:
                self.hidden_inputs.append((name, value))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._in_target_form:
            self._in_target_form = False


def _extract_google_drive_confirm_url(file_path: Path, final_url: str) -> str | None:
    """구글 드라이브 대용량 파일 바이러스 검사 안내 HTML에서 실제 확인 다운로드 URL을 추출합니다."""
    parsed_final = urlparse(final_url)
    hostname: str = (parsed_final.hostname or "").strip().lower().rstrip(".")
    if hostname not in GOOGLE_DRIVE_HOSTS:
        return None

    try:
        with file_path.open("rb") as file_obj:
            raw: bytes = file_obj.read(65536)
    except OSError:
        return None

    parser = _GoogleDriveConfirmFormParser()
    parser.feed(raw.decode("utf-8", errors="replace"))
    if not parser.form_action or not parser.hidden_inputs:
        return None

    hidden_keys: set[str] = {k.lower() for k, _ in parser.hidden_inputs}
    if "id" not in hidden_keys and "confirm" not in hidden_keys:
        return None

    action_url: str = urljoin(final_url, parser.form_action)
    parsed_action = urlparse(action_url)
    merged_params: dict[str, str] = dict(
        parse_qsl(parsed_action.query, keep_blank_values=True)
    )
    for key, val in parser.hidden_inputs:
        merged_params[key] = val

    confirm_url: str = urlunparse(
        (
            parsed_action.scheme,
            parsed_action.netloc,
            parsed_action.path,
            parsed_action.params,
            urlencode(list(merged_params.items())),
            "",
        )
    )
    if confirm_url == final_url:
        return None
    return confirm_url


def _build_simfileshare_direct_download_url(final_url: str) -> str | None:
    """SimFileShare 다운로드 안내 페이지 주소에 직접 다운로드 파라미터(?dl)를 붙여 반환합니다.

    이미 dl 파라미터가 포함되어 있거나 SimFileShare 파일 다운로드 경로(/download/<id>/)가
    아닌 경우에는 None을 반환합니다.
    """
    parsed = urlparse(final_url)
    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    if hostname != "simfileshare.net" and not hostname.endswith(".simfileshare.net"):
        return None
    if not SIMFILESHARE_DOWNLOAD_PATH_PATTERN.match(parsed.path):
        return None
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    if "dl" in query_params:
        return None
    new_query: str = f"{parsed.query}&dl" if parsed.query else "dl"
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, "")
    )


def _normalize_mediafire_direct_url(raw_url: str, base_url: str) -> str | None:
    """MediaFire HTML에서 추출한 후보 다운로드 URL을 정규화하고 도메인 안전성을 확인합니다."""
    cleaned: str = (raw_url or "").strip()
    if not cleaned or cleaned.startswith("#"):
        return None
    lower_cleaned: str = cleaned.lower()
    if lower_cleaned.startswith(("javascript:", "mailto:", "data:")):
        return None

    joined: str = urljoin(base_url, cleaned)
    parsed = urlparse(joined)
    scheme: str = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None

    hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
    if not _is_mediafire_host(hostname):
        return None

    # MediaFire 파일 전송 서버가 http://로 표기된 경우 HTTPS 보안 정책에 맞춰 https://로 승격
    if scheme == "http":
        joined = urlunparse(
            (
                "https",
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                "",
            )
        )
    elif parsed.fragment:
        joined = urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                "",
            )
        )

    if joined == base_url:
        return None
    return joined


def _decode_mediafire_scrambled_url(encoded_value: str) -> str:
    """MediaFire 다운로드 버튼의 Base64 인코딩 속성(data-scrambled-url)을 안전하게 복원합니다."""
    cleaned: str = (encoded_value or "").strip()
    if not cleaned:
        return ""
    padded: str = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        decoded_bytes: bytes = base64.b64decode(padded.encode("ascii"), validate=False)
        return decoded_bytes.decode("utf-8", errors="ignore").strip()
    except ValueError:
        return ""


class _MediaFireDownloadLinkParser(HTMLParser):
    """MediaFire 파일 안내 HTML 페이지에서 실제 파일 서버(download*.mediafire.com) 링크를 추출합니다."""

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self._base_url: str = base_url
        self.primary_url: str | None = None
        self.hinted_fallback_url: str | None = None
        self.fallback_url: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a" or self.primary_url is not None:
            return

        attr_map: dict[str, str] = {
            k.lower(): (v or "").strip() for k, v in attrs if k
        }
        elem_id: str = attr_map.get("id", "").lower()
        aria_label: str = attr_map.get("aria-label", "").lower()
        classes: set[str] = set(attr_map.get("class", "").lower().split())
        href: str = attr_map.get("href", "")
        scrambled: str = attr_map.get("data-scrambled-url", "")

        is_download_button: bool = elem_id == "downloadbutton"
        is_download_hint: bool = (
            aria_label == "download file" or "popsok" in classes
        )

        # 난독화 속성(data-scrambled-url)이 있을 때는 더미 href보다 먼저 평가
        candidates: list[str] = []
        if scrambled:
            decoded_scrambled: str = _decode_mediafire_scrambled_url(scrambled)
            if decoded_scrambled:
                candidates.append(decoded_scrambled)
        if href:
            candidates.append(href)

        button_non_cdn_candidate: str | None = None
        for raw_candidate in candidates:
            normalized: str | None = _normalize_mediafire_direct_url(
                raw_candidate, self._base_url
            )
            if normalized is None:
                continue
            cand_host: str = (
                (urlparse(normalized).hostname or "").strip().lower().rstrip(".")
            )
            is_direct_cdn: bool = bool(MEDIAFIRE_DIRECT_HOST_PATTERN.match(cand_host))
            if is_download_button:
                if is_direct_cdn:
                    self.primary_url = normalized
                    return
                if button_non_cdn_candidate is None:
                    button_non_cdn_candidate = normalized
                continue

            if is_direct_cdn:
                if is_download_hint and self.hinted_fallback_url is None:
                    self.hinted_fallback_url = normalized
                elif self.fallback_url is None:
                    self.fallback_url = normalized

        if is_download_button and button_non_cdn_candidate is not None:
            self.primary_url = button_non_cdn_candidate


def _extract_mediafire_direct_download_url(file_path: Path, final_url: str) -> str | None:
    """MediaFire 파일 안내 HTML 페이지에서 실제 직접 다운로드 URL을 추출합니다."""
    parsed_final = urlparse(final_url)
    if not _is_mediafire_host(parsed_final.hostname or ""):
        return None

    try:
        with file_path.open("rb") as file_obj:
            raw: bytes = file_obj.read(MEDIAFIRE_HTML_MAX_READ_BYTES)
    except OSError:
        return None

    parser = _MediaFireDownloadLinkParser(base_url=final_url)
    parser.feed(raw.decode("utf-8", errors="replace"))
    return parser.primary_url or parser.hinted_fallback_url or parser.fallback_url


class DownloadResponseError(Exception):
    """서버가 실제 CC 파일 대신 웹페이지(HTML)나 빈 응답 등 비정상 응답을 반환했을 때 발생하는 예외."""

    def __init__(
        self,
        reason: str,
        stage: str = "response",
        *,
        content_type: str = "",
        response_title: str = "",
        response_preview: str = "",
        final_url: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.stage: str = stage
        self.reason: str = reason
        self.content_type: str = content_type
        self.response_title: str = response_title
        self.response_preview: str = response_preview
        self.final_url: str | None = final_url


def _is_html_content_type(content_type: str) -> bool:
    """HTTP Content-Type 헤더가 HTML 웹페이지 형식인지 판별합니다."""
    mime: str = (content_type or "").split(";", 1)[0].strip().lower()
    return mime in HTML_CONTENT_TYPES


def _looks_like_html_document(file_path: Path) -> bool:
    """격리 파일의 앞부분(최대 512바이트)을 읽어 HTML 웹페이지 문서인지 판별합니다."""
    try:
        with file_path.open("rb") as file_obj:
            sample: bytes = file_obj.read(512)
    except OSError:
        return False

    stripped: bytes = sample.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return any(stripped.startswith(prefix) for prefix in HTML_SNIFF_PREFIXES)


def _extract_html_diagnostics(file_path: Path) -> tuple[str, str]:
    """HTML 응답 파일에서 진단용 페이지 제목(<title>)과 앞부분 텍스트 요약을 추출합니다."""
    try:
        with file_path.open("rb") as file_obj:
            raw: bytes = file_obj.read(4096)
    except OSError:
        return "", ""

    text: str = raw.decode("utf-8", errors="replace")
    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.IGNORECASE | re.DOTALL)
    response_title: str = ""
    if title_match:
        response_title = re.sub(r"\s+", " ", html.unescape(title_match.group(1))).strip()[:120]

    # script/style 블록(4KB 절단으로 닫는 태그가 잘린 경우 포함)과 HTML 태그를 제거해 앞부분 텍스트만 추출
    without_scripts: str = re.sub(
        r"<(script|style)\b[^>]*>.*?</\1>",
        " ",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    without_scripts = re.sub(
        r"<(script|style)\b[^>]*>.*\Z",
        " ",
        without_scripts,
        flags=re.IGNORECASE | re.DOTALL,
    )
    plain: str = re.sub(r"<[^>]+>|<[^>]*\Z", " ", without_scripts)
    response_preview: str = re.sub(r"\s+", " ", html.unescape(plain)).strip()[:200]
    return response_title, response_preview


def _utc_now_iso() -> str:
    """현재 UTC 시각을 ISO 8601 문자열로 반환합니다.

    Returns:
        예: '2026-12-09T04:30:00Z' 형태의 UTC 타임스탬프 문자열.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_compact_timestamp() -> str:
    """백업 파일명에 사용할 압축형 UTC 타임스탬프 문자열을 반환합니다."""
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _sanitize_filename(raw_name: str, fallback: str = "downloaded_cc") -> str:
    """원본 파일명에서 경로 구분자·금지 문자·예약 장치명을 정리하고 NFC 정규화를 적용합니다.

    Args:
        raw_name: HTTP 헤더, URL 또는 사용자 입력에서 받은 원본 파일명.
        fallback: 파일명이 비어 있을 때 사용할 기본 파일명.

    Returns:
        Windows 환경에서 안전하게 사용할 수 있는 정규화된 파일명.
    """
    base_name: str = Path(unquote(raw_name)).name
    normalized: str = unicodedata.normalize("NFC", base_name).strip()
    cleaned: str = INVALID_FILENAME_PATTERN.sub("_", normalized).strip(". ")
    if not cleaned:
        cleaned = fallback
    if is_windows_reserved_filename(cleaned):
        cleaned = f"_{cleaned}"
    return cleaned


def _ensure_package_filename(raw_name: str, default_stem: str = "custom_cc") -> str:
    """사용자 지정 저장 파일명을 정규화하고 .package 확장자를 보장합니다.

    Args:
        raw_name: 사용자가 입력한 새 파일명.
        default_stem: 이름이 비어 있을 때 사용할 기본 이름.

    Returns:
        .package 확장자가 보장된 안전한 파일명.
    """
    sanitized: str = _sanitize_filename(raw_name, fallback=f"{default_stem}.package")
    if not sanitized.lower().endswith(".package"):
        sanitized = f"{sanitized}.package"
    if sanitized.lower() == ".package":
        sanitized = f"{default_stem}.package"
    return sanitized


def _extract_filename_from_response(
    response: requests.Response,
    final_url: str,
) -> tuple[str, bool]:
    """HTTP 응답 헤더(Content-Disposition) 또는 최종 URL 경로에서 파일명을 추출합니다.

    Args:
        response: HTTP 응답 객체.
        final_url: 리다이렉트 추적 완료 후의 최종 목적지 URL.

    Returns:
        (정규화된 파일명, 원본에 명시적 확장자가 있었는지 여부) 튜플.
    """
    content_disposition: str = response.headers.get("Content-Disposition", "")
    if content_disposition:
        utf8_match = re.search(
            r"filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;]+)", content_disposition
        )
        if utf8_match:
            candidate: str = _sanitize_filename(
                utf8_match.group(1).strip().strip('"'), fallback="downloaded_cc"
            )
            return candidate, bool(Path(candidate).suffix)

        plain_match = re.search(r'filename\s*=\s*"?([^";]+)"?', content_disposition)
        if plain_match:
            candidate = _sanitize_filename(
                plain_match.group(1).strip(), fallback="downloaded_cc"
            )
            return candidate, bool(Path(candidate).suffix)

    url_path: str = urlparse(final_url).path
    url_filename: str = Path(unquote(url_path)).name
    if url_filename:
        candidate = _sanitize_filename(url_filename, fallback="downloaded_cc")
        return candidate, bool(Path(candidate).suffix)

    return "downloaded_cc", False


def _unique_destination_path(target_dir: Path, filename: str) -> Path:
    """목적지 폴더에 동일 파일명이 이미 있으면 충돌하지 않는 번호 부착 경로를 생성합니다.

    Args:
        target_dir: 최종 배치 대상 디렉터리 경로.
        filename: 기준 파일명.

    Returns:
        기존 파일과 충돌하지 않는 고유 경로.
    """
    candidate: Path = target_dir / filename
    if not candidate.exists():
        return candidate

    stem: str = candidate.stem
    suffix: str = candidate.suffix
    counter: int = 1
    while True:
        numbered: Path = target_dir / f"{stem}_{counter}{suffix}"
        if not numbered.exists():
            return numbered
        counter += 1


def _atomic_cross_drive_replace(src_file: Path, dest_file: Path) -> None:
    """다른 드라이브 간 이동에서도 안전하게 동작하도록 대상 폴더 내 임시 파일을 거쳐 원자적 교체합니다.

    Args:
        src_file: 격리 검증이 완료된 원본 파일 경로.
        dest_file: 최종 배치(또는 교체)할 대상 파일 경로.
    """
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    temp_sibling: Path = (
        dest_file.parent / f".cc_tmp_{uuid.uuid4().hex[:8]}_{dest_file.name}"
    )
    try:
        shutil.move(str(src_file), str(temp_sibling))
        os.replace(str(temp_sibling), str(dest_file))
    except Exception:
        if temp_sibling.exists():
            try:
                temp_sibling.unlink()
            except OSError:
                pass
        raise


def _verify_connected_peer_ip(response: requests.Response) -> None:
    """연결된 소켓의 실제 원격 IP가 사설망·루프백 대역인지 추가 검증합니다.

    DNS 조회 직후 IP가 바뀌는 TOCTOU(검증 시점-사용 시점 불일치) DNS 리바인딩을 방어합니다.

    Args:
        response: stream=True 상태의 HTTP 응답 객체.

    Raises:
        UrlSecurityError: 실제 연결된 원격 소켓 IP가 사설망·예약 대역인 경우.
    """
    try:
        raw_obj: Any = getattr(response, "raw", None)
        conn_obj: Any = getattr(raw_obj, "_connection", None)
        sock_obj: Any = getattr(conn_obj, "sock", None)
        if sock_obj is None and hasattr(raw_obj, "connection"):
            sock_obj = getattr(raw_obj.connection, "sock", None)
        if sock_obj is not None and hasattr(sock_obj, "getpeername"):
            peer = sock_obj.getpeername()
            if isinstance(peer, tuple) and len(peer) >= 1:
                peer_ip: str = str(peer[0])
                if is_disallowed_ip_address(peer_ip):
                    raise UrlSecurityError(
                        f"보안 차단: 실제 연결된 서버 IP({peer_ip})가 내부 사설망 또는 예약 주소입니다."
                    )
    except UrlSecurityError:
        raise
    except Exception:
        # 모의(Mock) 응답 객체 등 소켓 속성이 없는 경우 무시
        pass


def _cleanup_staging_job_dir(job_dir: Path, staging_root: Path) -> None:
    """임시 격리 작업 폴더가 staging_root 하위인지 확인한 뒤 안전하게 정리합니다.

    Args:
        job_dir: 삭제할 단일 다운로드 작업용 격리 폴더.
        staging_root: 기준 data/staging/ 루트 폴더.
    """
    try:
        resolved_job: Path = job_dir.resolve()
        resolved_root: Path = staging_root.resolve()
        if (
            resolved_job != resolved_root
            and resolved_job.is_relative_to(resolved_root)
            and resolved_job.exists()
        ):
            shutil.rmtree(resolved_job, ignore_errors=True)
    except OSError:
        pass


@dataclass(frozen=True)
class PendingConflictJob:
    """사용자 충돌 해결 선택을 대기 중인 격리 검증 완료 작업 정보.

    Attributes:
        token: 충돌 해결 요청 식별용 고유 토큰.
        item_id: 대상 CC 항목 ID.
        download_url: 원본 다운로드 URL.
        final_url: 최종 다운로드 URL.
        job_dir: 검증 완료된 파일이 보관 중인 격리 폴더 경로.
        target_dir: 최종 배치될 Mods(또는 하위) 폴더 경로.
        staged_files: 배치 대기 중인 (격리 파일 경로, 정규화된 기본 파일명) 목록.
        conflicts: 충돌이 감지된 파일의 원본명 및 추천 새 이름 정보 목록.
        file_hash: 다운로드 파일의 SHA-256 해시.
        is_duplicate: 타 항목과 동일 해시 중복 여부.
    """

    token: str
    item_id: int
    download_url: str
    final_url: str | None
    job_dir: Path
    target_dir: Path
    staged_files: list[tuple[Path, str]]
    conflicts: list[dict[str, str]]
    file_hash: str
    is_duplicate: bool


@dataclass(frozen=True)
class DownloadResult:
    """단일 CC 항목의 다운로드 및 보안 검증 처리 결과를 담는 불변 데이터클래스.

    Attributes:
        item_id: 처리 대상 CC 항목의 데이터베이스 ID.
        status: 최종 상태 ('completed', 'conflict', 'blocked', 'failed').
        message: 사용자에게 표시할 결과 요약 메시지.
        saved_files: 최종적으로 Mods 폴더에 배치된 파일 경로 리스트.
        backed_up_files: 백업 폴더(data/backups/)로 이동 보관된 기존 파일 경로 리스트.
        file_hash: 검증 완료된 다운로드 파일의 SHA-256 해시.
        is_duplicate: 기존 DB에 동일 해시 파일이 이미 존재했는지 여부.
        final_url: 리다이렉트 완료 후 최종 다운로드 URL.
        stage: 차단, 충돌 또는 실패가 발생한 단계 이름.
        conflict_token: status=='conflict'일 때 사용자 선택 후 재개하기 위한 토큰.
        conflicts: 충돌이 발생한 파일 정보 딕셔너리 리스트.
    """

    item_id: int
    status: str
    message: str
    saved_files: list[Path] = field(default_factory=list)
    backed_up_files: list[Path] = field(default_factory=list)
    file_hash: str | None = None
    is_duplicate: bool = False
    final_url: str | None = None
    stage: str = "completed"
    conflict_token: str | None = None
    conflicts: list[dict[str, str]] = field(default_factory=list)


class DownloadEngine:
    """임시 격리 다운로드, 3중 보안 검증, 파일 충돌 처리 및 JSONL 로깅을 총괄하는 엔진.

    Attributes:
        db: 데이터베이스 매니저 인스턴스.
        validator: 3중 보안 검증기 인스턴스.
        config: 애플리케이션 경로 및 제한 설정 객체.
        verify_dns: 네트워크 요청 전 DNS 사설망 IP 검증 활성화 여부.
    """

    def __init__(
        self,
        db: DatabaseManager,
        validator: SecurityValidator | None = None,
        config: AppConfig | None = None,
        session: requests.Session | None = None,
        verify_dns: bool = True,
    ) -> None:
        """격리 다운로드 엔진을 초기화하고 필수 데이터 디렉터리를 보장합니다.

        Args:
            db: DatabaseManager 인스턴스.
            validator: 사용할 SecurityValidator. 생략 시 기본 검증기를 생성합니다.
            config: 사용할 AppConfig. 생략 시 기본 설정을 사용합니다.
            session: 테스트용 고정 requests.Session (생략 시 요청마다 스레드 안전 독립 세션 생성).
            verify_dns: DNS 사설망 IP 차단 검증 수행 여부 (기본 True).
        """
        self.db: DatabaseManager = db
        self.validator: SecurityValidator = (
            validator if validator is not None else SecurityValidator(db)
        )
        self.config: AppConfig = config if config is not None else get_default_config()
        self._injected_session: requests.Session | None = session
        self.verify_dns: bool = verify_dns
        self._lock: threading.Lock = threading.Lock()
        self._pending_conflicts: dict[str, PendingConflictJob] = {}
        ensure_data_directories(self.config)

    @contextmanager
    def _acquire_http_session(
        self,
        reuse_session: requests.Session | None = None,
    ) -> Iterator[requests.Session]:
        """다중 스레드 동시 다운로드 시 충돌하지 않도록 독립 HTTP 세션을 제공합니다.

        1회 자동 재시도 시 기존 세션을 전달받으면 쿠키를 유지한 채 그대로 재사용합니다.
        """
        if reuse_session is not None:
            yield reuse_session
            return
        if self._injected_session is not None:
            yield self._injected_session
            return

        local_session: requests.Session = requests.Session()
        local_session.headers.update({"User-Agent": DEFAULT_USER_AGENT})
        try:
            yield local_session
        finally:
            local_session.close()

    def _write_jsonl_log(self, payload: dict[str, Any]) -> Path:
        """다운로드 및 보안 검증 결과를 일자별 JSONL 로그 파일에 UTF-8로 추가 기록합니다.

        Args:
            payload: JSON 직렬화 가능한 로그 레코드 딕셔너리.

        Returns:
            기록이 완료된 JSONL 로그 파일 경로.
        """
        self.config.logs_dir.mkdir(parents=True, exist_ok=True)
        today_str: str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        log_file: Path = self.config.logs_dir / f"download_{today_str}.jsonl"

        record: dict[str, Any] = {"timestamp": _utc_now_iso(), **payload}
        with self._lock:
            with log_file.open("a", encoding="utf-8") as file_obj:
                file_obj.write(json.dumps(record, ensure_ascii=False) + "\n")
        return log_file

    def _get_mods_root(self) -> Path:
        """설정된 심즈 4 기본 Mods 폴더 경로를 검증하여 반환합니다.

        Returns:
            존재가 확인된 Mods 루트 폴더 Path.

        Raises:
            ValueError: Mods 폴더가 미설정되었거나 존재하지 않는 경우.
        """
        mods_path_str: str = self.db.get_mods_folder_path().strip()
        if not mods_path_str:
            raise ValueError("심즈 4 Mods 폴더 경로가 설정되어 있지 않습니다.")

        mods_root: Path = Path(mods_path_str).resolve()
        if not mods_root.exists() or not mods_root.is_dir():
            raise ValueError(
                f"설정된 Mods 폴더 경로가 존재하지 않습니다: {mods_root}"
            )
        return mods_root

    def _resolve_target_directory(
        self,
        sub_folder: str,
        *,
        create: bool = True,
    ) -> Path:
        """설정된 Mods 폴더와 최대 5단계 이내의 하위 폴더를 안전하게 결합합니다.

        Args:
            sub_folder: Mods 폴더 내부의 상대 하위 폴더 경로.
            create: 대상 폴더가 없을 때 자동 생성할지 여부.

        Returns:
            경로 탈출 및 5단계 깊이 검증이 완료된 최종 배치 디렉터리 경로.

        Raises:
            ValueError: Mods 폴더가 미설정되었거나 존재하지 않는 경우.
            SecurityValidationError: 하위 폴더가 5단계를 초과하거나 Mods 범위를 벗어나는 경우.
        """
        mods_root: Path = self._get_mods_root()
        validated_sub: str = validate_subfolder_relpath(
            sub_folder,
            max_depth=self.config.max_subfolder_depth,
        )
        if not validated_sub:
            return mods_root

        target_dir: Path = (mods_root / validated_sub).resolve()
        if not target_dir.is_relative_to(mods_root):
            raise SecurityValidationError(
                reason=f"하위 폴더 경로가 Mods 폴더 범위를 벗어납니다: {sub_folder}",
                stage="target_path",
            )

        if create:
            target_dir.mkdir(parents=True, exist_ok=True)
        return target_dir

    def _move_existing_file_to_backup(
        self,
        existing_file: Path,
        item_id: int,
        prefix: str = "overwrite",
    ) -> Path:
        """기존 Mods 내 .package 파일을 data/backups/ 폴더로 충돌 없이 이동 보관합니다.

        Args:
            existing_file: Mods 폴더 내에 존재하는 기존 파일 경로.
            item_id: 연관된 CC 항목 ID.
            prefix: 백업 사유 접두사 ('overwrite' 또는 'removed').

        Returns:
            data/backups/ 내부에 저장된 최종 백업 파일 경로.
        """
        self.config.backups_dir.mkdir(parents=True, exist_ok=True)
        stamp: str = _utc_compact_timestamp()
        backup_name: str = f"{prefix}_{stamp}_item{item_id}_{existing_file.name}"
        backup_dest: Path = _unique_destination_path(
            self.config.backups_dir, backup_name
        )
        shutil.move(str(existing_file), str(backup_dest))
        return backup_dest

    def backup_installed_item_files(self, item: dict[str, Any]) -> list[Path]:
        """CC 항목 삭제 시 Mods 폴더에 설치되어 있던 해당 .package 파일을 백업 폴더로 이동합니다.

        Args:
            item: 데이터베이스에서 조회한 CC 항목 딕셔너리.

        Returns:
            data/backups/ 폴더로 이동된 파일 경로 리스트.
        """
        raw_file_names: str = str(item.get("file_name") or "").strip()
        if not raw_file_names:
            return []

        try:
            mods_root: Path = self._get_mods_root()
            target_dir: Path = self._resolve_target_directory(
                str(item.get("sub_folder") or ""),
                create=False,
            )
        except (ValueError, SecurityValidationError):
            return []

        if not target_dir.exists():
            return []

        item_id: int = int(item["id"])
        moved_backups: list[Path] = []
        for part in raw_file_names.split(","):
            candidate_name: str = _sanitize_filename(part.strip(), fallback="")
            if not candidate_name or not candidate_name.lower().endswith(".package"):
                continue
            installed_path: Path = (target_dir / candidate_name).resolve()
            if (
                installed_path.is_file()
                and installed_path.is_relative_to(mods_root)
            ):
                backup_path: Path = self._move_existing_file_to_backup(
                    installed_path,
                    item_id=item_id,
                    prefix="removed",
                )
                moved_backups.append(backup_path)

        if moved_backups:
            self._write_jsonl_log(
                {
                    "event": "item_files_backed_up_on_delete",
                    "item_id": item_id,
                    "backed_up_files": [str(p) for p in moved_backups],
                }
            )
        return moved_backups

    def _download_with_redirect_validation(
        self,
        url: str,
        job_dir: Path,
        *,
        _allow_direct_retry: bool = True,
        _reuse_session: requests.Session | None = None,
    ) -> tuple[Path, str]:
        """리다이렉트 전 구간·DNS IP를 검증하며 격리 폴더로 스트리밍 다운로드합니다.

        응답 헤더나 URL에 확장자가 없는 경우, 다운로드된 격리 파일의 매직 넘버(DBPF/PK)를
        확인하여 .package 또는 .zip 확장자를 안전하게 보정합니다.
        구글 드라이브 파일 보기 링크(/file/d/<id>/view 등)는 직접 다운로드 주소(/uc?export=download)로
        자동 변환하며, SimFileShare 안내 페이지(?dl), 구글 드라이브 대용량 바이러스 검사 확인 페이지,
        또는 MediaFire 파일 안내 HTML 페이지가 반환된 경우에는 동일 HTTP 세션(쿠키)을 유지한 채
        보안 검증을 거쳐 1회 자동 재시도합니다.

        Args:
            url: 최초 다운로드 URL.
            job_dir: 임시 격리 작업 디렉터리 경로.
            _allow_direct_retry: SimFileShare·구글 드라이브·MediaFire 직접 링크 1회 재시도 허용 여부.
            _reuse_session: 1회 자동 재시도 시 쿠키를 이어받기 위해 재사용할 기존 HTTP 세션.

        Returns:
            (격리 폴더에 저장된 파일 경로, 최종 목적지 URL) 튜플.

        Raises:
            UrlSecurityError: URL, 리다이렉트 목적지 또는 서버 IP가 보안 정책을 위반한 경우.
            requests.RequestException: HTTP 통신 실패 시.
            SecurityValidationError: 다운로드 크기가 최대 허용 용량을 초과한 경우.
        """
        current_url: str = self.validator.validate_url(
            url, verify_dns=self.verify_dns
        )
        if is_patreon_post_url(current_url):
            raise DownloadResponseError(
                PATREON_POST_DOWNLOAD_URL_GUIDE,
                final_url=current_url,
            )
        if is_google_drive_folder_url(current_url):
            raise DownloadResponseError(
                GOOGLE_DRIVE_FOLDER_URL_GUIDE,
                final_url=current_url,
            )
        if is_mediafire_folder_url(current_url):
            raise DownloadResponseError(
                MEDIAFIRE_FOLDER_URL_GUIDE,
                final_url=current_url,
            )
        gdrive_direct_url: str | None = _build_google_drive_direct_download_url(
            current_url
        )
        if gdrive_direct_url is not None:
            current_url = self.validator.validate_url(
                gdrive_direct_url, verify_dns=self.verify_dns
            )
        visited_urls: list[str] = [current_url]
        max_download_bytes: int = self.db.get_max_zip_size_mb() * BYTES_PER_MEGABYTE
        retry_direct_url: str | None = None

        with self._acquire_http_session(_reuse_session) as session:
            response: requests.Response | None = None
            for _ in range(MAX_REDIRECT_HOPS + 1):
                response = session.get(
                    current_url,
                    stream=True,
                    timeout=self.config.request_timeout_seconds,
                    allow_redirects=False,
                )
                if self.verify_dns:
                    try:
                        _verify_connected_peer_ip(response)
                    except Exception:
                        response.close()
                        raise

                if response.status_code in REDIRECT_STATUS_CODES:
                    location: str | None = response.headers.get("Location")
                    response.close()
                    if not location:
                        raise UrlSecurityError(
                            "리다이렉트 응답에 이동할 Location 헤더가 누락되었습니다."
                        )
                    next_url: str = urljoin(current_url, location.strip())
                    current_host: str = (
                        (urlparse(current_url).hostname or "").strip().lower().rstrip(".")
                    )
                    if current_host in GOOGLE_DRIVE_HOSTS and _is_google_accounts_url(
                        next_url
                    ):
                        raise DownloadResponseError(
                            GOOGLE_DRIVE_LOGIN_REQUIRED_GUIDE,
                            final_url=next_url,
                        )
                    current_url = self.validator.validate_url(
                        next_url, verify_dns=self.verify_dns
                    )
                    if is_patreon_post_url(current_url):
                        raise DownloadResponseError(
                            PATREON_POST_DOWNLOAD_URL_GUIDE,
                            final_url=current_url,
                        )
                    if is_google_drive_folder_url(current_url):
                        raise DownloadResponseError(
                            GOOGLE_DRIVE_FOLDER_URL_GUIDE,
                            final_url=current_url,
                        )
                    if is_mediafire_folder_url(current_url):
                        raise DownloadResponseError(
                            MEDIAFIRE_FOLDER_URL_GUIDE,
                            final_url=current_url,
                        )
                    redirected_gdrive_direct: str | None = (
                        _build_google_drive_direct_download_url(current_url)
                    )
                    if redirected_gdrive_direct is not None:
                        current_url = self.validator.validate_url(
                            redirected_gdrive_direct, verify_dns=self.verify_dns
                        )
                    visited_urls.append(current_url)
                    continue

                break
            else:
                raise UrlSecurityError(
                    f"리다이렉트 허용 횟수({MAX_REDIRECT_HOPS}회)를 초과했습니다."
                )

            assert response is not None
            try:
                response.raise_for_status()
                final_url: str = self.validator.validate_redirect_chain(
                    visited_urls, verify_dns=self.verify_dns
                )
                filename, has_explicit_ext = _extract_filename_from_response(
                    response, final_url
                )
                content_type: str = response.headers.get("Content-Type", "")
                staged_file: Path = job_dir / filename

                downloaded_bytes: int = 0
                with staged_file.open("wb") as file_obj:
                    for chunk in response.iter_content(
                        chunk_size=self.config.download_chunk_size_bytes
                    ):
                        if not chunk:
                            continue
                        downloaded_bytes += len(chunk)
                        if downloaded_bytes > max_download_bytes:
                            file_obj.close()
                            if staged_file.exists():
                                staged_file.unlink()
                            raise SecurityValidationError(
                                reason=(
                                    f"다운로드 파일 크기가 허용 제한"
                                    f"({self.db.get_max_zip_size_mb()}MB)을 초과했습니다."
                                ),
                                stage="download_size",
                            )
                        file_obj.write(chunk)

                has_allowed_or_missing_ext: bool = (
                    not has_explicit_ext
                    or staged_file.suffix.lower() in ALLOWED_DOWNLOAD_EXTENSIONS
                )

                if downloaded_bytes == 0 and has_allowed_or_missing_ext:
                    if staged_file.exists():
                        staged_file.unlink()
                    raise DownloadResponseError(
                        "서버에서 빈 응답(0바이트)을 반환했습니다. "
                        "일시적인 서버 오류일 수 있으니 잠시 후 다시 시도해 주세요.",
                        content_type=content_type,
                        final_url=final_url,
                    )

                detected_ext: str | None = detect_extension_by_magic(staged_file)
                # URL 및 헤더에 확장자가 전혀 없었던 경우에만 매직 넘버 기반 확장자 보정
                if not has_explicit_ext and detected_ext is not None:
                    corrected_file: Path = job_dir / f"{staged_file.name}{detected_ext}"
                    staged_file.rename(corrected_file)
                    staged_file = corrected_file

                # 허용 확장자(또는 확장자 미지정) 요청에서 실제 본문이 HTML 웹페이지인 경우에만 실패 사유로 안내
                if (
                    detected_ext is None
                    and has_allowed_or_missing_ext
                    and (
                        _looks_like_html_document(staged_file)
                        or (not has_explicit_ext and _is_html_content_type(content_type))
                    )
                ):
                    if _allow_direct_retry:
                        candidate_retry_url: str | None = (
                            _build_simfileshare_direct_download_url(final_url)
                            or _extract_google_drive_confirm_url(staged_file, final_url)
                            or _extract_mediafire_direct_download_url(
                                staged_file, final_url
                            )
                        )
                        if candidate_retry_url is not None:
                            if staged_file.exists():
                                staged_file.unlink()
                            # 현재 응답/세션을 닫은 뒤 블록 밖에서 직접 다운로드 주소로 1회 재시도
                            retry_direct_url = candidate_retry_url

                    if retry_direct_url is None:
                        response_title, response_preview = _extract_html_diagnostics(
                            staged_file
                        )
                        if staged_file.exists():
                            staged_file.unlink()
                        raise DownloadResponseError(
                            "서버가 파일 대신 웹페이지(HTML)를 반환했습니다. "
                            "일시적인 서버 과부하·접근 제한이거나 직접 다운로드 링크가 아닐 수 있으니 "
                            "잠시 후 다시 시도하거나 링크를 확인해 주세요.",
                            content_type=content_type,
                            response_title=response_title,
                            response_preview=response_preview,
                            final_url=final_url,
                        )
                else:
                    return staged_file, final_url
            finally:
                response.close()

            if retry_direct_url is not None:
                return self._download_with_redirect_validation(
                    url=retry_direct_url,
                    job_dir=job_dir,
                    _allow_direct_retry=False,
                    _reuse_session=session,
                )

        raise DownloadResponseError(
            "다운로드 응답을 처리하지 못했습니다.",
            final_url=current_url,
        )

    def _deploy_staged_files(
        self,
        *,
        item_id: int,
        download_url: str,
        final_url: str | None,
        target_dir: Path,
        staged_files: list[tuple[Path, str]],
        file_hash: str,
        is_duplicate: bool,
        conflict_action: str | None = None,
        custom_names: dict[str, str] | None = None,
    ) -> DownloadResult:
        """검증된 격리 파일들을 선택된 충돌 정책에 맞춰 Mods 대상 폴더로 배치합니다."""
        mods_root: Path = self._get_mods_root()
        effective_custom_names: dict[str, str] = custom_names or {}
        saved_files: list[Path] = []
        backed_up_files: list[Path] = []

        for verified_file, base_safe_name in staged_files:
            existing_dest: Path = (target_dir / base_safe_name).resolve()
            has_conflict: bool = existing_dest.exists()

            if not has_conflict:
                _atomic_cross_drive_replace(verified_file, existing_dest)
                saved_files.append(existing_dest)
                continue

            action: str = conflict_action or CONFLICT_BACKUP_OVERWRITE

            if action == CONFLICT_BACKUP_OVERWRITE:
                backup_path: Path = self._move_existing_file_to_backup(
                    existing_dest, item_id=item_id, prefix="overwrite"
                )
                backed_up_files.append(backup_path)
                _atomic_cross_drive_replace(verified_file, existing_dest)
                saved_files.append(existing_dest)

            elif action == CONFLICT_REPLACE_OVERWRITE:
                _atomic_cross_drive_replace(verified_file, existing_dest)
                saved_files.append(existing_dest)

            elif action in {CONFLICT_RENAME_KEEP, CONFLICT_RENAME_REMOVE_OLD}:
                requested_raw: str = effective_custom_names.get(base_safe_name, "").strip()
                if requested_raw:
                    desired_name: str = _ensure_package_filename(
                        requested_raw, default_stem=Path(base_safe_name).stem
                    )
                else:
                    desired_name = _unique_destination_path(
                        target_dir, base_safe_name
                    ).name

                if action == CONFLICT_RENAME_KEEP:
                    # 기존 파일을 보존해야 하므로 새 이름도 겹치면 안전하게 고유 번호 부여
                    final_dest: Path = _unique_destination_path(
                        target_dir, desired_name
                    ).resolve()
                    _atomic_cross_drive_replace(verified_file, final_dest)
                    saved_files.append(final_dest)
                else:
                    # 새 이름으로 저장한 뒤 기존 충돌 파일 제거
                    candidate_dest: Path = (target_dir / desired_name).resolve()
                    if candidate_dest != existing_dest and candidate_dest.exists():
                        candidate_dest = _unique_destination_path(
                            target_dir, desired_name
                        ).resolve()
                    _atomic_cross_drive_replace(verified_file, candidate_dest)
                    if (
                        existing_dest != candidate_dest
                        and existing_dest.is_file()
                        and existing_dest.is_relative_to(mods_root)
                    ):
                        existing_dest.unlink()
                    saved_files.append(candidate_dest)

            else:
                raise ValueError(f"지원하지 않는 파일 충돌 처리 방식입니다: {action}")

        saved_names_summary: str = ", ".join(path.name for path in saved_files)
        self.db.update_cc_item_status(
            item_id=item_id,
            status="completed",
            file_name=saved_names_summary,
            file_hash=file_hash,
        )

        success_msg: str = f"다운로드 및 보안 검증 완료 ({len(saved_files)}개 파일 배치)"
        if backed_up_files:
            success_msg += f" [기존 파일 {len(backed_up_files)}개 백업 보관]"
        if is_duplicate:
            success_msg += " [참고: 다른 항목과 동일 SHA-256 해시]"

        self._write_jsonl_log(
            {
                "event": "download_completed",
                "item_id": item_id,
                "download_url": download_url,
                "final_url": final_url,
                "status": "completed",
                "stage": "completed",
                "conflict_action": conflict_action,
                "file_hash": file_hash,
                "is_duplicate": is_duplicate,
                "saved_files": [str(path) for path in saved_files],
                "backed_up_files": [str(path) for path in backed_up_files],
                "reason": success_msg,
            }
        )

        return DownloadResult(
            item_id=item_id,
            status="completed",
            message=success_msg,
            saved_files=saved_files,
            backed_up_files=backed_up_files,
            file_hash=file_hash,
            is_duplicate=is_duplicate,
            final_url=final_url,
            stage="completed",
        )

    def resolve_conflict(
        self,
        conflict_token: str,
        action: str,
        custom_names: dict[str, str] | None = None,
    ) -> DownloadResult:
        """대기 중인 동일 파일명 충돌 작업에 대해 사용자의 4가지 선택 중 하나를 적용해 완료합니다.

        Args:
            conflict_token: download_item이 반환한 충돌 대기 토큰.
            action: 'backup_overwrite', 'replace_overwrite', 'rename_keep', 'rename_remove_old' 중 하나.
            custom_names: {원본 파일명: 사용자가 입력한 새 파일명} 매핑 딕셔너리 (선택).

        Returns:
            최종 배치 완료 또는 실패 결과를 담은 DownloadResult 객체.
        """
        cleaned_action: str = (action or "").strip()
        if cleaned_action not in VALID_CONFLICT_ACTIONS:
            return DownloadResult(
                item_id=0,
                status="failed",
                message=f"유효하지 않은 충돌 해결 선택지입니다: {action}",
                stage="conflict",
            )

        with self._lock:
            pending: PendingConflictJob | None = self._pending_conflicts.pop(
                conflict_token, None
            )

        if pending is None:
            return DownloadResult(
                item_id=0,
                status="failed",
                message="충돌 대기 시간이 만료되었거나 이미 처리된 다운로드 작업입니다.",
                stage="conflict",
            )

        try:
            return self._deploy_staged_files(
                item_id=pending.item_id,
                download_url=pending.download_url,
                final_url=pending.final_url,
                target_dir=pending.target_dir,
                staged_files=pending.staged_files,
                file_hash=pending.file_hash,
                is_duplicate=pending.is_duplicate,
                conflict_action=cleaned_action,
                custom_names=custom_names,
            )
        except Exception as err:
            self.db.update_cc_item_status(item_id=pending.item_id, status="failed")
            error_msg: str = str(err) or type(err).__name__
            self._write_jsonl_log(
                {
                    "event": "conflict_resolution_failed",
                    "item_id": pending.item_id,
                    "status": "failed",
                    "stage": "conflict",
                    "reason": error_msg,
                }
            )
            return DownloadResult(
                item_id=pending.item_id,
                status="failed",
                message=error_msg,
                final_url=pending.final_url,
                stage="conflict",
            )
        finally:
            _cleanup_staging_job_dir(pending.job_dir, self.config.staging_dir)

    def cancel_conflict(self, conflict_token: str) -> bool:
        """사용자가 파일 충돌 선택 모달을 취소했을 때 격리 폴더를 정리하고 대기 작업을 해제합니다.

        Args:
            conflict_token: 취소할 충돌 대기 토큰.

        Returns:
            취소 및 정리가 수행되었으면 True, 해당 토큰이 없으면 False.
        """
        with self._lock:
            pending: PendingConflictJob | None = self._pending_conflicts.pop(
                conflict_token, None
            )
        if pending is None:
            return False

        _cleanup_staging_job_dir(pending.job_dir, self.config.staging_dir)
        return True

    def download_item(
        self,
        item_id: int,
        conflict_action: str | None = None,
        custom_names: dict[str, str] | None = None,
    ) -> DownloadResult:
        """등록된 CC 항목 1건을 격리 다운로드·3중 보안 검증 후 최종 폴더로 배치합니다.

        conflict_action이 지정되지 않은 상태에서 Mods 대상 폴더에 동일 이름의 파일이 있으면
        즉시 덮어쓰지 않고 status='conflict'와 conflict_token을 반환하여 사용자 선택을 요청합니다.

        Args:
            item_id: 다운로드할 cc_items 테이블의 항목 ID.
            conflict_action: 사전 지정된 파일 충돌 처리 방식 (생략 시 충돌 감지 후 사용자에게 질의).
            custom_names: 다른 이름으로 저장 시 사용할 파일명 매핑 (선택).

        Returns:
            처리 상태, 최종 저장 파일 목록, 해시, 충돌 정보를 담은 DownloadResult 객체.
        """
        item: dict[str, Any] | None = self.db.get_cc_item_by_id(item_id)
        if item is None:
            message: str = f"ID {item_id}에 해당하는 CC 항목을 찾을 수 없습니다."
            self._write_jsonl_log(
                {
                    "event": "download_failed",
                    "item_id": item_id,
                    "status": "failed",
                    "stage": "lookup",
                    "reason": message,
                }
            )
            return DownloadResult(
                item_id=item_id,
                status="failed",
                message=message,
                stage="lookup",
            )

        previous_status: str = str(item.get("status") or "pending")
        if previous_status == "downloading":
            previous_status = "pending"

        download_url: str = str(item["download_url"])
        sub_folder: str = str(item.get("sub_folder") or "")
        job_dir: Path = (
            self.config.staging_dir / f"job_{item_id}_{uuid.uuid4().hex[:8]}"
        )
        final_url: str | None = None
        keep_staging_for_conflict: bool = False

        self.db.update_cc_item_status(item_id, "downloading")

        try:
            target_dir: Path = self._resolve_target_directory(sub_folder)
            job_dir.mkdir(parents=True, exist_ok=True)

            # 1단계: URL/리다이렉트/DNS 검증 및 임시 격리 폴더 다운로드
            staged_file, final_url = self._download_with_redirect_validation(
                url=download_url,
                job_dir=job_dir,
            )

            # 2단계: 확장자(.package/.zip), 매직 넘버, SHA-256 해시 및 타 항목 중복 여부 검증
            integrity: FileIntegrityResult = self.validator.validate_file_integrity(
                staged_file,
                allow_archive=True,
                check_duplicate=True,
                delete_on_fail=True,
                exclude_item_id=item_id,
            )

            # 3단계: .zip인 경우 Zip Slip/Zip Bomb/.ts4script 차단하며 격리 폴더 내부에 해제
            files_to_deploy: list[Path]
            if integrity.extension == ".zip":
                extract_dir: Path = job_dir / "extracted"
                files_to_deploy = self.validator.safe_extract_zip(
                    zip_path=staged_file,
                    extract_root=extract_dir,
                )
                if not files_to_deploy:
                    raise ValueError(
                        "ZIP 압축 파일 내부에 허용된 심즈 4 CC(.package) 파일이 없습니다."
                    )
            else:
                files_to_deploy = [staged_file]

            # 동일 압축 파일 내 파일명 중복 방지를 위해 배치 후보 이름 정규화
            staged_pairs: list[tuple[Path, str]] = []
            seen_names_in_pack: set[str] = set()
            for verified_file in files_to_deploy:
                safe_name: str = _ensure_package_filename(verified_file.name)
                lower_key: str = safe_name.lower()
                if lower_key in seen_names_in_pack:
                    stem: str = Path(safe_name).stem
                    idx: int = 1
                    while f"{stem}_{idx}.package".lower() in seen_names_in_pack:
                        idx += 1
                    safe_name = f"{stem}_{idx}.package"
                    lower_key = safe_name.lower()
                seen_names_in_pack.add(lower_key)
                staged_pairs.append((verified_file, safe_name))

            # 대상 폴더 내 동일 파일명 충돌 감지
            conflicts: list[dict[str, str]] = []
            for _, safe_name in staged_pairs:
                candidate_dest: Path = target_dir / safe_name
                if candidate_dest.exists():
                    suggested_name: str = _unique_destination_path(
                        target_dir, safe_name
                    ).name
                    conflicts.append(
                        {
                            "original_name": safe_name,
                            "suggested_name": suggested_name,
                        }
                    )

            if conflicts and conflict_action is None:
                token: str = uuid.uuid4().hex
                pending_job = PendingConflictJob(
                    token=token,
                    item_id=item_id,
                    download_url=download_url,
                    final_url=final_url,
                    job_dir=job_dir,
                    target_dir=target_dir,
                    staged_files=staged_pairs,
                    conflicts=conflicts,
                    file_hash=integrity.file_hash,
                    is_duplicate=integrity.is_duplicate,
                )
                with self._lock:
                    self._pending_conflicts[token] = pending_job
                keep_staging_for_conflict = True
                self.db.update_cc_item_status(item_id=item_id, status=previous_status)
                conflict_names_str: str = ", ".join(
                    c["original_name"] for c in conflicts
                )
                return DownloadResult(
                    item_id=item_id,
                    status="conflict",
                    message=f"동일한 이름의 파일({conflict_names_str})이 이미 존재합니다. 처리 방식을 선택해 주세요.",
                    file_hash=integrity.file_hash,
                    is_duplicate=integrity.is_duplicate,
                    final_url=final_url,
                    stage="conflict",
                    conflict_token=token,
                    conflicts=conflicts,
                )

            return self._deploy_staged_files(
                item_id=item_id,
                download_url=download_url,
                final_url=final_url,
                target_dir=target_dir,
                staged_files=staged_pairs,
                file_hash=integrity.file_hash,
                is_duplicate=integrity.is_duplicate,
                conflict_action=conflict_action,
                custom_names=custom_names,
            )

        except SecurityValidationError as sec_err:
            _cleanup_staging_job_dir(job_dir, self.config.staging_dir)
            self.db.update_cc_item_status(item_id=item_id, status="blocked")
            self._write_jsonl_log(
                {
                    "event": "security_blocked",
                    "item_id": item_id,
                    "download_url": download_url,
                    "final_url": final_url,
                    "status": "blocked",
                    "stage": sec_err.stage,
                    "reason": sec_err.reason,
                }
            )
            return DownloadResult(
                item_id=item_id,
                status="blocked",
                message=sec_err.reason,
                final_url=final_url,
                stage=sec_err.stage,
            )

        except DownloadResponseError as resp_err:
            _cleanup_staging_job_dir(job_dir, self.config.staging_dir)
            self.db.update_cc_item_status(item_id=item_id, status="failed")
            resolved_final_url: str | None = resp_err.final_url or final_url
            self._write_jsonl_log(
                {
                    "event": "download_failed",
                    "item_id": item_id,
                    "download_url": download_url,
                    "final_url": resolved_final_url,
                    "status": "failed",
                    "stage": resp_err.stage,
                    "content_type": resp_err.content_type,
                    "response_title": resp_err.response_title,
                    "response_preview": resp_err.response_preview,
                    "reason": resp_err.reason,
                }
            )
            return DownloadResult(
                item_id=item_id,
                status="failed",
                message=resp_err.reason,
                final_url=resolved_final_url,
                stage=resp_err.stage,
            )

        except Exception as err:
            _cleanup_staging_job_dir(job_dir, self.config.staging_dir)
            self.db.update_cc_item_status(item_id=item_id, status="failed")
            error_msg: str = str(err) or type(err).__name__
            self._write_jsonl_log(
                {
                    "event": "download_failed",
                    "item_id": item_id,
                    "download_url": download_url,
                    "final_url": final_url,
                    "status": "failed",
                    "stage": "runtime",
                    "reason": error_msg,
                }
            )
            return DownloadResult(
                item_id=item_id,
                status="failed",
                message=error_msg,
                final_url=final_url,
                stage="runtime",
            )

        finally:
            if not keep_staging_for_conflict:
                _cleanup_staging_job_dir(job_dir, self.config.staging_dir)
