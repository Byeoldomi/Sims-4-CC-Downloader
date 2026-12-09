"""Sims 4 CC Downloader의 격리 다운로드 엔진 모듈.

모든 파일은 먼저 data/staging/ 임시 격리 폴더로 다운로드한 뒤,
security.py의 1~3단계 보안 검증을 모두 통과한 파일만 지정된 Mods 폴더 또는
사용자 지정 하위 폴더(sub_folder)로 안전하게 이동합니다.
검증 실패 시 임시 파일을 즉시 삭제하고 cc_items 상태를 갱신하며,
모든 성공·실패·보안 차단 내역을 data/logs/에 JSONL 형식으로 기록합니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
from typing import Any
import unicodedata
from urllib.parse import unquote, urljoin, urlparse
import uuid

import requests

from src.core.security import (
    FileIntegrityResult,
    SecurityValidationError,
    SecurityValidator,
    UrlSecurityError,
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

# 파일명 금지 문자 치환 패턴 (Windows 파일시스템 기준)
INVALID_FILENAME_PATTERN: re.Pattern[str] = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _utc_now_iso() -> str:
    """현재 UTC 시각을 ISO 8601 문자열로 반환합니다.

    Returns:
        예: '2026-12-09T04:30:00Z' 형태의 UTC 타임스탬프 문자열.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_filename(raw_name: str, fallback: str = "downloaded_cc.package") -> str:
    """원본 파일명에서 경로 구분자와 금지 문자를 제거하고 NFC 정규화를 적용합니다.

    Args:
        raw_name: HTTP 헤더 또는 URL에서 추출한 원본 파일명.
        fallback: 파일명이 비어 있을 때 사용할 기본 파일명.

    Returns:
        Windows 환경에서 안전하게 사용할 수 있는 정규화된 파일명.
    """
    base_name: str = Path(unquote(raw_name)).name
    normalized: str = unicodedata.normalize("NFC", base_name).strip()
    cleaned: str = INVALID_FILENAME_PATTERN.sub("_", normalized).strip(". ")
    return cleaned if cleaned else fallback


def _extract_filename_from_response(
    response: requests.Response,
    final_url: str,
) -> str:
    """HTTP 응답 헤더(Content-Disposition) 또는 최종 URL 경로에서 파일명을 추출합니다.

    Args:
        response: HTTP 응답 객체.
        final_url: 리다이렉트 추적 완료 후의 최종 목적지 URL.

    Returns:
        정규화되고 안전한 파일명 문자열.
    """
    content_disposition: str = response.headers.get("Content-Disposition", "")
    if content_disposition:
        # RFC 5987 filename*=UTF-8''... 우선 탐색
        utf8_match = re.search(
            r"filename\*\s*=\s*(?:UTF-8''|utf-8'')([^;]+)", content_disposition
        )
        if utf8_match:
            return _sanitize_filename(utf8_match.group(1).strip().strip('"'))

        plain_match = re.search(r'filename\s*=\s*"?([^";]+)"?', content_disposition)
        if plain_match:
            return _sanitize_filename(plain_match.group(1).strip())

    url_path: str = urlparse(final_url).path
    url_filename: str = Path(unquote(url_path)).name
    return _sanitize_filename(url_filename)


def _unique_destination_path(target_dir: Path, filename: str) -> Path:
    """목적지 폴더에 동일 파일명이 이미 있으면 덮어쓰지 않도록 고유 경로를 생성합니다.

    Args:
        target_dir: 최종 배치 대상 디렉터리 경로.
        filename: 배치할 파일명.

    Returns:
        기존 파일과 충돌하지 않는 최종 경로.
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
class DownloadResult:
    """단일 CC 항목의 다운로드 및 보안 검증 처리 결과를 담는 불변 데이터클래스.

    Attributes:
        item_id: 처리 대상 CC 항목의 데이터베이스 ID.
        status: 최종 상태 ('completed', 'blocked', 'failed').
        message: 사용자에게 표시할 결과 요약 메시지.
        saved_files: 최종적으로 Mods 폴더에 배치된 파일 경로 리스트.
        file_hash: 검증 완료된 다운로드 파일의 SHA-256 해시.
        is_duplicate: 기존 DB에 동일 해시 파일이 이미 존재했는지 여부.
        final_url: 리다이렉트 완료 후 최종 다운로드 URL.
        stage: 차단 또는 실패가 발생한 단계 이름.
    """

    item_id: int
    status: str
    message: str
    saved_files: list[Path] = field(default_factory=list)
    file_hash: str | None = None
    is_duplicate: bool = False
    final_url: str | None = None
    stage: str = "completed"


class DownloadEngine:
    """임시 격리 다운로드, 3중 보안 검증, 최종 배치 및 JSONL 로깅을 총괄하는 엔진.

    Attributes:
        db: 데이터베이스 매니저 인스턴스.
        validator: 3중 보안 검증기 인스턴스.
        config: 애플리케이션 경로 및 제한 설정 객체.
        session: HTTP 요청에 사용할 requests.Session 객체.
    """

    def __init__(
        self,
        db: DatabaseManager,
        validator: SecurityValidator | None = None,
        config: AppConfig | None = None,
        session: requests.Session | None = None,
    ) -> None:
        """격리 다운로드 엔진을 초기화하고 필수 데이터 디렉터리를 보장합니다.

        Args:
            db: DatabaseManager 인스턴스.
            validator: 사용할 SecurityValidator. 생략 시 기본 검증기를 생성합니다.
            config: 사용할 AppConfig. 생략 시 기본 설정을 사용합니다.
            session: HTTP 통신용 requests.Session. 테스트 시 모의 세션 주입 가능.
        """
        self.db: DatabaseManager = db
        self.validator: SecurityValidator = (
            validator if validator is not None else SecurityValidator(db)
        )
        self.config: AppConfig = config if config is not None else get_default_config()
        self.session: requests.Session = (
            session if session is not None else requests.Session()
        )
        ensure_data_directories(self.config)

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
        with log_file.open("a", encoding="utf-8") as file_obj:
            file_obj.write(json.dumps(record, ensure_ascii=False) + "\n")
        return log_file

    def _resolve_target_directory(self, sub_folder: str) -> Path:
        """설정된 Mods 폴더와 사용자 지정 하위 폴더를 안전하게 결합하여 반환합니다.

        Args:
            sub_folder: Mods 폴더 내부의 상대 하위 폴더 경로.

        Returns:
            경로 탈출 검증이 완료된 최종 배치 디렉터리 경로.

        Raises:
            ValueError: Mods 폴더가 미설정되었거나 존재하지 않는 경우.
            SecurityValidationError: sub_folder가 Mods 폴더 상위로 탈출하려는 경우.
        """
        mods_path_str: str = self.db.get_mods_folder_path().strip()
        if not mods_path_str:
            raise ValueError("심즈 4 Mods 폴더 경로가 설정되어 있지 않습니다.")

        mods_root: Path = Path(mods_path_str).resolve()
        if not mods_root.exists() or not mods_root.is_dir():
            raise ValueError(
                f"설정된 Mods 폴더 경로가 존재하지 않습니다: {mods_root}"
            )

        cleaned_sub: str = unicodedata.normalize("NFC", sub_folder).strip()
        if not cleaned_sub:
            return mods_root

        normalized_sub: str = cleaned_sub.replace("\\", "/")
        if normalized_sub.startswith("/") or (
            len(normalized_sub) >= 2 and normalized_sub[1] == ":"
        ):
            raise SecurityValidationError(
                reason=f"하위 폴더에 절대 경로를 지정할 수 없습니다: {sub_folder}",
                stage="target_path",
            )

        target_dir: Path = (mods_root / normalized_sub).resolve()
        if not target_dir.is_relative_to(mods_root):
            raise SecurityValidationError(
                reason=f"하위 폴더 경로가 Mods 폴더 범위를 벗어납니다: {sub_folder}",
                stage="target_path",
            )

        target_dir.mkdir(parents=True, exist_ok=True)
        return target_dir

    def _download_with_redirect_validation(
        self,
        url: str,
        job_dir: Path,
    ) -> tuple[Path, str]:
        """리다이렉트 전 구간과 최종 URL을 검증하며 격리 폴더로 스트리밍 다운로드합니다.

        Args:
            url: 최초 다운로드 URL.
            job_dir: 임시 격리 작업 디렉터리 경로.

        Returns:
            (격리 폴더에 저장된 파일 경로, 최종 목적지 URL) 튜플.

        Raises:
            UrlSecurityError: 최초 URL 또는 리다이렉트 목적지가 보안 정책을 위반한 경우.
            requests.RequestException: HTTP 통신 실패 시.
            SecurityValidationError: 다운로드 크기가 최대 허용 용량을 초과한 경우.
        """
        current_url: str = self.validator.validate_url(url)
        visited_urls: list[str] = [current_url]

        max_download_bytes: int = self.db.get_max_zip_size_mb() * BYTES_PER_MEGABYTE
        response: requests.Response | None = None

        for _ in range(MAX_REDIRECT_HOPS + 1):
            response = self.session.get(
                current_url,
                stream=True,
                timeout=self.config.request_timeout_seconds,
                allow_redirects=False,
            )

            if response.status_code in REDIRECT_STATUS_CODES:
                location: str | None = response.headers.get("Location")
                response.close()
                if not location:
                    raise UrlSecurityError(
                        "리다이렉트 응답에 이동할 Location 헤더가 누락되었습니다."
                    )
                next_url: str = urljoin(current_url, location.strip())
                current_url = self.validator.validate_url(next_url)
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
            final_url: str = self.validator.validate_redirect_chain(visited_urls)
            filename: str = _extract_filename_from_response(response, final_url)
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

            return staged_file, final_url
        finally:
            response.close()

    def download_item(self, item_id: int) -> DownloadResult:
        """등록된 CC 항목 1건을 격리 다운로드·3중 보안 검증 후 최종 폴더로 이동합니다.

        Args:
            item_id: 다운로드할 cc_items 테이블의 항목 ID.

        Returns:
            처리 상태, 최종 저장 파일 목록, 해시, 메시지를 담은 DownloadResult 객체.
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

        download_url: str = str(item["download_url"])
        sub_folder: str = str(item.get("sub_folder") or "")
        job_dir: Path = (
            self.config.staging_dir / f"job_{item_id}_{uuid.uuid4().hex[:8]}"
        )
        final_url: str | None = None

        self.db.update_cc_item_status(item_id, "downloading")

        try:
            target_dir: Path = self._resolve_target_directory(sub_folder)
            job_dir.mkdir(parents=True, exist_ok=True)

            # 1단계: URL/리다이렉트 검증 및 임시 격리 폴더 다운로드
            staged_file, final_url = self._download_with_redirect_validation(
                url=download_url,
                job_dir=job_dir,
            )

            # 2단계: 확장자, 매직 넘버, SHA-256 해시 및 중복 여부 검증
            integrity: FileIntegrityResult = self.validator.validate_file_integrity(
                staged_file,
                allow_archive=True,
                check_duplicate=True,
                delete_on_fail=True,
            )

            # 3단계: .zip인 경우 Zip Slip/Zip Bomb 방어하며 격리 폴더 내부에 해제
            files_to_deploy: list[Path]
            if integrity.extension == ".zip":
                extract_dir: Path = job_dir / "extracted"
                files_to_deploy = self.validator.safe_extract_zip(
                    zip_path=staged_file,
                    extract_root=extract_dir,
                )
                if not files_to_deploy:
                    raise ValueError(
                        "ZIP 압축 파일 내부에 허용된 심즈 4 CC(.package, .ts4script) 파일이 없습니다."
                    )
            else:
                files_to_deploy = [staged_file]

            # 검증을 모두 통과한 파일만 최종 Mods(또는 하위) 폴더로 이동
            saved_files: list[Path] = []
            for verified_file in files_to_deploy:
                safe_name: str = _sanitize_filename(verified_file.name)
                dest_path: Path = _unique_destination_path(target_dir, safe_name)
                shutil.move(str(verified_file), str(dest_path))
                saved_files.append(dest_path)

            saved_names_summary: str = ", ".join(path.name for path in saved_files)
            self.db.update_cc_item_status(
                item_id=item_id,
                status="completed",
                file_name=saved_names_summary,
                file_hash=integrity.file_hash,
            )

            success_msg: str = (
                f"다운로드 및 보안 검증 완료 ({len(saved_files)}개 파일 배치)"
            )
            if integrity.is_duplicate:
                success_msg += " [참고: 동일 SHA-256 해시 이력 존재]"

            self._write_jsonl_log(
                {
                    "event": "download_completed",
                    "item_id": item_id,
                    "download_url": download_url,
                    "final_url": final_url,
                    "status": "completed",
                    "stage": "completed",
                    "file_hash": integrity.file_hash,
                    "is_duplicate": integrity.is_duplicate,
                    "saved_files": [str(path) for path in saved_files],
                    "reason": success_msg,
                }
            )

            return DownloadResult(
                item_id=item_id,
                status="completed",
                message=success_msg,
                saved_files=saved_files,
                file_hash=integrity.file_hash,
                is_duplicate=integrity.is_duplicate,
                final_url=final_url,
                stage="completed",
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
            _cleanup_staging_job_dir(job_dir, self.config.staging_dir)
