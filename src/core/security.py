"""Sims 4 CC Downloader의 3중 보안 검증 모듈.

1단계(URL 및 네트워크 검증), 2단계(파일 형식·매직 넘버·SHA-256 무결성 검증),
3단계(Zip Slip 및 Zip Bomb 압축 해제 방어)를 수행합니다.
유료 결제 벽(Paywall) 우회나 비공식 재배포 사이트 지원 로직은 일절 포함하지 않습니다.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
from pathlib import Path
from typing import Any
import unicodedata
from urllib.parse import ParseResult, urlparse
import zipfile

from src.storage.config import (
    ALLOWED_ARCHIVE_EXTENSIONS,
    ALLOWED_CC_EXTENSIONS,
    BYTES_PER_MEGABYTE,
)
from src.storage.database import DatabaseManager

# 허용 및 차단 확장자 정의
ALLOWED_DOWNLOAD_EXTENSIONS: frozenset[str] = (
    ALLOWED_CC_EXTENSIONS | ALLOWED_ARCHIVE_EXTENSIONS
)
BLOCKED_EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".msi",
        ".msp",
        ".scr",
        ".com",
        ".pif",
        ".dll",
        ".cpl",
        ".hta",
        ".sh",
        ".jar",
    }
)

# 파일 앞부분 고유 이진 서명(매직 넘버) 정의
MAGIC_NUMBER_DBPF: bytes = b"\x44\x42\x50\x46"  # 'DBPF' (.package)
MAGIC_NUMBER_ZIP_PK: bytes = b"\x50\x4b\x03\x04"  # 'PK\x03\x04' (.zip, .ts4script)

EXTENSION_MAGIC_MAP: dict[str, bytes] = {
    ".package": MAGIC_NUMBER_DBPF,
    ".zip": MAGIC_NUMBER_ZIP_PK,
    ".ts4script": MAGIC_NUMBER_ZIP_PK,
}

# 해시 계산 및 압축 해제 스트리밍 버퍼 크기
STREAM_BUFFER_SIZE: int = 8192


class SecurityValidationError(Exception):
    """3중 보안 검증 과정에서 보안 위협이 탐지되었을 때 발생하는 기본 예외.

    Attributes:
        stage: 검증이 실패한 보안 단계 식별자 (예: 'url', 'file_integrity', 'archive').
        reason: 사용자 및 로그에 기록할 상세 차단 사유.
    """

    def __init__(self, reason: str, stage: str = "security") -> None:
        """보안 검증 예외를 초기화합니다.

        Args:
            reason: 차단 사유 메시지.
            stage: 실패한 검증 단계 이름.
        """
        super().__init__(reason)
        self.stage: str = stage
        self.reason: str = reason


class UrlSecurityError(SecurityValidationError):
    """1단계 URL 프로토콜 및 도메인 정책 검증 실패 시 발생하는 예외."""

    def __init__(self, reason: str) -> None:
        """URL 보안 예외를 초기화합니다.

        Args:
            reason: URL 차단 사유.
        """
        super().__init__(reason=reason, stage="url")


class FileIntegrityError(SecurityValidationError):
    """2단계 확장자 또는 매직 넘버 검증 실패 시 발생하는 예외."""

    def __init__(self, reason: str) -> None:
        """파일 무결성 보안 예외를 초기화합니다.

        Args:
            reason: 파일 차단 사유.
        """
        super().__init__(reason=reason, stage="file_integrity")


class ArchiveSecurityError(SecurityValidationError):
    """3단계 Zip Slip 또는 Zip Bomb 압축 해제 방어 실패 시 발생하는 예외."""

    def __init__(self, reason: str) -> None:
        """압축 파일 보안 예외를 초기화합니다.

        Args:
            reason: 압축 해제 차단 사유.
        """
        super().__init__(reason=reason, stage="archive")


@dataclass(frozen=True)
class FileIntegrityResult:
    """2단계 파일 무결성 및 중복 검증 결과를 담는 불변 데이터클래스.

    Attributes:
        file_path: 검증을 통과한 파일의 경로.
        extension: 소문자로 정규화된 파일 확장자.
        file_hash: 계산된 SHA-256 16진수 해시 문자열.
        is_duplicate: 데이터베이스에 동일 해시가 이미 존재하는지 여부.
        duplicate_item: 중복 발견 시 기존 CC 항목 딕셔너리. 없으면 None.
    """

    file_path: Path
    extension: str
    file_hash: str
    is_duplicate: bool
    duplicate_item: dict[str, Any] | None = None


def _matches_domain_rule(hostname: str, rule_domain: str) -> bool:
    """요청 호스트명이 규칙 도메인과 정확히 일치하거나 하위 도메인인지 확인합니다.

    Args:
        hostname: 정규화된 소문자 요청 호스트명.
        rule_domain: domain_rules 테이블에 저장된 소문자 도메인.

    Returns:
        도메인이 일치하거나 하위 도메인에 해당하면 True.
    """
    return hostname == rule_domain or hostname.endswith(f".{rule_domain}")


def _is_local_or_ip_host(hostname: str) -> bool:
    """호스트명이 로컬 주소이거나 직접 IP 주소인지 확인합니다.

    Args:
        hostname: 검사할 소문자 호스트명.

    Returns:
        localhost 또는 IP 주소 형식이면 True.
    """
    if hostname in {"localhost", "localhost.localdomain"}:
        return True
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _safe_unlink(file_path: Path) -> None:
    """격리 대상 위험 파일이 존재하면 즉시 삭제합니다.

    Args:
        file_path: 삭제할 파일 경로.
    """
    try:
        if file_path.exists() and file_path.is_file():
            file_path.unlink()
    except OSError:
        pass


class SecurityValidator:
    """URL, 파일 무결성, 압축 파일 3중 보안 검증을 수행하는 클래스.

    Attributes:
        db: 도메인 규칙, 해시 중복 확인 및 보안 제한 수치 조회를 위한 데이터베이스 매니저.
    """

    def __init__(self, db: DatabaseManager) -> None:
        """보안 검증기를 초기화합니다.

        Args:
            db: DatabaseManager 인스턴스.
        """
        self.db: DatabaseManager = db

    # ------------------------------------------------------------------
    # 1단계: URL 및 네트워크 검증
    # ------------------------------------------------------------------

    def validate_url(self, url: str) -> str:
        """URL의 HTTPS 프로토콜 여부와 도메인 화이트리스트/블랙리스트를 검증합니다.

        Args:
            url: 검증할 대상 URL 문자열.

        Returns:
            검증을 통과한 정규화 URL 문자열.

        Raises:
            UrlSecurityError: HTTPS가 아니거나, 블랙리스트에 포함되거나,
                허용된 화이트리스트 도메인이 아닌 경우.
        """
        cleaned_url: str = url.strip()
        if not cleaned_url:
            raise UrlSecurityError("다운로드 URL이 비어 있습니다.")

        parsed: ParseResult = urlparse(cleaned_url)
        if parsed.scheme.lower() != "https":
            raise UrlSecurityError(
                f"보안 정책상 HTTPS 프로토콜만 허용됩니다: {parsed.scheme or '없음'}"
            )

        hostname: str = (parsed.hostname or "").strip().lower()
        if not hostname:
            raise UrlSecurityError("URL에서 유효한 도메인(호스트명)을 추출할 수 없습니다.")

        if _is_local_or_ip_host(hostname):
            raise UrlSecurityError(
                f"로컬 주소 또는 직접 IP 주소로의 다운로드는 차단됩니다: {hostname}"
            )

        rules: list[dict[str, Any]] = self.db.list_domain_rules()
        blocked_domains: list[str] = [
            str(rule["domain"]).lower()
            for rule in rules
            if rule["rule_type"] == "block"
        ]
        allowed_domains: list[str] = [
            str(rule["domain"]).lower()
            for rule in rules
            if rule["rule_type"] == "allow"
        ]

        # 블랙리스트 우선 대조
        for blocked in blocked_domains:
            if _matches_domain_rule(hostname, blocked):
                raise UrlSecurityError(
                    f"차단 목록(블랙리스트)에 등록된 도메인입니다: {hostname}"
                )

        # 화이트리스트 대조 (등록된 공식 허용 도메인만 통과)
        if not allowed_domains:
            raise UrlSecurityError(
                "허용 도메인(화이트리스트)이 등록되어 있지 않아 다운로드를 차단합니다."
            )

        if not any(_matches_domain_rule(hostname, allowed) for allowed in allowed_domains):
            raise UrlSecurityError(
                f"허용 목록(화이트리스트)에 등록되지 않은 도메인입니다: {hostname}"
            )

        return cleaned_url

    def validate_redirect_chain(self, urls: list[str]) -> str:
        """리다이렉트 경로의 모든 URL과 최종 목적지 URL을 순차적으로 재검증합니다.

        Args:
            urls: 최초 요청 URL부터 최종 목적지 URL까지의 목록.

        Returns:
            모든 검증을 통과한 최종 목적지 URL 문자열.

        Raises:
            UrlSecurityError: 목록이 비어 있거나 경로 중 하나라도 보안 정책을 위반한 경우.
        """
        if not urls:
            raise UrlSecurityError("검증할 리다이렉트 URL 목록이 비어 있습니다.")

        validated_url: str = ""
        for candidate_url in urls:
            validated_url = self.validate_url(candidate_url)
        return validated_url

    # ------------------------------------------------------------------
    # 2단계: 파일 형식 및 무결성 검증
    # ------------------------------------------------------------------

    def calculate_sha256(self, file_path: Path) -> str:
        """파일의 SHA-256 암호화 해시를 스트리밍 방식으로 계산합니다.

        Args:
            file_path: 해시를 계산할 파일의 경로.

        Returns:
            소문자 16진수 64자리 SHA-256 해시 문자열.

        Raises:
            FileNotFoundError: 대상 파일이 존재하지 않는 경우.
        """
        target: Path = Path(file_path)
        sha256_hash = hashlib.sha256()
        with target.open("rb") as file_obj:
            while chunk := file_obj.read(STREAM_BUFFER_SIZE):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest().lower()

    def validate_extension(
        self,
        file_path: Path,
        *,
        allow_archive: bool = True,
        delete_on_fail: bool = True,
    ) -> str:
        """파일 확장자가 허용 목록에 속하는지 검사하고 실행 파일 등을 즉시 차단합니다.

        Args:
            file_path: 검사할 파일 경로.
            allow_archive: True면 .zip 확장자도 허용, False면 최종 CC 확장자만 허용.
            delete_on_fail: 검증 실패 시 격리된 파일을 즉시 삭제할지 여부.

        Returns:
            소문자로 정규화된 허용 확장자 문자열.

        Raises:
            FileIntegrityError: 실행 파일이거나 허용되지 않은 확장자인 경우.
        """
        target: Path = Path(file_path)
        normalized_name: str = unicodedata.normalize("NFC", target.name)
        extension: str = Path(normalized_name).suffix.lower()

        allowed_set: frozenset[str] = (
            ALLOWED_DOWNLOAD_EXTENSIONS if allow_archive else ALLOWED_CC_EXTENSIONS
        )

        if extension in BLOCKED_EXECUTABLE_EXTENSIONS:
            if delete_on_fail:
                _safe_unlink(target)
            raise FileIntegrityError(
                f"실행 파일 또는 위험 스크립트 확장자가 탐지되어 즉시 차단되었습니다: {extension}"
            )

        if extension not in allowed_set:
            if delete_on_fail:
                _safe_unlink(target)
            raise FileIntegrityError(
                f"허용되지 않은 파일 확장자입니다: {extension or '확장자 없음'} "
                f"(허용: {sorted(allowed_set)})"
            )

        return extension

    def validate_magic_number(
        self,
        file_path: Path,
        *,
        delete_on_fail: bool = True,
    ) -> None:
        """파일 헤더의 고유 이진 서명(매직 넘버)이 확장자와 일치하는지 검증합니다.

        - .package: 44 42 50 46 (DBPF)
        - .zip, .ts4script: 50 4B 03 04 (PK)

        Args:
            file_path: 검사할 파일 경로.
            delete_on_fail: 매직 넘버 불일치 시 파일을 즉시 삭제할지 여부.

        Raises:
            FileIntegrityError: 파일이 없거나 헤더가 부족하거나 매직 넘버가 불일치하는 경우.
        """
        target: Path = Path(file_path)
        extension: str = target.suffix.lower()
        expected_magic: bytes | None = EXTENSION_MAGIC_MAP.get(extension)

        if expected_magic is None:
            if delete_on_fail:
                _safe_unlink(target)
            raise FileIntegrityError(
                f"매직 넘버 검증이 정의되지 않은 확장자입니다: {extension}"
            )

        if not target.exists() or not target.is_file():
            raise FileIntegrityError(f"검증 대상 파일이 존재하지 않습니다: {target.name}")

        with target.open("rb") as file_obj:
            header: bytes = file_obj.read(len(expected_magic))

        if header != expected_magic:
            if delete_on_fail:
                _safe_unlink(target)
            raise FileIntegrityError(
                f"파일 매직 넘버가 확장자({extension})와 일치하지 않습니다 "
                f"(기대값: {expected_magic.hex().upper()}, 실제값: {header.hex().upper()})."
            )

    def validate_file_integrity(
        self,
        file_path: Path,
        *,
        allow_archive: bool = True,
        check_duplicate: bool = True,
        delete_on_fail: bool = True,
    ) -> FileIntegrityResult:
        """2단계 통합 검증(확장자, 매직 넘버, SHA-256 해시 및 중복 여부)을 수행합니다.

        Args:
            file_path: 검사할 격리 파일 경로.
            allow_archive: .zip 확장자 허용 여부.
            check_duplicate: DB 내 동일 SHA-256 해시 중복 확인 여부.
            delete_on_fail: 검증 실패 시 위험 파일 즉시 삭제 여부.

        Returns:
            확장자, SHA-256 해시 및 중복 여부를 담은 FileIntegrityResult 객체.
        """
        target: Path = Path(file_path)
        extension: str = self.validate_extension(
            target,
            allow_archive=allow_archive,
            delete_on_fail=delete_on_fail,
        )
        self.validate_magic_number(target, delete_on_fail=delete_on_fail)
        file_hash: str = self.calculate_sha256(target)

        duplicate_item: dict[str, Any] | None = (
            self.db.find_cc_item_by_hash(file_hash) if check_duplicate else None
        )
        return FileIntegrityResult(
            file_path=target,
            extension=extension,
            file_hash=file_hash,
            is_duplicate=duplicate_item is not None,
            duplicate_item=duplicate_item,
        )

    # ------------------------------------------------------------------
    # 3단계: 압축 해제 방어 (Zip Slip / Zip Bomb)
    # ------------------------------------------------------------------

    def validate_zip_archive(
        self,
        zip_path: Path,
        extract_root: Path,
        max_size_mb: int | None = None,
    ) -> list[zipfile.ZipInfo]:
        """ZIP 파일 해제 전 Zip Slip, Zip Bomb 및 내부 위험 실행 파일을 사전 차단합니다.

        Args:
            zip_path: 검사할 ZIP 파일 경로.
            extract_root: 압축이 해제될 기준 격리 디렉터리 경로.
            max_size_mb: 최대 허용 해제 용량(MB). 생략 시 app_settings 값을 조회합니다.

        Returns:
            보안 검사를 통과한 ZipInfo 목록.

        Raises:
            ArchiveSecurityError: 손상된 ZIP, Zip Slip 경로 탈출, Zip Bomb 용량 초과,
                또는 내부 위험 실행 파일이 탐지된 경우.
        """
        archive_path: Path = Path(zip_path)
        resolved_root: Path = Path(extract_root).resolve()

        effective_max_mb: int = (
            max_size_mb if max_size_mb is not None else self.db.get_max_zip_size_mb()
        )
        max_size_bytes: int = effective_max_mb * BYTES_PER_MEGABYTE

        if not archive_path.exists() or not zipfile.is_zipfile(archive_path):
            raise ArchiveSecurityError(
                f"유효한 ZIP 압축 파일이 아닙니다: {archive_path.name}"
            )

        total_uncompressed_bytes: int = 0
        validated_infos: list[zipfile.ZipInfo] = []

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    member_name: str = info.filename
                    normalized_member: str = member_name.replace("\\", "/")

                    # 절대 경로 및 드라이브 문자 포함 여부 우선 차단
                    if normalized_member.startswith("/") or (
                        len(normalized_member) >= 2 and normalized_member[1] == ":"
                    ):
                        raise ArchiveSecurityError(
                            f"Zip Slip 공격 의심(절대 경로 포함)이 탐지되었습니다: {member_name}"
                        )

                    # 절대 경로 기준 상위 폴더 탈출(Zip Slip) 검증
                    candidate_path: Path = (resolved_root / normalized_member).resolve()
                    if not candidate_path.is_relative_to(resolved_root):
                        raise ArchiveSecurityError(
                            f"Zip Slip 공격 의심(상위 경로 탈출)이 탐지되었습니다: {member_name}"
                        )

                    # 디렉터리 엔트리는 용량/확장자 검사 생략
                    if info.is_dir():
                        validated_infos.append(info)
                        continue

                    # 내부 위험 실행 파일 확장자 차단
                    member_ext: str = Path(
                        unicodedata.normalize("NFC", Path(normalized_member).name)
                    ).suffix.lower()
                    if member_ext in BLOCKED_EXECUTABLE_EXTENSIONS:
                        raise ArchiveSecurityError(
                            f"압축 파일 내부에서 위험 실행 파일이 탐지되었습니다: {member_name}"
                        )

                    # 용량 팽창 공격(Zip Bomb) 누적 크기 검증
                    total_uncompressed_bytes += info.file_size
                    if total_uncompressed_bytes > max_size_bytes:
                        raise ArchiveSecurityError(
                            f"Zip Bomb 방어: 압축 해제 총용량이 제한({effective_max_mb}MB)을 "
                            f"초과했습니다."
                        )

                    validated_infos.append(info)
        except zipfile.BadZipFile as exc:
            raise ArchiveSecurityError(
                f"손상되었거나 열 수 없는 ZIP 파일입니다: {archive_path.name}"
            ) from exc

        return validated_infos

    def safe_extract_zip(
        self,
        zip_path: Path,
        extract_root: Path,
        max_size_mb: int | None = None,
    ) -> list[Path]:
        """3단계 검증 후 스트리밍 방식으로 안전하게 ZIP을 해제하고 허용 CC 파일만 반환합니다.

        헤더의 file_size가 위조된 Zip Bomb에 대비해 실제 해제 중 기록되는 바이트 수도
        실시간으로 누적 검사합니다.

        Args:
            zip_path: 압축 해제할 ZIP 파일 경로.
            extract_root: 압축을 풀 임시 격리 디렉터리 경로.
            max_size_mb: 최대 허용 해제 용량(MB). 생략 시 app_settings 값을 조회합니다.

        Returns:
            압축 해제 및 2단계 매직 넘버 검증까지 통과한 .package/.ts4script 파일 경로 리스트.

        Raises:
            ArchiveSecurityError: Zip Slip, Zip Bomb 또는 내부 허용 파일 누락/위조가 탐지된 경우.
            FileIntegrityError: 해제된 CC 파일의 매직 넘버 검증에 실패한 경우.
        """
        archive_path: Path = Path(zip_path)
        resolved_root: Path = Path(extract_root).resolve()
        resolved_root.mkdir(parents=True, exist_ok=True)

        effective_max_mb: int = (
            max_size_mb if max_size_mb is not None else self.db.get_max_zip_size_mb()
        )
        max_size_bytes: int = effective_max_mb * BYTES_PER_MEGABYTE

        validated_infos: list[zipfile.ZipInfo] = self.validate_zip_archive(
            zip_path=archive_path,
            extract_root=resolved_root,
            max_size_mb=effective_max_mb,
        )

        extracted_cc_files: list[Path] = []
        actual_written_bytes: int = 0

        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in validated_infos:
                if info.is_dir():
                    continue

                normalized_member: str = info.filename.replace("\\", "/")
                target_path: Path = (resolved_root / normalized_member).resolve()
                if not target_path.is_relative_to(resolved_root):
                    raise ArchiveSecurityError(
                        f"Zip Slip 경로 탈출이 탐지되었습니다: {info.filename}"
                    )

                extension: str = Path(
                    unicodedata.normalize("NFC", target_path.name)
                ).suffix.lower()
                # 최종 배치 대상(.package, .ts4script)만 격리 폴더로 안전하게 해제
                if extension not in ALLOWED_CC_EXTENSIONS:
                    continue

                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target_path.open("wb") as dst:
                    while chunk := src.read(STREAM_BUFFER_SIZE):
                        actual_written_bytes += len(chunk)
                        if actual_written_bytes > max_size_bytes:
                            dst.close()
                            _safe_unlink(target_path)
                            raise ArchiveSecurityError(
                                f"Zip Bomb 방어: 실제 해제 용량이 제한({effective_max_mb}MB)을 "
                                f"초과하여 중단되었습니다."
                            )
                        dst.write(chunk)

                # 해제된 각 CC 파일에 대해 2단계 매직 넘버 재검증
                self.validate_magic_number(target_path, delete_on_fail=True)
                extracted_cc_files.append(target_path)

        return extracted_cc_files
