"""Sims 4 CC Downloader의 3중 보안 검증 모듈.

1단계(HTTPS·영구 블랙리스트·화이트리스트·DNS 사설망 IP 검증),
2단계(.package 단독 허용·.ts4script 원천 차단·매직 넘버·SHA-256 무결성 검증),
3단계(Zip Slip·Zip Bomb 용량 및 엔트리 수 제한·내부 스크립트 차단) 및
심즈 4 하위 폴더 5단계 깊이 제한 검증을 수행합니다.
유료 결제 벽(Paywall) 우회나 비공식 재배포 사이트 지원 로직은 일절 포함하지 않습니다.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
from pathlib import Path
import re
import socket
from typing import Any
import unicodedata
from urllib.parse import ParseResult, urlparse
import zipfile

from src.storage.config import (
    ALLOWED_ARCHIVE_EXTENSIONS,
    ALLOWED_CC_EXTENSIONS,
    BYTES_PER_MEGABYTE,
    MAX_SUBFOLDER_DEPTH,
    MAX_ZIP_ENTRY_COUNT,
    is_system_blocked_domain,
)
from src.storage.database import DatabaseManager

# 허용 및 차단 확장자 정의 (.ts4script는 파이썬 코드 실행 위험으로 원천 차단)
ALLOWED_DOWNLOAD_EXTENSIONS: frozenset[str] = (
    ALLOWED_CC_EXTENSIONS | ALLOWED_ARCHIVE_EXTENSIONS
)
BLOCKED_EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".ts4script",
        ".py",
        ".pyc",
        ".pyo",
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
MAGIC_NUMBER_ZIP_PK: bytes = b"\x50\x4b\x03\x04"  # 'PK\x03\x04' (.zip)

EXTENSION_MAGIC_MAP: dict[str, bytes] = {
    ".package": MAGIC_NUMBER_DBPF,
    ".zip": MAGIC_NUMBER_ZIP_PK,
}

# Windows 예약 장치명 및 하위 폴더 금지 문자 패턴
WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
INVALID_PATH_SEGMENT_PATTERN: re.Pattern[str] = re.compile(r'[<>:"|?*\x00-\x1f]')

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
    """1단계 URL 프로토콜, 도메인 정책 및 DNS IP 검증 실패 시 발생하는 예외."""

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
    """3단계 Zip Slip, Zip Bomb 또는 내부 스크립트 탐지 시 발생하는 예외."""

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
    """호스트명이 로컬 주소이거나 직접 IP 주소 형식인지 확인합니다.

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


def is_disallowed_ip_address(ip_text: str) -> bool:
    """IP 주소가 내부 사설망, 루프백, 링크 로컬 또는 예약 대역인지 판별합니다.

    Args:
        ip_text: 검사할 IPv4 또는 IPv6 문자열.

    Returns:
        공인 글로벌 유니캐스트 IP가 아닌 내부·예약 주소이면 True.
    """
    cleaned: str = ip_text.strip().split("%")[0]
    ip_obj = ipaddress.ip_address(cleaned)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def detect_extension_by_magic(file_path: Path) -> str | None:
    """파일 앞부분 4바이트 매직 넘버를 읽어 .package 또는 .zip 확장자를 판별합니다.

    URL이나 응답 헤더에 파일 확장자가 포함되지 않은 다운로드 응답을 보정할 때만 사용합니다.

    Args:
        file_path: 매직 넘버를 확인할 격리 파일 경로.

    Returns:
        '.package', '.zip' 또는 일치하는 서명이 없을 경우 None.
    """
    target: Path = Path(file_path)
    if not target.exists() or not target.is_file():
        return None
    try:
        with target.open("rb") as file_obj:
            header: bytes = file_obj.read(4)
    except OSError:
        return None

    if header == MAGIC_NUMBER_DBPF:
        return ".package"
    if header == MAGIC_NUMBER_ZIP_PK:
        return ".zip"
    return None


def is_windows_reserved_filename(filename: str) -> bool:
    """파일명(확장자 제외 이름)이 Windows 예약 장치명(CON, NUL 등)인지 확인합니다.

    Args:
        filename: 검사할 파일명 또는 폴더명.

    Returns:
        Windows 예약 장치명에 해당하면 True.
    """
    stem: str = filename.split(".")[0].strip().upper()
    return stem in WINDOWS_RESERVED_NAMES


def validate_subfolder_relpath(
    sub_folder: str,
    max_depth: int = MAX_SUBFOLDER_DEPTH,
) -> str:
    """Mods 폴더 기준 하위 폴더 상대 경로의 안전성과 최대 깊이(기본 5단계)를 검증합니다.

    Args:
        sub_folder: 사용자가 입력하거나 선택한 하위 폴더 경로 문자열.
        max_depth: 심즈 4가 인식할 수 있는 최대 하위 폴더 단계 수 (기본 5).

    Returns:
        '/' 구분자로 정규화된 안전한 상대 경로 문자열 (미지정 시 빈 문자열).

    Raises:
        SecurityValidationError: 절대 경로, 상위 탈출(..), 금지 문자, 예약 장치명 또는
            최대 깊이(5단계) 초과가 탐지된 경우.
    """
    cleaned: str = unicodedata.normalize("NFC", sub_folder or "").strip()
    if not cleaned:
        return ""

    normalized: str = cleaned.replace("\\", "/")
    if normalized.startswith("/") or (
        len(normalized) >= 2 and normalized[1] == ":"
    ):
        raise SecurityValidationError(
            reason=f"하위 폴더에 절대 경로를 지정할 수 없습니다: {sub_folder}",
            stage="target_path",
        )

    raw_parts: list[str] = [part for part in normalized.split("/") if part != ""]
    validated_parts: list[str] = []
    for part in raw_parts:
        trimmed: str = part.strip()
        if not trimmed or trimmed in {".", ".."} or trimmed.strip(".") == "":
            raise SecurityValidationError(
                reason=f"하위 폴더 경로에 상위 이동(..) 또는 잘못된 구간이 포함되어 있습니다: {sub_folder}",
                stage="target_path",
            )
        if INVALID_PATH_SEGMENT_PATTERN.search(trimmed):
            raise SecurityValidationError(
                reason=f"하위 폴더 이름에 사용할 수 없는 특수문자가 포함되어 있습니다: {trimmed}",
                stage="target_path",
            )
        if is_windows_reserved_filename(trimmed):
            raise SecurityValidationError(
                reason=f"Windows 예약 시스템 이름은 폴더명으로 사용할 수 없습니다: {trimmed}",
                stage="target_path",
            )
        validated_parts.append(trimmed.rstrip(". "))

    if len(validated_parts) > max_depth:
        raise SecurityValidationError(
            reason=(
                f"심즈 4 기본 인식 한계인 최대 {max_depth}단계를 초과한 하위 폴더 경로입니다 "
                f"(현재 {len(validated_parts)}단계: {'/'.join(validated_parts)})."
            ),
            stage="target_path",
        )

    return "/".join(validated_parts)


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
    """URL·DNS, 파일 무결성(.package 전용), 압축 파일 3중 보안 검증을 수행하는 클래스.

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
    # 1단계: URL 프로토콜, 도메인 정책 및 DNS 사설망 IP 검증
    # ------------------------------------------------------------------

    def validate_dns_resolution(self, hostname: str) -> list[str]:
        """도메인의 DNS 조회 결과가 내부 사설망·루프백·예약 IP인지 검증합니다.

        DNS 리바인딩(정상 도메인에 내부 사설 IP를 연결해 내부망을 공격하는 기법)을 차단합니다.

        Args:
            hostname: DNS 조회를 수행할 소문자 호스트명.

        Returns:
            검증을 통과한 공인 IP 문자열 리스트.

        Raises:
            UrlSecurityError: DNS 조회 실패 또는 사설망·예약 IP가 하나라도 포함된 경우.
        """
        cleaned_host: str = hostname.strip().lower().rstrip(".")
        if _is_local_or_ip_host(cleaned_host):
            raise UrlSecurityError(
                f"로컬 주소 또는 직접 IP 주소로의 연결은 차단됩니다: {cleaned_host}"
            )

        try:
            addr_infos = socket.getaddrinfo(
                cleaned_host,
                443,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise UrlSecurityError(
                f"도메인({cleaned_host})의 네트워크 주소를 확인할 수 없습니다: {exc}"
            ) from exc

        if not addr_infos:
            raise UrlSecurityError(
                f"도메인({cleaned_host})에 연결된 IP 주소가 존재하지 않습니다."
            )

        resolved_ips: list[str] = []
        for info in addr_infos:
            sockaddr = info[4]
            ip_str: str = str(sockaddr[0])
            if is_disallowed_ip_address(ip_str):
                raise UrlSecurityError(
                    f"보안 차단: 도메인({cleaned_host})이 내부 사설망 또는 예약된 IP 주소({ip_str})를 가리킵니다."
                )
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)

        return resolved_ips

    def validate_source_url(self, url: str) -> str:
        """배포글 URL의 HTTPS 여부, 로컬/IP 차단 및 영구·사용자 블랙리스트 여부를 검증합니다.

        Args:
            url: 검증할 배포글(source_url) 문자열.

        Returns:
            검증을 통과한 정규화 배포글 URL 문자열.

        Raises:
            UrlSecurityError: HTTPS가 아니거나 로컬/IP이거나 차단 도메인인 경우.
        """
        cleaned_url: str = url.strip()
        if not cleaned_url:
            raise UrlSecurityError("배포글 URL이 비어 있습니다.")

        parsed: ParseResult = urlparse(cleaned_url)
        if parsed.scheme.lower() != "https":
            raise UrlSecurityError(
                f"배포글 URL도 보안 정책상 HTTPS 프로토콜만 허용됩니다: {parsed.scheme or '없음'}"
            )

        hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise UrlSecurityError("배포글 URL에서 유효한 도메인을 추출할 수 없습니다.")

        if _is_local_or_ip_host(hostname):
            raise UrlSecurityError(
                f"배포글 URL에 로컬 주소 또는 직접 IP 주소를 사용할 수 없습니다: {hostname}"
            )

        if is_system_blocked_domain(hostname):
            raise UrlSecurityError(
                f"무단 재배포 또는 광고 단축 사이트는 배포글 URL로 등록할 수 없습니다: {hostname}"
            )

        blocked_domains: list[str] = [
            str(rule["domain"]).lower()
            for rule in self.db.list_domain_rules(rule_type="block")
        ]
        for blocked in blocked_domains:
            if _matches_domain_rule(hostname, blocked):
                raise UrlSecurityError(
                    f"차단 목록(블랙리스트)에 등록된 배포글 도메인입니다: {hostname}"
                )

        return cleaned_url

    def validate_url(self, url: str, *, verify_dns: bool = False) -> str:
        """다운로드 URL의 HTTPS 여부, 영구·DB 블랙리스트, 화이트리스트 및 DNS IP를 검증합니다.

        Args:
            url: 검증할 대상 URL 문자열.
            verify_dns: True이면 실제 DNS 조회를 수행해 내부 사설망 IP 연결 여부를 함께 차단합니다.

        Returns:
            검증을 통과한 정규화 URL 문자열.

        Raises:
            UrlSecurityError: HTTPS가 아니거나, 차단 목록에 포함되거나, 화이트리스트 미등록이거나,
                사설망 IP로 연결되는 경우.
        """
        cleaned_url: str = url.strip()
        if not cleaned_url:
            raise UrlSecurityError("다운로드 URL이 비어 있습니다.")

        parsed: ParseResult = urlparse(cleaned_url)
        if parsed.scheme.lower() != "https":
            raise UrlSecurityError(
                f"보안 정책상 HTTPS 프로토콜만 허용됩니다: {parsed.scheme or '없음'}"
            )

        hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
        if not hostname:
            raise UrlSecurityError("URL에서 유효한 도메인(호스트명)을 추출할 수 없습니다.")

        if _is_local_or_ip_host(hostname):
            raise UrlSecurityError(
                f"로컬 주소 또는 직접 IP 주소로의 다운로드는 차단됩니다: {hostname}"
            )

        # 0순위: 코드에 내장된 영구 차단 도메인(무단 재배포·광고 단축 URL) 무조건 차단
        if is_system_blocked_domain(hostname):
            raise UrlSecurityError(
                f"영구 차단 목록(비공식 재배포 또는 광고 단축 도메인)에 해당하여 차단되었습니다: {hostname}"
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

        # 화이트리스트 대조 (등록된 공식/허용 도메인만 통과)
        if not allowed_domains:
            raise UrlSecurityError(
                "허용 도메인(화이트리스트)이 등록되어 있지 않아 다운로드를 차단합니다."
            )

        if not any(_matches_domain_rule(hostname, allowed) for allowed in allowed_domains):
            raise UrlSecurityError(
                f"허용 목록(화이트리스트)에 등록되지 않은 도메인입니다: {hostname}"
            )

        if verify_dns:
            self.validate_dns_resolution(hostname)

        return cleaned_url

    def validate_redirect_chain(
        self,
        urls: list[str],
        *,
        verify_dns: bool = False,
    ) -> str:
        """리다이렉트 경로의 모든 URL과 최종 목적지 URL을 순차적으로 재검증합니다.

        Args:
            urls: 최초 요청 URL부터 최종 목적지 URL까지의 목록.
            verify_dns: True이면 각 구간의 호스트 DNS 사설망 IP 검증도 수행합니다.

        Returns:
            모든 검증을 통과한 최종 목적지 URL 문자열.

        Raises:
            UrlSecurityError: 목록이 비어 있거나 경로 중 하나라도 보안 정책을 위반한 경우.
        """
        if not urls:
            raise UrlSecurityError("검증할 리다이렉트 URL 목록이 비어 있습니다.")

        validated_url: str = ""
        for candidate_url in urls:
            validated_url = self.validate_url(candidate_url, verify_dns=verify_dns)
        return validated_url

    # ------------------------------------------------------------------
    # 2단계: 파일 형식(.package 전용) 및 무결성 검증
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
        """파일 확장자가 허용 목록(.package 또는 .zip)에 속하는지 검사하고 .ts4script/실행 파일을 차단합니다.

        Args:
            file_path: 검사할 파일 경로.
            allow_archive: True면 .zip 확장자도 허용, False면 최종 CC(.package)만 허용.
            delete_on_fail: 검증 실패 시 격리된 파일을 즉시 삭제할지 여부.

        Returns:
            소문자로 정규화된 허용 확장자 문자열.

        Raises:
            FileIntegrityError: .ts4script·실행 파일이거나 허용되지 않은 확장자인 경우.
        """
        target: Path = Path(file_path)
        normalized_name: str = unicodedata.normalize("NFC", target.name)
        extension: str = Path(normalized_name).suffix.lower()

        allowed_set: frozenset[str] = (
            ALLOWED_DOWNLOAD_EXTENSIONS if allow_archive else ALLOWED_CC_EXTENSIONS
        )

        if extension == ".ts4script":
            if delete_on_fail:
                _safe_unlink(target)
            raise FileIntegrityError(
                "보안 정책상 스크립트 모드(.ts4script) 파일은 다운로드가 전면 차단됩니다."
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
        - .zip: 50 4B 03 04 (PK)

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
        exclude_item_id: int | None = None,
    ) -> FileIntegrityResult:
        """2단계 통합 검증(확장자, 매직 넘버, SHA-256 해시 및 중복 여부)을 수행합니다.

        Args:
            file_path: 검사할 격리 파일 경로.
            allow_archive: .zip 확장자 허용 여부.
            check_duplicate: DB 내 동일 SHA-256 해시 중복 확인 여부.
            delete_on_fail: 검증 실패 시 위험 파일 즉시 삭제 여부.
            exclude_item_id: 재다운로드 시 자기 자신의 해시 이력을 제외할 항목 ID (선택).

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
            self.db.find_cc_item_by_hash(file_hash, exclude_item_id=exclude_item_id)
            if check_duplicate
            else None
        )
        return FileIntegrityResult(
            file_path=target,
            extension=extension,
            file_hash=file_hash,
            is_duplicate=duplicate_item is not None,
            duplicate_item=duplicate_item,
        )

    # ------------------------------------------------------------------
    # 3단계: 압축 해제 방어 (Zip Slip / Zip Bomb / 내부 .ts4script 차단)
    # ------------------------------------------------------------------

    def validate_zip_archive(
        self,
        zip_path: Path,
        extract_root: Path,
        max_size_mb: int | None = None,
        max_entries: int = MAX_ZIP_ENTRY_COUNT,
    ) -> list[zipfile.ZipInfo]:
        """ZIP 해제 전 Zip Slip, Zip Bomb, 파일 수 과다 및 내부 .ts4script/실행 파일을 차단합니다.

        Args:
            zip_path: 검사할 ZIP 파일 경로.
            extract_root: 압축이 해제될 기준 격리 디렉터리 경로.
            max_size_mb: 최대 허용 해제 용량(MB). 생략 시 app_settings 값을 조회합니다.
            max_entries: ZIP 내부에 허용되는 최대 엔트리 개수.

        Returns:
            보안 검사를 통과한 ZipInfo 목록.

        Raises:
            ArchiveSecurityError: 손상된 ZIP, Zip Slip 경로 탈출, Zip Bomb 용량/개수 초과,
                또는 내부 .ts4script·실행 파일이 탐지된 경우.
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
                infolist: list[zipfile.ZipInfo] = zf.infolist()
                if len(infolist) > max_entries:
                    raise ArchiveSecurityError(
                        f"Zip Bomb 방어: 압축 파일 내부 항목 수({len(infolist)}개)가 "
                        f"허용 한도({max_entries}개)를 초과했습니다."
                    )

                for info in infolist:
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

                    # 내부 .ts4script 및 위험 실행 파일 확장자 차단
                    member_ext: str = Path(
                        unicodedata.normalize("NFC", Path(normalized_member).name)
                    ).suffix.lower()
                    if member_ext == ".ts4script":
                        raise ArchiveSecurityError(
                            f"압축 파일 내부에 차단 대상 스크립트 모드(.ts4script)가 포함되어 있습니다: "
                            f"{member_name}"
                        )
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
        """3단계 검증 후 스트리밍 방식으로 안전하게 ZIP을 해제하고 .package 파일만 반환합니다.

        헤더의 file_size가 위조된 Zip Bomb에 대비해 실제 해제 중 기록되는 바이트 수도
        실시간으로 누적 검사합니다.

        Args:
            zip_path: 압축 해제할 ZIP 파일 경로.
            extract_root: 압축을 풀 임시 격리 디렉터리 경로.
            max_size_mb: 최대 허용 해제 용량(MB). 생략 시 app_settings 값을 조회합니다.

        Returns:
            압축 해제 및 2단계 매직 넘버(DBPF) 검증까지 통과한 .package 파일 경로 리스트.

        Raises:
            ArchiveSecurityError: Zip Slip, Zip Bomb 또는 내부 .ts4script/실행 파일이 탐지된 경우.
            FileIntegrityError: 해제된 .package 파일의 매직 넘버 검증에 실패한 경우.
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
                # 최종 배치 대상(.package)만 격리 폴더로 안전하게 해제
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

                # 해제된 각 .package 파일에 대해 2단계 매직 넘버(DBPF) 재검증
                self.validate_magic_number(target_path, delete_on_fail=True)
                extracted_cc_files.append(target_path)

        return extracted_cc_files
