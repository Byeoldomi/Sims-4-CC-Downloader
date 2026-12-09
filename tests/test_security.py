"""3중 보안 검증 모듈(src/core/security.py) 단위 테스트 스위트.

1단계(HTTPS 및 도메인 화이트리스트/블랙리스트/리다이렉트),
2단계(악성 확장자 즉시 삭제 및 매직 넘버 위조 차단, SHA-256 중복 확인),
3단계(Zip Slip 및 Zip Bomb 압축 해제 방어) 동작을 검증합니다.
"""

from __future__ import annotations

from pathlib import Path
import zipfile

import pytest

from src.core.security import (
    ArchiveSecurityError,
    FileIntegrityError,
    MAGIC_NUMBER_DBPF,
    MAGIC_NUMBER_ZIP_PK,
    SecurityValidationError,
    SecurityValidator,
    UrlSecurityError,
    validate_subfolder_relpath,
)
from src.storage.database import DatabaseManager


@pytest.fixture
def validator_with_db(tmp_path: Path) -> tuple[SecurityValidator, DatabaseManager]:
    """테스트용 임시 SQLite DB와 기본 도메인 규칙이 설정된 보안 검증기를 반환합니다.

    Args:
        tmp_path: pytest가 제공하는 테스트별 임시 디렉터리 경로.

    Returns:
        (SecurityValidator, DatabaseManager) 튜플.
    """
    db: DatabaseManager = DatabaseManager(db_path=tmp_path / "test_security.db")
    db.add_domain_rule("curseforge.com", "allow", "공식 배포처")
    db.add_domain_rule("patreon.com", "allow", "공식 제작자 페이지")
    db.add_domain_rule("malicious.example.com", "block", "차단 테스트 도메인")
    return SecurityValidator(db=db), db


def test_block_http_protocol(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
) -> None:
    """HTTPS가 아닌 일반 HTTP 프로토콜 URL을 차단하는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
    """
    validator, _ = validator_with_db

    with pytest.raises(UrlSecurityError, match="HTTPS"):
        validator.validate_url("http://www.curseforge.com/sims4/file.package")


def test_domain_whitelist_and_blacklist(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
) -> None:
    """도메인 화이트리스트 허용 및 블랙리스트·미등록 도메인 차단을 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
    """
    validator, _ = validator_with_db

    # 화이트리스트 도메인 및 하위 도메인 허용
    allowed_url: str = "https://cdn.curseforge.com/files/hair.package"
    assert validator.validate_url(allowed_url) == allowed_url

    # 블랙리스트 도메인 차단
    with pytest.raises(UrlSecurityError, match="블랙리스트"):
        validator.validate_url("https://malicious.example.com/payload.zip")

    # 화이트리스트 미등록 외부 도메인 차단
    with pytest.raises(UrlSecurityError, match="화이트리스트"):
        validator.validate_url("https://untrusted-reupload.example.org/file.zip")


def test_redirect_chain_blocks_disallowed_destination(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
) -> None:
    """리다이렉트 최종 목적지가 차단 도메인인 경우 검증이 실패하는지 확인합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
    """
    validator, _ = validator_with_db

    redirect_urls: list[str] = [
        "https://www.curseforge.com/download/100",
        "https://malicious.example.com/dropper.zip",
    ]
    with pytest.raises(UrlSecurityError):
        validator.validate_redirect_chain(redirect_urls)


@pytest.mark.parametrize("filename", ["installer.exe", "run.bat", "script.ps1"])
def test_block_and_delete_malicious_extensions(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
    filename: str,
) -> None:
    """실행 파일(.exe, .bat, .ps1) 탐지 시 즉시 삭제하고 차단하는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
        filename: 테스트할 악성 확장자 파일명.
    """
    validator, _ = validator_with_db
    target_file: Path = tmp_path / filename
    target_file.write_bytes(b"MZ_FAKE_EXECUTABLE")
    assert target_file.exists()

    with pytest.raises(FileIntegrityError, match="실행 파일"):
        validator.validate_file_integrity(target_file, delete_on_fail=True)

    assert not target_file.exists()


def test_block_forged_package_magic_number(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """확장자만 .package로 위조하고 매직 넘버(DBPF)가 다른 파일을 차단·삭제하는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
    """
    validator, _ = validator_with_db
    forged_file: Path = tmp_path / "forged_hair.package"
    forged_file.write_bytes(b"MZ\x90\x00THIS_IS_NOT_DBPF")

    with pytest.raises(FileIntegrityError, match="매직 넘버"):
        validator.validate_file_integrity(forged_file, delete_on_fail=True)

    assert not forged_file.exists()


def test_accept_valid_package_and_detect_duplicate_hash(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """정상 DBPF 매직 넘버의 .package 파일 통과 및 SHA-256 중복 감지를 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
    """
    validator, db = validator_with_db
    valid_pkg: Path = tmp_path / "cozy_hair.package"
    valid_pkg.write_bytes(MAGIC_NUMBER_DBPF + b"\x02\x00\x00\x00SIMS4_CC_BODY")

    first_result = validator.validate_file_integrity(valid_pkg)
    assert first_result.extension == ".package"
    assert len(first_result.file_hash) == 64
    assert first_result.is_duplicate is False

    # 동일 해시를 DB에 기록한 뒤 재검증 시 중복 감지 확인
    creator_id: int = db.add_creator("TestCreator", "CurseForge")
    db.add_cc_item(
        creator_id=creator_id,
        name="Cozy Hair",
        source_url="https://www.curseforge.com/sims4/1",
        download_url="https://www.curseforge.com/download/1",
        file_name="cozy_hair.package",
        file_hash=first_result.file_hash,
        status="completed",
    )

    second_result = validator.validate_file_integrity(valid_pkg)
    assert second_result.is_duplicate is True
    assert second_result.duplicate_item is not None


def test_block_zip_slip_attack(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """상위 경로(../)가 포함된 압축 파일의 Zip Slip 공격을 차단하는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
    """
    validator, _ = validator_with_db
    slip_zip: Path = tmp_path / "zip_slip.zip"
    extract_dir: Path = tmp_path / "staging_extract"

    with zipfile.ZipFile(slip_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../outside_escape.package", MAGIC_NUMBER_DBPF + b"evil")

    with pytest.raises(ArchiveSecurityError, match="Zip Slip"):
        validator.validate_zip_archive(slip_zip, extract_dir)


def test_block_zip_bomb_attack(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """허용 용량(max_zip_size_mb)을 초과하는 Zip Bomb 압축 파일을 차단하는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
    """
    validator, db = validator_with_db
    db.set_setting("max_zip_size_mb", "1")

    bomb_zip: Path = tmp_path / "zip_bomb.zip"
    extract_dir: Path = tmp_path / "staging_bomb"

    # 고압축 0바이트 데이터 2MB로 1MB 제한 초과 유발
    oversized_payload: bytes = MAGIC_NUMBER_DBPF + (b"\x00" * (2 * 1024 * 1024))
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("huge.package", oversized_payload)

    with pytest.raises(ArchiveSecurityError, match="Zip Bomb"):
        validator.validate_zip_archive(bomb_zip, extract_dir)


def test_safe_extract_valid_zip(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """정상 ZIP 압축 파일 내 허용된 .package 파일만 안전하게 해제되는지 검증합니다.

    Args:
        validator_with_db: 보안 검증기와 테스트 DB 픽스처.
        tmp_path: 테스트용 임시 디렉터리.
    """
    validator, _ = validator_with_db
    valid_zip: Path = tmp_path / "valid_pack.zip"
    extract_dir: Path = tmp_path / "staging_valid"

    with zipfile.ZipFile(valid_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sub/good_item.package", MAGIC_NUMBER_DBPF + b"VALID_CC_DATA")
        zf.writestr("readme.txt", b"Creator note")

    extracted_files: list[Path] = validator.safe_extract_zip(valid_zip, extract_dir)
    assert len(extracted_files) == 1
    assert extracted_files[0].name == "good_item.package"
    assert extracted_files[0].exists()


def test_block_ts4script_direct_and_inside_zip(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    tmp_path: Path,
) -> None:
    """직접 다운로드된 .ts4script와 ZIP 내부의 .ts4script를 모두 차단하는지 검증합니다."""
    validator, _ = validator_with_db

    # 1) 직접 다운로드된 .ts4script 즉시 차단 및 삭제
    direct_script: Path = tmp_path / "sneaky_mod.ts4script"
    direct_script.write_bytes(MAGIC_NUMBER_ZIP_PK + b"FAKE_SCRIPT_ARCHIVE")

    with pytest.raises(FileIntegrityError, match="ts4script"):
        validator.validate_file_integrity(direct_script, delete_on_fail=True)
    assert not direct_script.exists()

    # 2) ZIP 압축 파일 내부에 .package와 .ts4script가 함께 섞여 있을 때 전체 차단
    mixed_zip: Path = tmp_path / "mixed_cc_and_script.zip"
    extract_dir: Path = tmp_path / "staging_mixed"
    with zipfile.ZipFile(mixed_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hair.package", MAGIC_NUMBER_DBPF + b"VALID_PACKAGE")
        zf.writestr("payload.ts4script", b"MALICIOUS_SCRIPT")

    with pytest.raises(ArchiveSecurityError, match="ts4script"):
        validator.safe_extract_zip(mixed_zip, extract_dir)


def test_block_dns_rebinding_private_and_loopback_ips(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """허용 도메인이라도 DNS 조회 결과가 사설망·루프백 IP이면 차단하는지 검증합니다."""
    import socket

    validator, _ = validator_with_db

    # 내부 사설 IP(192.168.1.10) 반환 시 차단
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 443))
        ],
    )
    with pytest.raises(UrlSecurityError, match="사설망"):
        validator.validate_url(
            "https://cdn.curseforge.com/files/hair.package",
            verify_dns=True,
        )

    # 루프백 IP(127.0.0.1) 반환 시 차단
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
    )
    with pytest.raises(UrlSecurityError, match="사설망"):
        validator.validate_url(
            "https://cdn.curseforge.com/files/hair.package",
            verify_dns=True,
        )

    # 정상 공인 IP(104.18.12.34) 반환 시 통과
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.12.34", 443))
        ],
    )
    assert (
        validator.validate_url(
            "https://cdn.curseforge.com/files/hair.package",
            verify_dns=True,
        )
        == "https://cdn.curseforge.com/files/hair.package"
    )


def test_system_blocked_domains_always_rejected(
    validator_with_db: tuple[SecurityValidator, DatabaseManager],
) -> None:
    """영구 차단 목록 도메인이 다운로드 URL 및 배포글 URL에서 모두 차단되는지 검증합니다."""
    validator, _ = validator_with_db

    with pytest.raises(UrlSecurityError, match="영구 차단"):
        validator.validate_url("https://kemono.su/patreon/user/123")

    with pytest.raises(UrlSecurityError, match="재배포"):
        validator.validate_source_url("https://linkvertise.com/12345/cc")


def test_subfolder_depth_limit_and_traversal_guard() -> None:
    """심즈 4 하위 폴더 5단계 깊이 제한, 상위 탈출(..), 예약 장치명 차단을 검증합니다."""
    assert validate_subfolder_relpath(r"Hair\Creator\2026\Spring\Wave") == (
        "Hair/Creator/2026/Spring/Wave"
    )

    # 6단계 초과 차단
    with pytest.raises(SecurityValidationError, match="5단계"):
        validate_subfolder_relpath("L1/L2/L3/L4/L5/L6")

    # 상위 경로 탈출 차단
    with pytest.raises(SecurityValidationError):
        validate_subfolder_relpath("Hair/../../System32")

    # Windows 예약 이름 차단
    with pytest.raises(SecurityValidationError):
        validate_subfolder_relpath("CON/Hair")
