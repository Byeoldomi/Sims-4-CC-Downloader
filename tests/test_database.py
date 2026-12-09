"""로컬 SQLite 데이터베이스 모듈(src/storage/database.py) 단위 테스트 스위트.

5개 핵심 테이블 및 3개 인덱스 초기화, 제작자·CC 항목 CRUD,
CHECK 제약 조건 위반 예외, ON DELETE CASCADE 연쇄 삭제 동작을 검증합니다.
"""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from src.storage.database import DatabaseManager


@pytest.fixture
def db_manager(tmp_path: Path) -> DatabaseManager:
    """테스트마다 독립된 임시 SQLite 데이터베이스 매니저를 생성합니다.

    Args:
        tmp_path: pytest가 제공하는 테스트별 임시 디렉터리 경로.

    Returns:
        초기화가 완료된 DatabaseManager 인스턴스.
    """
    return DatabaseManager(db_path=tmp_path / "test_cc_downloader.db")


def test_initialize_tables_indexes_and_default_settings(
    db_manager: DatabaseManager,
) -> None:
    """5개 테이블, 3개 인덱스 및 기본 환경설정 초기화를 검증합니다.

    Args:
        db_manager: 테스트용 데이터베이스 매니저 픽스처.
    """
    with db_manager._connection() as conn:
        tables: set[str] = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        indexes: set[str] = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index';"
            ).fetchall()
        }

    expected_tables: set[str] = {
        "creators",
        "cc_items",
        "app_settings",
        "domain_rules",
        "achievements",
    }
    expected_indexes: set[str] = {
        "idx_cc_items_creator_id",
        "idx_cc_items_category",
        "idx_cc_items_file_hash",
    }

    assert expected_tables.issubset(tables)
    assert expected_indexes.issubset(indexes)
    assert db_manager.get_mods_folder_path() == ""
    assert db_manager.get_max_zip_size_mb() == 500


def test_creator_and_cc_item_crud(db_manager: DatabaseManager) -> None:
    """제작자 및 CC 항목의 등록·조인 조회·상태/해시 수정·중복 확인·삭제를 검증합니다.

    Args:
        db_manager: 테스트용 데이터베이스 매니저 픽스처.
    """
    creator_id: int = db_manager.add_creator(
        name="PlumbobArtist",
        platform="CurseForge",
        profile_url="https://www.curseforge.com/members/plumbobartist",
    )
    fetched_creator = db_manager.get_creator_by_id(creator_id)
    assert fetched_creator is not None
    assert fetched_creator["name"] == "PlumbobArtist"

    # 동일 이름 재조회 시 get_or_create_creator가 기존 ID 반환
    assert db_manager.get_or_create_creator("PlumbobArtist") == creator_id

    item_id: int = db_manager.add_cc_item(
        creator_id=creator_id,
        name="Pastel Cardigan",
        source_url="https://www.curseforge.com/sims4/mods/pastel-cardigan",
        download_url="https://www.curseforge.com/download/999",
        category="clothes",
        sub_folder="Clothes/Tops",
    )

    items = db_manager.list_cc_items(category="clothes")
    assert len(items) == 1
    assert items[0]["creator_name"] == "PlumbobArtist"
    assert items[0]["status"] == "pending"

    sample_hash: str = "f" * 64
    assert db_manager.is_duplicate_hash(sample_hash) is False

    updated: bool = db_manager.update_cc_item_status(
        item_id=item_id,
        status="completed",
        file_name="pastel_cardigan.package",
        file_hash=sample_hash,
    )
    assert updated is True
    assert db_manager.is_duplicate_hash(sample_hash) is True

    refreshed = db_manager.get_cc_item_by_id(item_id)
    assert refreshed is not None
    assert refreshed["status"] == "completed"
    assert refreshed["file_name"] == "pastel_cardigan.package"
    assert refreshed["downloaded_at"] is not None

    assert db_manager.delete_cc_item(item_id) is True
    assert db_manager.get_cc_item_by_id(item_id) is None


def test_settings_and_domain_rules_crud(db_manager: DatabaseManager) -> None:
    """환경설정 저장·조회 및 도메인 보안 규칙 등록·조회·삭제를 검증합니다.

    Args:
        db_manager: 테스트용 데이터베이스 매니저 픽스처.
    """
    db_manager.set_setting("mods_folder_path", r"C:\Sims4\Mods")
    db_manager.set_setting("max_zip_size_mb", "750")

    assert db_manager.get_mods_folder_path() == r"C:\Sims4\Mods"
    assert db_manager.get_max_zip_size_mb() == 750

    rule_id: int = db_manager.add_domain_rule(
        domain="WWW.CURSEFORGE.COM",
        rule_type="allow",
        note="공식 모드 허브",
    )
    rule = db_manager.get_domain_rule("www.curseforge.com")
    assert rule is not None
    assert rule["rule_type"] == "allow"

    assert len(db_manager.list_domain_rules(rule_type="allow")) == 1
    assert db_manager.delete_domain_rule(rule_id) is True
    assert db_manager.get_domain_rule("www.curseforge.com") is None


def test_check_constraints_reject_invalid_status_and_rule_type(
    db_manager: DatabaseManager,
) -> None:
    """status 및 rule_type의 CHECK 제약 조건 위반 시 예외가 발생하는지 검증합니다.

    Args:
        db_manager: 테스트용 데이터베이스 매니저 픽스처.
    """
    creator_id: int = db_manager.add_creator("ConstraintTester")

    # 애플리케이션 메서드 레벨 검증
    with pytest.raises(ValueError):
        db_manager.add_cc_item(
            creator_id=creator_id,
            name="Invalid Status Item",
            source_url="https://www.curseforge.com/1",
            download_url="https://www.curseforge.com/dl/1",
            status="unknown_status",
        )

    with pytest.raises(ValueError):
        db_manager.add_domain_rule("example.com", "invalid_rule")

    # SQLite DB 스키마 레벨 CHECK 제약 조건 직접 검증
    with pytest.raises(sqlite3.IntegrityError):
        with db_manager._connection() as conn:
            conn.execute(
                """
                INSERT INTO cc_items (
                    creator_id, name, source_url, download_url, status, created_at
                )
                VALUES (?, 'Bad', 'https://a.com', 'https://a.com/f', 'illegal', '2026-01-01');
                """,
                (creator_id,),
            )

    with pytest.raises(sqlite3.IntegrityError):
        with db_manager._connection() as conn:
            conn.execute(
                """
                INSERT INTO domain_rules (domain, rule_type, note, created_at)
                VALUES ('bad.example.com', 'deny_all', '', '2026-01-01');
                """
            )


def test_on_delete_cascade_removes_creator_cc_items(
    db_manager: DatabaseManager,
) -> None:
    """제작자 삭제 시 연결된 CC 항목이 ON DELETE CASCADE로 연쇄 삭제되는지 검증합니다.

    Args:
        db_manager: 테스트용 데이터베이스 매니저 픽스처.
    """
    creator_id: int = db_manager.add_creator("CascadeCreator", "Patreon")
    db_manager.add_cc_item(
        creator_id=creator_id,
        name="Item One",
        source_url="https://www.patreon.com/posts/1",
        download_url="https://www.patreon.com/file/1",
    )
    db_manager.add_cc_item(
        creator_id=creator_id,
        name="Item Two",
        source_url="https://www.patreon.com/posts/2",
        download_url="https://www.patreon.com/file/2",
    )
    assert len(db_manager.list_cc_items(creator_id=creator_id)) == 2

    assert db_manager.delete_creator(creator_id) is True
    assert db_manager.get_creator_by_id(creator_id) is None
    assert db_manager.list_cc_items(creator_id=creator_id) == []


def test_system_blocked_domains_cannot_be_added_to_allowlist(
    db_manager: DatabaseManager,
) -> None:
    """영구 차단 목록(무단 재배포·광고 단축 URL)이 허용 목록에 등록되지 않는지 검증합니다."""
    with pytest.raises(ValueError, match="영구 차단"):
        db_manager.add_domain_rule("kemono.su", "allow")

    with pytest.raises(ValueError, match="영구 차단"):
        db_manager.add_domain_rule("sub.linkvertise.com", "allow")

    # 일반 제작자 개인 홈페이지 도메인은 정상 등록 가능
    rule_id: int = db_manager.add_domain_rule(
        "aroundthesims4.com",
        "allow",
        "제작자 공식 개인 사이트",
    )
    assert rule_id > 0


def test_default_cdn_seeds_item_update_and_achievements(
    db_manager: DatabaseManager,
) -> None:
    """공식 CDN 시드, CC 항목 정보 수정 및 업적 자동 해금 동작을 검증합니다."""
    seeded_domains: int = db_manager.seed_default_domain_rules()
    assert seeded_domains >= 10
    assert db_manager.get_domain_rule("forgecdn.net") is not None
    assert db_manager.get_domain_rule("patreonusercontent.com") is not None
    assert db_manager.get_domain_rule("kakaocdn.net") is not None

    db_manager.seed_default_achievements()
    creator_id: int = db_manager.add_creator("SimArtist")
    item_id: int = db_manager.add_cc_item(
        creator_id=creator_id,
        name="Old Title",
        source_url="https://www.patreon.com/posts/10",
        download_url="https://www.patreon.com/file/10",
        category="hair",
        status="blocked",
    )

    unlocked_first = db_manager.evaluate_and_unlock_achievements()
    unlocked_codes = {a["code"] for a in unlocked_first}
    assert "FIRST_REGISTER" in unlocked_codes
    assert "SECURITY_GUARD" in unlocked_codes

    # 다운로드 URL 수정 시 blocked 상태가 pending으로 자동 초기화되는지 확인
    assert (
        db_manager.update_cc_item(
            item_id=item_id,
            creator_id=creator_id,
            name="Updated Skin Overlay",
            source_url="https://www.patreon.com/posts/10",
            download_url="https://simfileshare.net/download/777/",
            category="skin",
            sub_folder="Skin/SimArtist",
        )
        is True
    )
    updated_item = db_manager.get_cc_item_by_id(item_id)
    assert updated_item is not None
    assert updated_item["name"] == "Updated Skin Overlay"
    assert updated_item["category"] == "skin"
    assert updated_item["status"] == "pending"
