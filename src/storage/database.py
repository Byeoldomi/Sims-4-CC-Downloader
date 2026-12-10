"""Sims 4 CC Downloader의 로컬 SQLite 데이터베이스 관리 모듈.

제작자(creators), CC 항목(cc_items), 환경설정(app_settings), 도메인 보안 규칙(domain_rules),
업적(achievements) 5개 테이블의 스키마와 인덱스를 초기화하고,
안전한 파라미터 바인딩 및 WAL 동시성 모드 기반의 CRUD 메서드를 제공합니다.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Iterator
import unicodedata

from src.storage.config import (
    DEFAULT_MAX_ZIP_SIZE_MB,
    get_default_config,
    is_system_blocked_domain,
)

# 유효한 CC 항목 상태 값 및 도메인 규칙 유형 상수
VALID_CC_STATUSES: frozenset[str] = frozenset(
    {"pending", "downloading", "completed", "failed", "blocked"}
)
VALID_DOMAIN_RULE_TYPES: frozenset[str] = frozenset({"allow", "block"})

# 기본 환경설정 키 상수
SETTING_MODS_FOLDER_PATH: str = "mods_folder_path"
SETTING_MAX_ZIP_SIZE_MB: str = "max_zip_size_mb"

# 초기 기본 허용 도메인(화이트리스트) 및 공식 CDN 목록
DEFAULT_ALLOWED_DOMAINS: tuple[tuple[str, str], ...] = (
    ("simfileshare.net", "SimFileShare 공식 배포 도메인"),
    ("curseforge.com", "CurseForge 공식 배포 도메인"),
    ("forgecdn.net", "CurseForge 공식 파일 전송(CDN) 도메인"),
    ("patreon.com", "Patreon 공식 배포 도메인"),
    ("patreonusercontent.com", "Patreon 공식 첨부파일(CDN) 도메인"),
    ("blog.naver.com", "네이버 블로그 공식 배포 도메인"),
    ("pstatic.net", "네이버 블로그 공식 첨부파일(CDN) 도메인"),
    ("naver.net", "네이버 첨부파일 전송 도메인"),
    ("tistory.com", "티스토리 공식 배포 도메인"),
    ("kakaocdn.net", "티스토리/카카오 공식 첨부파일(CDN) 도메인"),
    ("daumcdn.net", "티스토리/다음 공식 첨부파일(CDN) 도메인"),
    ("tumblr.com", "텀블러 공식 배포 도메인"),
    ("drive.google.com", "구글 드라이브 공식 배포 도메인"),
    ("drive.usercontent.google.com", "구글 드라이브 파일 전송(CDN) 도메인"),
    ("dropbox.com", "드롭박스 공식 배포 도메인"),
    ("dl.dropboxusercontent.com", "드롭박스 파일 전송(CDN) 도메인"),
    ("mediafire.com", "MediaFire 공식 배포 도메인"),
)

# 기본 업적 시드 목록 (code, title, description)
DEFAULT_ACHIEVEMENTS: tuple[tuple[str, str, str], ...] = (
    ("FIRST_REGISTER", "첫 CC 수집가", "첫 번째 심즈 4 CC 항목을 목록에 등록했습니다."),
    (
        "FIRST_DOWNLOAD",
        "안전한 첫걸음",
        "3중 보안 검증을 통과하여 첫 CC 다운로드를 완료했습니다.",
    ),
    (
        "DOWNLOAD_10",
        "옷장 가득 CC",
        "누적 10개 이상의 CC 항목 다운로드를 완료했습니다.",
    ),
    (
        "CREATOR_5",
        "크리에이터 탐험가",
        "서로 다른 제작자 5명 이상의 CC 항목을 수집했습니다.",
    ),
    (
        "SECURITY_GUARD",
        "철벽 보안관",
        "위험하거나 허용되지 않은 파일 또는 링크를 보안 검증으로 차단했습니다.",
    ),
)


def _utc_now_iso() -> str:
    """현재 UTC 시각을 ISO 8601 형식 문자열로 반환합니다.

    Returns:
        예: '2026-12-08T14:20:00Z' 형태의 UTC 타임스탬프 문자열.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_text(value: str) -> str:
    """문자열 앞뒤 공백을 제거하고 한글 NFC 정규화를 적용합니다.

    Args:
        value: 정규화할 원본 문자열.

    Returns:
        NFC 정규화 및 공백 정리가 완료된 문자열.
    """
    return unicodedata.normalize("NFC", value.strip())


def _normalize_domain(domain: str) -> str:
    """도메인 문자열을 소문자 및 앞뒤 공백·마침표 제거 형태로 정규화합니다.

    Args:
        domain: 정규화할 도메인 문자열.

    Returns:
        소문자로 통일된 도메인 문자열.
    """
    return _normalize_text(domain).lower().rstrip(".")


class DatabaseManager:
    """SQLite 데이터베이스 연결, 스키마 초기화 및 CRUD 작업을 담당하는 클래스.

    Attributes:
        db_path: SQLite 데이터베이스 파일의 pathlib.Path 경로.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        """데이터베이스 매니저를 초기화하고 필수 테이블과 인덱스를 보장합니다.

        Args:
            db_path: 사용할 SQLite DB 파일 경로. 생략 시 기본 설정의 DB_PATH를 사용합니다.
        """
        resolved_path: Path = (
            db_path if db_path is not None else get_default_config().db_path
        )
        self.db_path: Path = Path(resolved_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """외래 키 제약 조건 및 WAL 동시성 모드가 활성화된 SQLite 연결을 제공합니다.

        정상 종료 시 트랜잭션을 커밋하고, 예외 발생 시 롤백한 뒤 연결을 닫습니다.

        Yields:
            sqlite3.Row 팩토리가 설정된 SQLite 연결 객체.
        """
        conn: sqlite3.Connection = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """5개 핵심 테이블, 성능 최적화 인덱스 3개, 기본 환경설정을 초기화합니다."""
        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.cursor()

            # 1. creators 테이블
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS creators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    platform TEXT NOT NULL DEFAULT '',
                    profile_url TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )

            # 2. cc_items 테이블
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS cc_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    creator_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    download_url TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'etc',
                    sub_folder TEXT NOT NULL DEFAULT '',
                    file_name TEXT,
                    file_hash TEXT,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'downloading', 'completed', 'failed', 'blocked')),
                    downloaded_at TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id) REFERENCES creators(id) ON DELETE CASCADE
                );
                """
            )

            # 3. app_settings 테이블
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

            # 4. domain_rules 테이블
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS domain_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    rule_type TEXT NOT NULL CHECK (rule_type IN ('allow', 'block')),
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )

            # 5. achievements 테이블
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS achievements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    unlocked_at TEXT
                );
                """
            )

            # 6. 성능 최적화 인덱스 3개
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cc_items_creator_id
                ON cc_items(creator_id);
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cc_items_category
                ON cc_items(category);
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cc_items_file_hash
                ON cc_items(file_hash);
                """
            )

            # 기본 환경설정 값 보장 (이미 존재하면 덮어쓰지 않음)
            now: str = _utc_now_iso()
            default_settings: list[tuple[str, str, str]] = [
                (SETTING_MODS_FOLDER_PATH, "", now),
                (SETTING_MAX_ZIP_SIZE_MB, str(DEFAULT_MAX_ZIP_SIZE_MB), now),
            ]
            cursor.executemany(
                """
                INSERT OR IGNORE INTO app_settings (key, value, updated_at)
                VALUES (?, ?, ?);
                """,
                default_settings,
            )

    # ------------------------------------------------------------------
    # 제작자(creators) CRUD
    # ------------------------------------------------------------------

    def add_creator(
        self,
        name: str,
        platform: str = "",
        profile_url: str = "",
    ) -> int:
        """신규 제작자를 등록하고 생성된 고유 ID를 반환합니다.

        Args:
            name: 제작자 이름 (고유값).
            platform: 주요 활동 플랫폼 (예: Patreon, CurseForge, Tumblr).
            profile_url: 제작자 공식 프로필 URL.

        Returns:
            새로 등록된 제작자의 정수 ID.

        Raises:
            ValueError: 제작자 이름이 비어 있는 경우.
            sqlite3.IntegrityError: 동일한 이름의 제작자가 이미 존재하는 경우.
        """
        normalized_name: str = _normalize_text(name)
        if not normalized_name:
            raise ValueError("제작자 이름은 비어 있을 수 없습니다.")

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                INSERT INTO creators (name, platform, profile_url, created_at)
                VALUES (?, ?, ?, ?);
                """,
                (
                    normalized_name,
                    _normalize_text(platform),
                    profile_url.strip(),
                    _utc_now_iso(),
                ),
            )
            return int(cursor.lastrowid)

    def get_creator_by_id(self, creator_id: int) -> dict[str, Any] | None:
        """고유 ID로 제작자 정보를 조회합니다.

        Args:
            creator_id: 조회할 제작자의 ID.

        Returns:
            제작자 정보 딕셔너리. 존재하지 않으면 None.
        """
        with self._connection() as conn:
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM creators WHERE id = ?;",
                (creator_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_creator_by_name(self, name: str) -> dict[str, Any] | None:
        """이름으로 제작자 정보를 조회합니다.

        Args:
            name: 조회할 제작자 이름.

        Returns:
            제작자 정보 딕셔너리. 존재하지 않으면 None.
        """
        normalized_name: str = _normalize_text(name)
        with self._connection() as conn:
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM creators WHERE name = ?;",
                (normalized_name,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_or_create_creator(
        self,
        name: str,
        platform: str = "",
        profile_url: str = "",
    ) -> int:
        """제작자가 존재하면 기존 ID를 반환하고, 없으면 새로 등록합니다.

        Args:
            name: 제작자 이름.
            platform: 주요 활동 플랫폼.
            profile_url: 제작자 공식 프로필 URL.

        Returns:
            기존 또는 새로 생성된 제작자의 ID.
        """
        existing: dict[str, Any] | None = self.get_creator_by_name(name)
        if existing is not None:
            return int(existing["id"])
        return self.add_creator(name=name, platform=platform, profile_url=profile_url)

    def list_creators(self) -> list[dict[str, Any]]:
        """등록된 모든 제작자 목록을 이름 오름차순으로 조회합니다.

        Returns:
            제작자 정보 딕셔너리 리스트.
        """
        with self._connection() as conn:
            rows: list[sqlite3.Row] = conn.execute(
                "SELECT * FROM creators ORDER BY name COLLATE NOCASE ASC;"
            ).fetchall()
            return [dict(row) for row in rows]

    def delete_creator(self, creator_id: int) -> bool:
        """제작자를 삭제합니다. 연결된 CC 항목도 ON DELETE CASCADE로 함께 삭제됩니다.

        Args:
            creator_id: 삭제할 제작자의 ID.

        Returns:
            삭제된 행이 있으면 True, 대상이 없으면 False.
        """
        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                "DELETE FROM creators WHERE id = ?;",
                (creator_id,),
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # CC 항목(cc_items) CRUD 및 해시 중복 확인
    # ------------------------------------------------------------------

    def add_cc_item(
        self,
        creator_id: int,
        name: str,
        source_url: str,
        download_url: str,
        category: str = "etc",
        sub_folder: str = "",
        file_name: str | None = None,
        file_hash: str | None = None,
        status: str = "pending",
    ) -> int:
        """신규 CC 항목을 등록하고 생성된 고유 ID를 반환합니다.

        Args:
            creator_id: 제작자 ID (creators.id 외래 키).
            name: CC 항목 이름.
            source_url: 공식 배포글 페이지 URL.
            download_url: 실제 다운로드 URL.
            category: CC 유형 (예: hair, clothes, makeup, skin, preset, accessory, pose, furniture, build, etc).
            sub_folder: Mods 폴더 내 배치할 하위 폴더 경로.
            file_name: 저장된 파일명 (선택).
            file_hash: SHA-256 해시 값 (선택).
            status: 초기 상태 ('pending', 'downloading', 'completed', 'failed', 'blocked').

        Returns:
            새로 등록된 CC 항목의 정수 ID.

        Raises:
            ValueError: 필수 텍스트가 비어 있거나 status 값이 허용 목록에 없는 경우.
            sqlite3.IntegrityError: 존재하지 않는 creator_id를 참조한 경우.
        """
        normalized_name: str = _normalize_text(name)
        if not normalized_name:
            raise ValueError("CC 항목 이름은 비어 있을 수 없습니다.")
        if status not in VALID_CC_STATUSES:
            raise ValueError(
                f"허용되지 않는 상태 값입니다: {status} (허용: {sorted(VALID_CC_STATUSES)})"
            )

        normalized_file_name: str | None = (
            _normalize_text(file_name) if file_name is not None else None
        )
        normalized_hash: str | None = (
            file_hash.strip().lower() if file_hash is not None else None
        )
        downloaded_at: str | None = _utc_now_iso() if status == "completed" else None

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                INSERT INTO cc_items (
                    creator_id, name, source_url, download_url,
                    category, sub_folder, file_name, file_hash,
                    status, downloaded_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    creator_id,
                    normalized_name,
                    source_url.strip(),
                    download_url.strip(),
                    _normalize_text(category),
                    _normalize_text(sub_folder),
                    normalized_file_name,
                    normalized_hash,
                    status,
                    downloaded_at,
                    _utc_now_iso(),
                ),
            )
            return int(cursor.lastrowid)

    def update_cc_item(
        self,
        item_id: int,
        creator_id: int,
        name: str,
        source_url: str,
        download_url: str,
        category: str = "etc",
        sub_folder: str = "",
    ) -> bool:
        """등록된 CC 항목의 기본 메타데이터(이름, 제작자, URL, 유형, 하위 폴더)를 수정합니다.

        다운로드 URL이 기존과 달라진 경우 차단/실패 상태였던 항목을 'pending'으로 초기화합니다.

        Args:
            item_id: 수정할 CC 항목 ID.
            creator_id: 변경할 제작자 ID.
            name: 변경할 CC 이름.
            source_url: 변경할 배포글 URL.
            download_url: 변경할 다운로드 URL.
            category: 변경할 CC 유형.
            sub_folder: 변경할 하위 폴더 경로.

        Returns:
            수정된 행이 있으면 True, 대상 ID가 없으면 False.

        Raises:
            ValueError: 필수 필드가 비어 있는 경우.
        """
        normalized_name: str = _normalize_text(name)
        if not normalized_name:
            raise ValueError("CC 항목 이름은 비어 있을 수 없습니다.")
        cleaned_source: str = source_url.strip()
        cleaned_download: str = download_url.strip()
        if not cleaned_source or not cleaned_download:
            raise ValueError("배포글 URL과 다운로드 URL은 비어 있을 수 없습니다.")

        existing: dict[str, Any] | None = self.get_cc_item_by_id(item_id)
        if existing is None:
            return False

        next_status: str = str(existing["status"])
        if cleaned_download != str(existing["download_url"]) and next_status in {
            "failed",
            "blocked",
        }:
            next_status = "pending"

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                UPDATE cc_items
                SET creator_id = ?,
                    name = ?,
                    source_url = ?,
                    download_url = ?,
                    category = ?,
                    sub_folder = ?,
                    status = ?
                WHERE id = ?;
                """,
                (
                    creator_id,
                    normalized_name,
                    cleaned_source,
                    cleaned_download,
                    _normalize_text(category) or "etc",
                    _normalize_text(sub_folder),
                    next_status,
                    item_id,
                ),
            )
            return cursor.rowcount > 0

    def get_cc_item_by_id(self, item_id: int) -> dict[str, Any] | None:
        """고유 ID로 단일 CC 항목을 제작자 정보와 함께 조인하여 조회합니다.

        Args:
            item_id: 조회할 CC 항목의 ID.

        Returns:
            제작자 이름(creator_name)이 포함된 CC 항목 딕셔너리. 없으면 None.
        """
        with self._connection() as conn:
            row: sqlite3.Row | None = conn.execute(
                """
                SELECT
                    ci.*,
                    c.name AS creator_name,
                    c.platform AS creator_platform
                FROM cc_items AS ci
                INNER JOIN creators AS c ON ci.creator_id = c.id
                WHERE ci.id = ?;
                """,
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_cc_items(
        self,
        creator_id: int | None = None,
        category: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """CC 항목 목록을 제작자 이름과 조인하여 조회합니다.

        Args:
            creator_id: 특정 제작자로 필터링할 ID (선택).
            category: 특정 유형으로 필터링할 카테고리명 (선택).
            status: 특정 상태로 필터링할 상태 값 (선택).

        Returns:
            제작자 이름(creator_name)이 포함된 CC 항목 딕셔너리 리스트.
        """
        conditions: list[str] = []
        params: list[Any] = []

        if creator_id is not None:
            conditions.append("ci.creator_id = ?")
            params.append(creator_id)
        if category is not None:
            conditions.append("ci.category = ?")
            params.append(_normalize_text(category))
        if status is not None:
            if status not in VALID_CC_STATUSES:
                raise ValueError(f"허용되지 않는 상태 필터입니다: {status}")
            conditions.append("ci.status = ?")
            params.append(status)

        where_clause: str = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        query: str = f"""
            SELECT
                ci.*,
                c.name AS creator_name,
                c.platform AS creator_platform
            FROM cc_items AS ci
            INNER JOIN creators AS c ON ci.creator_id = c.id
            {where_clause}
            ORDER BY ci.created_at DESC, ci.id DESC;
        """

        with self._connection() as conn:
            rows: list[sqlite3.Row] = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def update_cc_item_status(
        self,
        item_id: int,
        status: str,
        file_name: str | None = None,
        file_hash: str | None = None,
        downloaded_at: str | None = None,
    ) -> bool:
        """CC 항목의 진행 상태 및 파일명·SHA-256 해시 정보를 업데이트합니다.

        상태가 'completed'로 변경되고 downloaded_at이 지정되지 않으면 현재 UTC 시각을 자동 기록합니다.

        Args:
            item_id: 수정할 CC 항목 ID.
            status: 변경할 상태 값.
            file_name: 갱신할 파일명 (생략 시 기존 값 유지).
            file_hash: 갱신할 SHA-256 해시 값 (생략 시 기존 값 유지).
            downloaded_at: 다운로드 완료 시각 ISO 문자열 (생략 시 completed 상태에서 자동 기록).

        Returns:
            업데이트된 행이 있으면 True, 대상 ID가 없으면 False.

        Raises:
            ValueError: status 값이 허용 목록에 없는 경우.
        """
        if status not in VALID_CC_STATUSES:
            raise ValueError(
                f"허용되지 않는 상태 값입니다: {status} (허용: {sorted(VALID_CC_STATUSES)})"
            )

        updates: list[str] = ["status = ?"]
        params: list[Any] = [status]

        if file_name is not None:
            updates.append("file_name = ?")
            params.append(_normalize_text(file_name))

        if file_hash is not None:
            updates.append("file_hash = ?")
            params.append(file_hash.strip().lower())

        effective_downloaded_at: str | None = downloaded_at
        if effective_downloaded_at is None and status == "completed":
            effective_downloaded_at = _utc_now_iso()

        if effective_downloaded_at is not None:
            updates.append("downloaded_at = ?")
            params.append(effective_downloaded_at)

        params.append(item_id)
        query: str = f"UPDATE cc_items SET {', '.join(updates)} WHERE id = ?;"

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(query, params)
            return cursor.rowcount > 0

    def delete_cc_item(self, item_id: int) -> bool:
        """지정한 ID의 CC 항목을 삭제합니다.

        Args:
            item_id: 삭제할 CC 항목 ID.

        Returns:
            삭제된 행이 있으면 True, 대상이 없으면 False.
        """
        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                "DELETE FROM cc_items WHERE id = ?;",
                (item_id,),
            )
            return cursor.rowcount > 0

    def find_cc_item_by_hash(
        self,
        file_hash: str,
        exclude_item_id: int | None = None,
    ) -> dict[str, Any] | None:
        """SHA-256 파일 해시와 일치하는 기존 CC 항목을 조회합니다.

        Args:
            file_hash: 조회할 SHA-256 16진수 해시 문자열.
            exclude_item_id: 자기 자신과의 중복 판정을 피하기 위해 제외할 항목 ID (선택).

        Returns:
            일치하는 CC 항목 딕셔너리 (제작자 이름 포함). 없으면 None.
        """
        normalized_hash: str = file_hash.strip().lower()
        if not normalized_hash:
            return None

        with self._connection() as conn:
            if exclude_item_id is not None:
                row: sqlite3.Row | None = conn.execute(
                    """
                    SELECT
                        ci.*,
                        c.name AS creator_name,
                        c.platform AS creator_platform
                    FROM cc_items AS ci
                    INNER JOIN creators AS c ON ci.creator_id = c.id
                    WHERE ci.file_hash = ? AND ci.id != ?
                    LIMIT 1;
                    """,
                    (normalized_hash, exclude_item_id),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT
                        ci.*,
                        c.name AS creator_name,
                        c.platform AS creator_platform
                    FROM cc_items AS ci
                    INNER JOIN creators AS c ON ci.creator_id = c.id
                    WHERE ci.file_hash = ?
                    LIMIT 1;
                    """,
                    (normalized_hash,),
                ).fetchone()
            return dict(row) if row is not None else None

    def is_duplicate_hash(
        self,
        file_hash: str,
        exclude_item_id: int | None = None,
    ) -> bool:
        """동일한 SHA-256 해시를 가진 파일이 이미 등록되어 있는지 확인합니다.

        Args:
            file_hash: 중복 여부를 확인할 SHA-256 해시 문자열.
            exclude_item_id: 제외할 자기 자신의 항목 ID (선택).

        Returns:
            동일 해시가 존재하면 True, 아니면 False.
        """
        return (
            self.find_cc_item_by_hash(file_hash, exclude_item_id=exclude_item_id)
            is not None
        )

    # ------------------------------------------------------------------
    # 환경설정(app_settings) CRUD
    # ------------------------------------------------------------------

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        """지정한 키의 환경설정 값을 조회합니다.

        Args:
            key: 조회할 설정 키 (예: 'mods_folder_path', 'max_zip_size_mb').
            default: 설정 키가 없을 때 반환할 기본값.

        Returns:
            저장된 설정 문자열 값. 키가 없으면 default 반환.
        """
        with self._connection() as conn:
            row: sqlite3.Row | None = conn.execute(
                "SELECT value FROM app_settings WHERE key = ?;",
                (key.strip(),),
            ).fetchone()
            return str(row["value"]) if row is not None else default

    def get_all_settings(self) -> dict[str, str]:
        """저장된 모든 환경설정 키-값 쌍을 딕셔너리로 조회합니다.

        Returns:
            {설정 키: 설정 값} 형태의 딕셔너리.
        """
        with self._connection() as conn:
            rows: list[sqlite3.Row] = conn.execute(
                "SELECT key, value FROM app_settings ORDER BY key ASC;"
            ).fetchall()
            return {str(row["key"]): str(row["value"]) for row in rows}

    def set_setting(self, key: str, value: str) -> None:
        """환경설정 값을 저장하거나 기존 키의 값을 갱신합니다.

        Args:
            key: 저장할 설정 키.
            value: 저장할 설정 값 문자열.

        Raises:
            ValueError: 설정 키가 비어 있는 경우.
        """
        cleaned_key: str = key.strip()
        if not cleaned_key:
            raise ValueError("환경설정 키는 비어 있을 수 없습니다.")

        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at;
                """,
                (cleaned_key, str(value), _utc_now_iso()),
            )

    def get_mods_folder_path(self) -> str:
        """설정된 심즈 4 Mods 폴더 경로 문자열을 반환합니다.

        Returns:
            저장된 Mods 폴더 경로. 미설정 시 빈 문자열.
        """
        return self.get_setting(SETTING_MODS_FOLDER_PATH, "") or ""

    def get_max_zip_size_mb(self) -> int:
        """설정된 최대 압축 해제 허용 용량(MB)을 정수로 반환합니다.

        Returns:
            최대 압축 해제 허용 용량(MB). 파싱 실패 시 기본값(500) 반환.
        """
        raw_value: str | None = self.get_setting(
            SETTING_MAX_ZIP_SIZE_MB, str(DEFAULT_MAX_ZIP_SIZE_MB)
        )
        try:
            parsed: int = (
                int(raw_value) if raw_value is not None else DEFAULT_MAX_ZIP_SIZE_MB
            )
            return parsed if parsed > 0 else DEFAULT_MAX_ZIP_SIZE_MB
        except ValueError:
            return DEFAULT_MAX_ZIP_SIZE_MB

    # ------------------------------------------------------------------
    # 도메인 보안 규칙(domain_rules) CRUD
    # ------------------------------------------------------------------

    def add_domain_rule(
        self,
        domain: str,
        rule_type: str,
        note: str = "",
    ) -> int:
        """도메인 허용(allow) 또는 차단(block) 규칙을 추가합니다.

        영구 차단 목록(SYSTEM_BLOCKED_DOMAINS)에 해당하는 도메인은 절대 'allow'로 추가할 수 없습니다.

        Args:
            domain: 규칙을 적용할 도메인명 (예: 'www.curseforge.com').
            rule_type: 규칙 유형 ('allow' 또는 'block').
            note: 규칙 추가 사유 메모.

        Returns:
            새로 등록된 도메인 규칙의 정수 ID.

        Raises:
            ValueError: 도메인이 비어 있거나, 형식이 잘못되었거나, 영구 차단 도메인을 허용하려 하거나,
                rule_type이 유효하지 않은 경우.
            sqlite3.IntegrityError: 동일한 도메인 규칙이 이미 존재하는 경우.
        """
        normalized_domain: str = _normalize_domain(domain)
        if not normalized_domain:
            raise ValueError("도메인은 비어 있을 수 없습니다.")
        if any(ch in normalized_domain for ch in ("/", ":", " ", "?", "#")):
            raise ValueError(
                f"도메인에는 프로토콜(https://)이나 경로(/), 포트(:)를 포함할 수 없습니다: {domain}"
            )
        if rule_type not in VALID_DOMAIN_RULE_TYPES:
            raise ValueError(
                f"허용되지 않는 도메인 규칙 유형입니다: {rule_type} "
                f"(허용: {sorted(VALID_DOMAIN_RULE_TYPES)})"
            )
        if rule_type == "allow" and is_system_blocked_domain(normalized_domain):
            raise ValueError(
                f"영구 차단 대상(무단 재배포 또는 광고 단축 도메인)은 허용 목록에 추가할 수 없습니다: "
                f"{normalized_domain}"
            )

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                INSERT INTO domain_rules (domain, rule_type, note, created_at)
                VALUES (?, ?, ?, ?);
                """,
                (
                    normalized_domain,
                    rule_type,
                    _normalize_text(note),
                    _utc_now_iso(),
                ),
            )
            return int(cursor.lastrowid)

    def get_domain_rule(self, domain: str) -> dict[str, Any] | None:
        """특정 도메인에 등록된 보안 규칙을 조회합니다.

        Args:
            domain: 조회할 도메인 문자열.

        Returns:
            도메인 규칙 딕셔너리. 등록된 규칙이 없으면 None.
        """
        normalized_domain: str = _normalize_domain(domain)
        with self._connection() as conn:
            row: sqlite3.Row | None = conn.execute(
                "SELECT * FROM domain_rules WHERE domain = ?;",
                (normalized_domain,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_domain_rules(
        self,
        rule_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """등록된 도메인 보안 규칙 목록을 조회합니다.

        Args:
            rule_type: 'allow' 또는 'block' 필터. 생략 시 전체 규칙 반환.

        Returns:
            도메인 규칙 딕셔너리 리스트.

        Raises:
            ValueError: rule_type 필터가 유효하지 않은 경우.
        """
        if rule_type is not None and rule_type not in VALID_DOMAIN_RULE_TYPES:
            raise ValueError(f"허용되지 않는 도메인 규칙 필터입니다: {rule_type}")

        with self._connection() as conn:
            if rule_type is not None:
                rows: list[sqlite3.Row] = conn.execute(
                    "SELECT * FROM domain_rules WHERE rule_type = ? ORDER BY domain ASC;",
                    (rule_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM domain_rules ORDER BY rule_type ASC, domain ASC;"
                ).fetchall()
            return [dict(row) for row in rows]

    def delete_domain_rule(self, rule_id: int) -> bool:
        """지정한 ID의 도메인 보안 규칙을 삭제합니다.

        Args:
            rule_id: 삭제할 규칙 ID.

        Returns:
            삭제된 행이 있으면 True, 대상이 없으면 False.
        """
        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                "DELETE FROM domain_rules WHERE id = ?;",
                (rule_id,),
            )
            return cursor.rowcount > 0

    def seed_default_domain_rules(self) -> int:
        """기본 허용 도메인(화이트리스트) 및 공식 CDN 목록을 중복 없이 초기 등록합니다.

        이미 등록된 도메인은 기존 규칙(allow/block)을 덮어쓰지 않고 유지합니다.

        Returns:
            새로 추가된 기본 허용 도메인 규칙 수.
        """
        now: str = _utc_now_iso()
        rows: list[tuple[str, str, str, str]] = [
            (_normalize_domain(domain), "allow", _normalize_text(note), now)
            for domain, note in DEFAULT_ALLOWED_DOMAINS
        ]
        with self._connection() as conn:
            before: int = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO domain_rules (domain, rule_type, note, created_at)
                VALUES (?, ?, ?, ?);
                """,
                rows,
            )
            return conn.total_changes - before

    # ------------------------------------------------------------------
    # 업적(achievements) CRUD 및 조건 자동 평가
    # ------------------------------------------------------------------

    def seed_default_achievements(self) -> int:
        """기본 업적 정의 목록을 중복 없이 초기 등록합니다.

        Returns:
            새로 추가된 업적 정의 수.
        """
        rows: list[tuple[str, str, str]] = [
            (code.strip(), _normalize_text(title), _normalize_text(desc))
            for code, title, desc in DEFAULT_ACHIEVEMENTS
        ]
        with self._connection() as conn:
            before: int = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO achievements (code, title, description, unlocked_at)
                VALUES (?, ?, ?, NULL);
                """,
                rows,
            )
            return conn.total_changes - before

    def add_achievement(
        self,
        code: str,
        title: str,
        description: str = "",
    ) -> int:
        """신규 업적 정의를 등록합니다.

        Args:
            code: 업적 고유 코드 (예: 'FIRST_DOWNLOAD').
            title: 사용자에게 표시할 업적 제목.
            description: 업적 달성 조건 설명.

        Returns:
            등록된 업적의 정수 ID.

        Raises:
            ValueError: code 또는 title이 비어 있는 경우.
            sqlite3.IntegrityError: 동일한 code가 이미 존재하는 경우.
        """
        cleaned_code: str = code.strip()
        cleaned_title: str = _normalize_text(title)
        if not cleaned_code or not cleaned_title:
            raise ValueError("업적 코드와 제목은 비어 있을 수 없습니다.")

        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                INSERT INTO achievements (code, title, description, unlocked_at)
                VALUES (?, ?, ?, NULL);
                """,
                (cleaned_code, cleaned_title, _normalize_text(description)),
            )
            return int(cursor.lastrowid)

    def unlock_achievement(self, code: str) -> bool:
        """지정한 코드의 업적을 달성 처리하고 달성 시각을 기록합니다.

        Args:
            code: 달성 처리할 업적 코드.

        Returns:
            새로 달성 처리되었으면 True, 이미 달성되었거나 코드가 없으면 False.
        """
        with self._connection() as conn:
            cursor: sqlite3.Cursor = conn.execute(
                """
                UPDATE achievements
                SET unlocked_at = ?
                WHERE code = ? AND unlocked_at IS NULL;
                """,
                (_utc_now_iso(), code.strip()),
            )
            return cursor.rowcount > 0

    def list_achievements(self) -> list[dict[str, Any]]:
        """등록된 모든 업적 목록을 조회합니다.

        Returns:
            업적 정보 딕셔너리 리스트.
        """
        with self._connection() as conn:
            rows: list[sqlite3.Row] = conn.execute(
                "SELECT * FROM achievements ORDER BY id ASC;"
            ).fetchall()
            return [dict(row) for row in rows]

    def evaluate_and_unlock_achievements(self) -> list[dict[str, Any]]:
        """현재 CC 수집·다운로드·차단 통계를 평가하여 새로 달성된 업적을 해금합니다.

        Returns:
            이번 호출로 새롭게 달성된 업적 딕셔너리 리스트.
        """
        with self._connection() as conn:
            total_items: int = int(
                conn.execute("SELECT COUNT(*) FROM cc_items;").fetchone()[0]
            )
            completed_items: int = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cc_items WHERE status = 'completed';"
                ).fetchone()[0]
            )
            blocked_items: int = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cc_items WHERE status = 'blocked';"
                ).fetchone()[0]
            )
            distinct_creators: int = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT creator_id) FROM cc_items;"
                ).fetchone()[0]
            )

        candidate_codes: list[str] = []
        if total_items >= 1:
            candidate_codes.append("FIRST_REGISTER")
        if completed_items >= 1:
            candidate_codes.append("FIRST_DOWNLOAD")
        if completed_items >= 10:
            candidate_codes.append("DOWNLOAD_10")
        if distinct_creators >= 5:
            candidate_codes.append("CREATOR_5")
        if blocked_items >= 1:
            candidate_codes.append("SECURITY_GUARD")

        newly_unlocked_codes: set[str] = set()
        for code in candidate_codes:
            if self.unlock_achievement(code):
                newly_unlocked_codes.add(code)

        if not newly_unlocked_codes:
            return []

        return [
            ach
            for ach in self.list_achievements()
            if ach["code"] in newly_unlocked_codes
        ]
