"""Sims 4 CC Downloader의 기본 경로 및 보안 제한 수치 설정 모듈.

개발 환경과 PyInstaller(.exe) 패키징 환경을 자동으로 구분하여 읽기 전용 리소스 경로(UI)와
영구 사용자 데이터 경로(DB, 백업, 격리 폴더, 로그)를 분리하고,
보안 검증에 사용되는 기본 제한 수치 및 시스템 영구 차단 도메인 목록을 정의합니다.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sys

APP_DIR_NAME: str = "Sims4CCDownloader"


def _is_protected_system_path(directory: Path) -> bool:
    """지정된 경로가 Windows 시스템 보호 폴더(Program Files, Windows 등) 하위인지 확인합니다.

    Args:
        directory: 검사할 디렉터리 경로.

    Returns:
        쓰기가 제한되는 시스템 보호 경로 하위이면 True.
    """
    resolved: Path = directory.resolve()
    env_keys: tuple[str, ...] = (
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "SystemRoot",
    )
    for key in env_keys:
        raw_env: str = os.environ.get(key, "").strip()
        if not raw_env:
            continue
        protected_root: Path = Path(raw_env).resolve()
        if resolved == protected_root or resolved.is_relative_to(protected_root):
            return True
    return False


def _is_directory_writable(directory: Path) -> bool:
    """디렉터리(또는 상위 디렉터리)에 쓰기 권한이 있는지 안전하게 확인합니다.

    Args:
        directory: 쓰기 가능 여부를 검사할 대상 디렉터리.

    Returns:
        포터블 데이터 폴더 생성이 가능하면 True, 권한이 제한되면 False.
    """
    try:
        resolved: Path = directory.resolve()
        if _is_protected_system_path(resolved):
            return False
        check_target: Path = resolved if resolved.exists() else resolved.parent
        return check_target.exists() and os.access(check_target, os.W_OK)
    except OSError:
        return False


def resolve_bundle_root() -> Path:
    """읽기 전용 번들 리소스(UI 파일 등)의 기준 루트 경로를 반환합니다.

    PyInstaller 패키징 실행(sys.frozen) 시에는 임시 압축 해제 경로(sys._MEIPASS)를 반환하고,
    일반 파이썬 실행 시에는 프로젝트 루트 경로를 반환합니다.

    Returns:
        번들 리소스 루트 디렉터리 경로.
    """
    if getattr(sys, "frozen", False):
        meipass: str | None = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def resolve_ui_dir(bundle_root: Path | None = None) -> Path:
    """HTML/CSS/JS 화면 리소스가 위치한 디렉터리 경로를 반환합니다.

    Args:
        bundle_root: 기준 번들 루트 경로. 생략 시 자동 탐지합니다.

    Returns:
        index.html이 위치한 UI 디렉터리 경로.
    """
    root: Path = bundle_root if bundle_root is not None else resolve_bundle_root()
    src_ui: Path = root / "src" / "ui"
    if src_ui.exists():
        return src_ui
    fallback_ui: Path = root / "ui"
    return fallback_ui if fallback_ui.exists() else src_ui


def resolve_portable_data_dir() -> Path:
    """실행 환경에 맞는 영구 로컬 데이터 디렉터리(data/) 경로를 결정합니다.

    - 일반 개발 실행: <프로젝트 루트>/data
    - .exe 패키징 실행(포터블 우선): <.exe 폴더>/data
      단, Program Files 등 쓰기 권한이 없는 폴더에 .exe가 위치한 경우
      %LOCALAPPDATA%/Sims4CCDownloader/data 경로로 자동 우회하여 DB 증발 및 권한 오류를 방지합니다.

    Returns:
        영구 저장 가능한 data 디렉터리 경로.
    """
    if getattr(sys, "frozen", False):
        exe_dir: Path = Path(sys.executable).resolve().parent
        portable_dir: Path = exe_dir / "data"
        if _is_directory_writable(exe_dir):
            return portable_dir

        local_appdata: str = os.environ.get("LOCALAPPDATA", "").strip()
        base_fallback: Path = (
            Path(local_appdata) if local_appdata else (Path.home() / "AppData" / "Local")
        )
        return (base_fallback / APP_DIR_NAME / "data").resolve()

    return Path(__file__).resolve().parent.parent.parent / "data"


# 프로젝트 루트 및 주요 하위 디렉터리 기본 경로
PROJECT_ROOT: Path = resolve_bundle_root()
SRC_DIR: Path = PROJECT_ROOT / "src"
UI_DIR: Path = resolve_ui_dir(PROJECT_ROOT)

# 실행 시 자동 생성되는 영구 로컬 데이터 경로
DATA_DIR: Path = resolve_portable_data_dir()
DB_PATH: Path = DATA_DIR / "cc_downloader.db"
STAGING_DIR: Path = DATA_DIR / "staging"
BACKUPS_DIR: Path = DATA_DIR / "backups"
LOGS_DIR: Path = DATA_DIR / "logs"

# 보안 및 다운로드 제한 기본 수치
DEFAULT_MAX_ZIP_SIZE_MB: int = 500
BYTES_PER_MEGABYTE: int = 1024 * 1024
DEFAULT_MAX_ZIP_SIZE_BYTES: int = DEFAULT_MAX_ZIP_SIZE_MB * BYTES_PER_MEGABYTE
DEFAULT_REQUEST_TIMEOUT_SECONDS: int = 30
DEFAULT_DOWNLOAD_CHUNK_SIZE_BYTES: int = 8192
MAX_ZIP_ENTRY_COUNT: int = 1000
MAX_SUBFOLDER_DEPTH: int = 5

# 심즈 4 커스텀 콘텐츠(CC) 및 압축 파일 허용 확장자 (.package 단독 허용, .ts4script 원천 차단)
ALLOWED_CC_EXTENSIONS: frozenset[str] = frozenset({".package"})
ALLOWED_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip"})

# 사용자가 UI나 DB를 통해 절대 허용(allow)할 수 없는 영구 차단 도메인 목록
# (무단 유료 재배포 사이트 및 악성코드 위험이 높은 광고성 단축 URL 경유지)
SYSTEM_BLOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "kemono.su",
        "kemono.party",
        "kemono.cr",
        "coomer.su",
        "coomer.party",
        "paysites.mustbedestroyed.org",
        "downwithpatreon.org",
        "ts4rebels.cc",
        "simfileshare-leaks.com",
        "adf.ly",
        "ay.gy",
        "j.gs",
        "q.gs",
        "linkvertise.com",
        "link-target.net",
        "link-center.net",
        "link-hub.net",
        "up-to-down.net",
        "shorte.st",
        "sh.st",
        "bc.vc",
        "ouo.io",
        "ouo.press",
        "exe.io",
        "za.gl",
        "cutwin.com",
        "shrinkme.io",
        "bit.ly",
        "tinyurl.com",
    }
)


def is_system_blocked_domain(hostname: str) -> bool:
    """주어진 도메인이 영구 차단 목록(시스템 블랙리스트) 또는 그 하위 도메인인지 확인합니다.

    Args:
        hostname: 검사할 호스트명 또는 도메인 문자열.

    Returns:
        영구 차단 대상에 해당하면 True.
    """
    cleaned: str = hostname.strip().lower().rstrip(".")
    if not cleaned:
        return False
    return any(
        cleaned == blocked or cleaned.endswith(f".{blocked}")
        for blocked in SYSTEM_BLOCKED_DOMAINS
    )


@dataclass(frozen=True)
class AppConfig:
    """애플리케이션의 경로 및 보안 제한 수치를 보관하는 불변 설정 클래스.

    Attributes:
        project_root: 번들 또는 프로젝트 최상위 루트 디렉터리 경로.
        data_dir: 영구 로컬 데이터 루트 디렉터리 경로.
        db_path: SQLite 데이터베이스 파일 경로.
        staging_dir: 다운로드 및 압축 해제 검증을 수행하는 임시 격리 폴더 경로.
        backups_dir: 덮어쓰기 또는 항목 제거 시 기존 .package 파일을 보관하는 백업 폴더 경로.
        logs_dir: JSONL 작업 로그 파일을 저장하는 디렉터리 경로.
        ui_dir: 프론트엔드(HTML/CSS/JS) 리소스 디렉터리 경로.
        max_zip_size_mb: 압축 해제 시 허용되는 최대 누적 용량(MB).
        max_zip_entry_count: ZIP 압축 파일 내부에 허용되는 최대 항목 수.
        max_subfolder_depth: Mods 폴더 아래 허용되는 최대 하위 폴더 단계 수.
        request_timeout_seconds: 네트워크 요청 기본 타임아웃(초).
        download_chunk_size_bytes: 스트리밍 다운로드 청크 크기(바이트).
        allowed_cc_extensions: 최종 배치 시 허용되는 심즈 4 CC 확장자 집합.
        allowed_archive_extensions: 압축 해제 대상으로 허용되는 아카이브 확장자 집합.
    """

    project_root: Path = PROJECT_ROOT
    data_dir: Path = DATA_DIR
    db_path: Path = DB_PATH
    staging_dir: Path = STAGING_DIR
    backups_dir: Path = BACKUPS_DIR
    logs_dir: Path = LOGS_DIR
    ui_dir: Path = UI_DIR
    max_zip_size_mb: int = DEFAULT_MAX_ZIP_SIZE_MB
    max_zip_entry_count: int = MAX_ZIP_ENTRY_COUNT
    max_subfolder_depth: int = MAX_SUBFOLDER_DEPTH
    request_timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS
    download_chunk_size_bytes: int = DEFAULT_DOWNLOAD_CHUNK_SIZE_BYTES
    allowed_cc_extensions: frozenset[str] = ALLOWED_CC_EXTENSIONS
    allowed_archive_extensions: frozenset[str] = ALLOWED_ARCHIVE_EXTENSIONS

    @property
    def max_zip_size_bytes(self) -> int:
        """최대 압축 해제 허용 용량을 바이트(Byte) 단위로 반환합니다.

        Returns:
            바이트 단위로 환산된 최대 압축 해제 허용 용량.
        """
        return self.max_zip_size_mb * BYTES_PER_MEGABYTE


def get_default_config() -> AppConfig:
    """기본 경로와 보안 제한 수치가 적용된 설정 객체를 반환합니다.

    Returns:
        기본값으로 초기화된 AppConfig 인스턴스.
    """
    return AppConfig()


def ensure_data_directories(config: AppConfig | None = None) -> dict[str, Path]:
    """실행 시 필요한 data 하위 디렉터리가 없으면 자동으로 생성합니다.

    생성 대상 디렉터리는 data 루트, 임시 격리 폴더(staging), 백업 폴더(backups),
    로그 폴더(logs)이며, 데이터베이스 파일이 위치할 상위 디렉터리도 함께 보장합니다.

    Args:
        config: 사용할 애플리케이션 설정 객체. 생략 시 기본 설정을 사용합니다.

    Returns:
        생성 또는 확인이 완료된 주요 데이터 디렉터리 경로 매핑 딕셔너리.
    """
    active_config: AppConfig = config if config is not None else get_default_config()

    target_directories: dict[str, Path] = {
        "data_dir": active_config.data_dir,
        "staging_dir": active_config.staging_dir,
        "backups_dir": active_config.backups_dir,
        "logs_dir": active_config.logs_dir,
    }

    for directory in target_directories.values():
        directory.mkdir(parents=True, exist_ok=True)

    active_config.db_path.parent.mkdir(parents=True, exist_ok=True)

    return target_directories
