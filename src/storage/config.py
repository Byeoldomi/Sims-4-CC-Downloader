"""Sims 4 CC Downloader의 기본 경로 및 보안 제한 수치 설정 모듈.

프로젝트 루트 기준의 로컬 데이터, 데이터베이스, 임시 격리 폴더, 로그 폴더 경로와
보안 검증에 사용되는 기본 제한 수치를 정의하고, 실행 시 필요한 디렉터리를
자동으로 생성하는 기능을 제공합니다.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# 프로젝트 루트 및 주요 하위 디렉터리 경로
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent.parent
SRC_DIR: Path = PROJECT_ROOT / "src"
UI_DIR: Path = SRC_DIR / "ui"

# 실행 시 자동 생성되는 로컬 데이터 경로
DATA_DIR: Path = PROJECT_ROOT / "data"
DB_PATH: Path = DATA_DIR / "cc_downloader.db"
STAGING_DIR: Path = DATA_DIR / "staging"
LOGS_DIR: Path = DATA_DIR / "logs"

# 보안 및 다운로드 제한 기본 수치
DEFAULT_MAX_ZIP_SIZE_MB: int = 500
BYTES_PER_MEGABYTE: int = 1024 * 1024
DEFAULT_MAX_ZIP_SIZE_BYTES: int = DEFAULT_MAX_ZIP_SIZE_MB * BYTES_PER_MEGABYTE
DEFAULT_REQUEST_TIMEOUT_SECONDS: int = 30
DEFAULT_DOWNLOAD_CHUNK_SIZE_BYTES: int = 8192

# 심즈 4 커스텀 콘텐츠(CC) 및 압축 파일 허용 확장자
ALLOWED_CC_EXTENSIONS: frozenset[str] = frozenset({".package", ".ts4script"})
ALLOWED_ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip"})


@dataclass(frozen=True)
class AppConfig:
    """애플리케이션의 경로 및 보안 제한 수치를 보관하는 불변 설정 클래스.

    Attributes:
        project_root: 프로젝트 최상위 루트 디렉터리 경로.
        data_dir: 로컬 데이터 루트 디렉터리 경로.
        db_path: SQLite 데이터베이스 파일 경로.
        staging_dir: 다운로드 및 압축 해제 검증을 수행하는 임시 격리 폴더 경로.
        logs_dir: JSONL 작업 로그 파일을 저장하는 디렉터리 경로.
        ui_dir: 프론트엔드(HTML/CSS/JS) 리소스 디렉터리 경로.
        max_zip_size_mb: 압축 해제 시 허용되는 최대 누적 용량(MB).
        request_timeout_seconds: 네트워크 요청 기본 타임아웃(초).
        download_chunk_size_bytes: 스트리밍 다운로드 청크 크기(바이트).
        allowed_cc_extensions: 최종 배치 시 허용되는 심즈 4 CC 확장자 집합.
        allowed_archive_extensions: 압축 해제 대상으로 허용되는 아카이브 확장자 집합.
    """

    project_root: Path = PROJECT_ROOT
    data_dir: Path = DATA_DIR
    db_path: Path = DB_PATH
    staging_dir: Path = STAGING_DIR
    logs_dir: Path = LOGS_DIR
    ui_dir: Path = UI_DIR
    max_zip_size_mb: int = DEFAULT_MAX_ZIP_SIZE_MB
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

    생성 대상 디렉터리는 data 루트, 임시 격리 폴더(staging), 로그 폴더(logs)이며,
    데이터베이스 파일이 위치할 상위 디렉터리도 함께 보장합니다.

    Args:
        config: 사용할 애플리케이션 설정 객체. 생략 시 기본 설정을 사용합니다.

    Returns:
        생성 또는 확인이 완료된 주요 데이터 디렉터리 경로 매핑 딕셔너리.
    """
    active_config: AppConfig = config if config is not None else get_default_config()

    target_directories: dict[str, Path] = {
        "data_dir": active_config.data_dir,
        "staging_dir": active_config.staging_dir,
        "logs_dir": active_config.logs_dir,
    }

    for directory in target_directories.values():
        directory.mkdir(parents=True, exist_ok=True)

    active_config.db_path.parent.mkdir(parents=True, exist_ok=True)

    return target_directories
