"""Sims 4 CC Downloader 데스크톱 애플리케이션 진입점 모듈.

로컬 데이터 디렉터리 및 SQLite 데이터베이스를 초기화하고,
3중 보안 검증 다운로드 엔진과 pywebview JS-Python 브릿지를 연결하여
네이티브 데스크톱 UI 창을 실행합니다.
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

# `python src/main.py` 직접 실행 시에도 `src.*` 절대 임포트가 동작하도록 루트 경로 보장
_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from src.api.bridge import ApiBridge
from src.core.downloader import DownloadEngine
from src.core.security import SecurityValidator
from src.storage.config import AppConfig, ensure_data_directories, get_default_config
from src.storage.database import DatabaseManager

WINDOW_TITLE: str = "Sims 4 CC Downloader"
WINDOW_WIDTH: int = 1220
WINDOW_HEIGHT: int = 860
WINDOW_MIN_SIZE: tuple[int, int] = (960, 680)
WINDOW_BG_COLOR: str = "#F4F7FB"


def create_application_components(
    config: AppConfig | None = None,
) -> tuple[AppConfig, DatabaseManager, DownloadEngine, ApiBridge]:
    """애플리케이션 실행에 필요한 핵심 저장소·보안·다운로드·브릿지 객체를 초기화합니다.

    Args:
        config: 사용할 애플리케이션 설정 객체. 생략 시 기본 설정을 사용합니다.

    Returns:
        (AppConfig, DatabaseManager, DownloadEngine, ApiBridge) 튜플.
    """
    active_config: AppConfig = config if config is not None else get_default_config()
    ensure_data_directories(active_config)

    db: DatabaseManager = DatabaseManager(db_path=active_config.db_path)
    db.seed_default_domain_rules()
    validator: SecurityValidator = SecurityValidator(db=db)
    engine: DownloadEngine = DownloadEngine(
        db=db,
        validator=validator,
        config=active_config,
    )
    bridge: ApiBridge = ApiBridge(db=db, engine=engine)
    return active_config, db, engine, bridge


def main(debug: bool = False) -> None:
    """데이터베이스 및 브릿지를 초기화한 뒤 pywebview 데스크톱 창을 실행합니다.

    Args:
        debug: True이면 pywebview 개발자 도구(DevTools)를 활성화합니다.

    Raises:
        FileNotFoundError: 메인 UI 파일(src/ui/index.html)이 존재하지 않는 경우.
    """
    import webview

    active_config, _, _, bridge = create_application_components()
    index_html: Path = active_config.ui_dir / "index.html"
    if not index_html.exists():
        raise FileNotFoundError(
            f"메인 UI 파일을 찾을 수 없습니다: {index_html}"
        )

    window: Any = webview.create_window(
        title=WINDOW_TITLE,
        url=index_html.as_uri(),
        js_api=bridge,
        width=WINDOW_WIDTH,
        height=WINDOW_HEIGHT,
        min_size=WINDOW_MIN_SIZE,
        background_color=WINDOW_BG_COLOR,
    )
    bridge._attach_window(window)
    webview.start(debug=debug)


if __name__ == "__main__":
    main()
