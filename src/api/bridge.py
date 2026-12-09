"""Sims 4 CC Downloader의 프론트엔드(JS)-백엔드(Python) 브릿지 모듈.

pywebview의 js_api로 노출되어 HTML/JavaScript 화면에서 Mods 폴더 선택,
CC 항목 등록·조회, 개별 CC 보안 다운로드 실행을 안전하게 호출할 수 있도록 중계합니다.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.core.downloader import DownloadEngine, DownloadResult
from src.storage.database import DatabaseManager, SETTING_MODS_FOLDER_PATH


def _ok_response(data: Any = None, message: str = "") -> dict[str, Any]:
    """성공 응답 딕셔너리를 표준 형식으로 생성합니다.

    Args:
        data: 프론트엔드로 전달할 결과 데이터.
        message: 사용자에게 표시할 안내 메시지.

    Returns:
        ok=True가 포함된 표준 응답 딕셔너리.
    """
    return {"ok": True, "data": data, "message": message}


def _error_response(message: str, data: Any = None) -> dict[str, Any]:
    """실패 응답 딕셔너리를 표준 형식으로 생성합니다.

    Args:
        message: 사용자에게 표시할 오류 또는 차단 메시지.
        data: 부가 컨텍스트 데이터 (선택).

    Returns:
        ok=False가 포함된 표준 응답 딕셔너리.
    """
    return {"ok": False, "data": data, "message": message}


class ApiBridge:
    """프론트엔드 JavaScript와 백엔드 Python 모듈을 연결하는 pywebview 브릿지 클래스.

    Attributes:
        _db: 로컬 SQLite 데이터베이스 매니저 (JS 비노출 내부 속성).
        _engine: 3중 보안 검증 및 격리 다운로드 엔진 (JS 비노출 내부 속성).
        _window: 폴더 선택 다이얼로그 호출에 사용하는 pywebview 창 인스턴스.
    """

    def __init__(
        self,
        db: DatabaseManager,
        engine: DownloadEngine,
    ) -> None:
        """브릿지 인스턴스를 초기화합니다.

        Args:
            db: DatabaseManager 인스턴스.
            engine: DownloadEngine 인스턴스.
        """
        self._db: DatabaseManager = db
        self._engine: DownloadEngine = engine
        self._window: Any | None = None

    def _attach_window(self, window: Any) -> None:
        """pywebview 창 인스턴스를 브릿지에 연결합니다.

        메서드명이 언더스코어로 시작하므로 프론트엔드 JavaScript에는 노출되지 않습니다.

        Args:
            window: webview.create_window()로 생성된 창 객체.
        """
        self._window = window

    def get_settings(self) -> dict[str, Any]:
        """현재 저장된 기본 Mods 폴더 경로와 압축 제한 설정을 조회합니다.

        Returns:
            mods_folder_path와 max_zip_size_mb를 포함한 표준 응답 딕셔너리.
        """
        try:
            data: dict[str, Any] = {
                "mods_folder_path": self._db.get_mods_folder_path(),
                "max_zip_size_mb": self._db.get_max_zip_size_mb(),
            }
            return _ok_response(data=data, message="환경설정을 불러왔습니다.")
        except Exception as exc:
            return _error_response(f"환경설정 조회 중 오류가 발생했습니다: {exc}")

    def select_mods_folder(self) -> dict[str, Any]:
        """네이티브 폴더 선택 다이얼로그를 열어 Mods 폴더 경로를 선택하고 저장합니다.

        Returns:
            선택 및 저장된 Mods 폴더 경로 정보를 담은 표준 응답 딕셔너리.
        """
        if self._window is None:
            return _error_response("창 인스턴스가 연결되지 않아 폴더 선택기를 열 수 없습니다.")

        try:
            import webview

            dialog_type: Any = (
                webview.FileDialog.FOLDER
                if hasattr(webview, "FileDialog")
                else webview.FOLDER_DIALOG
            )
            current_path: str = self._db.get_mods_folder_path()
            directory_arg: str = (
                current_path if current_path and Path(current_path).is_dir() else ""
            )

            selection: Any = self._window.create_file_dialog(
                dialog_type,
                directory=directory_arg,
            )
            if not selection:
                return _ok_response(
                    data={
                        "selected": False,
                        "mods_folder_path": current_path,
                    },
                    message="폴더 선택이 취소되었습니다.",
                )

            selected_path: str = str(Path(selection[0]).resolve())
            self._db.set_setting(SETTING_MODS_FOLDER_PATH, selected_path)
            return _ok_response(
                data={
                    "selected": True,
                    "mods_folder_path": selected_path,
                },
                message="기본 Mods 폴더 경로가 저장되었습니다.",
            )
        except Exception as exc:
            return _error_response(f"Mods 폴더 선택 중 오류가 발생했습니다: {exc}")

    def set_mods_folder(self, folder_path: str) -> dict[str, Any]:
        """지정한 경로를 기본 Mods 폴더로 검증 후 저장합니다.

        Args:
            folder_path: 사용자가 지정한 Mods 폴더 절대 경로.

        Returns:
            저장 결과를 담은 표준 응답 딕셔너리.
        """
        cleaned: str = folder_path.strip()
        if not cleaned:
            return _error_response("Mods 폴더 경로를 입력해 주세요.")

        resolved: Path = Path(cleaned).resolve()
        if not resolved.exists() or not resolved.is_dir():
            return _error_response(f"존재하지 않는 폴더 경로입니다: {resolved}")

        try:
            self._db.set_setting(SETTING_MODS_FOLDER_PATH, str(resolved))
            return _ok_response(
                data={"mods_folder_path": str(resolved)},
                message="기본 Mods 폴더 경로가 저장되었습니다.",
            )
        except Exception as exc:
            return _error_response(f"Mods 폴더 저장 중 오류가 발생했습니다: {exc}")

    def register_cc_item(
        self,
        name: str,
        creator_name: str,
        source_url: str,
        download_url: str,
        category: str = "etc",
        sub_folder: str = "",
    ) -> dict[str, Any]:
        """신규 CC 항목을 수동 입력받아 제작자 정보와 함께 데이터베이스에 등록합니다.

        Args:
            name: CC 항목 이름.
            creator_name: 제작자 이름 (미등록 시 자동 생성).
            source_url: 공식 배포글 URL.
            download_url: 다운로드 URL.
            category: CC 유형 (hair, clothes, makeup, furniture, build, etc).
            sub_folder: Mods 폴더 내 배치할 하위 폴더 경로 (선택).

        Returns:
            새로 등록된 CC 항목 데이터를 포함한 표준 응답 딕셔너리.
        """
        if not name.strip():
            return _error_response("CC 이름을 입력해 주세요.")
        if not creator_name.strip():
            return _error_response("제작자 이름을 입력해 주세요.")
        if not source_url.strip():
            return _error_response("배포글 URL을 입력해 주세요.")
        if not download_url.strip():
            return _error_response("다운로드 URL을 입력해 주세요.")

        try:
            creator_id: int = self._db.get_or_create_creator(name=creator_name)
            item_id: int = self._db.add_cc_item(
                creator_id=creator_id,
                name=name,
                source_url=source_url,
                download_url=download_url,
                category=category or "etc",
                sub_folder=sub_folder or "",
            )
            created_item: dict[str, Any] | None = self._db.get_cc_item_by_id(item_id)
            return _ok_response(
                data=created_item,
                message=f"'{name.strip()}' 항목이 목록에 등록되었습니다.",
            )
        except Exception as exc:
            return _error_response(f"CC 항목 등록 중 오류가 발생했습니다: {exc}")

    def list_cc_items(
        self,
        category: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """등록된 CC 항목 전체 또는 조건별 필터링 목록을 조회합니다.

        Args:
            category: 유형 필터 ('all' 또는 None이면 전체 조회).
            status: 상태 필터 ('all' 또는 None이면 전체 조회).

        Returns:
            CC 항목 딕셔너리 리스트를 담은 표준 응답 딕셔너리.
        """
        effective_category: str | None = (
            None if not category or category == "all" else category
        )
        effective_status: str | None = (
            None if not status or status == "all" else status
        )

        try:
            items: list[dict[str, Any]] = self._db.list_cc_items(
                category=effective_category,
                status=effective_status,
            )
            return _ok_response(data=items, message=f"{len(items)}개의 CC 항목을 조회했습니다.")
        except Exception as exc:
            return _error_response(f"CC 목록 조회 중 오류가 발생했습니다: {exc}")

    def download_cc_item(self, item_id: int) -> dict[str, Any]:
        """지정한 CC 항목에 대해 3중 보안 검증 및 격리 다운로드 파이프라인을 실행합니다.

        Args:
            item_id: 다운로드할 CC 항목의 정수 ID.

        Returns:
            다운로드 결과와 최신화된 CC 항목 정보를 담은 표준 응답 딕셔너리.
        """
        try:
            numeric_id: int = int(item_id)
        except (TypeError, ValueError):
            return _error_response("유효하지 않은 CC 항목 ID입니다.")

        try:
            result: DownloadResult = self._engine.download_item(numeric_id)
            updated_item: dict[str, Any] | None = self._db.get_cc_item_by_id(numeric_id)
            payload: dict[str, Any] = {
                "item_id": result.item_id,
                "status": result.status,
                "stage": result.stage,
                "message": result.message,
                "file_hash": result.file_hash,
                "is_duplicate": result.is_duplicate,
                "final_url": result.final_url,
                "saved_files": [str(path) for path in result.saved_files],
                "item": updated_item,
            }
            if result.status == "completed":
                return _ok_response(data=payload, message=result.message)
            return _error_response(message=result.message, data=payload)
        except Exception as exc:
            return _error_response(f"다운로드 실행 중 예기치 않은 오류가 발생했습니다: {exc}")
