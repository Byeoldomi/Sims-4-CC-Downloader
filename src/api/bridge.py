"""Sims 4 CC Downloader의 프론트엔드(JS)-백엔드(Python) 브릿지 모듈.

pywebview의 js_api로 노출되어 HTML/JavaScript 화면에서 Mods 및 하위 폴더 선택,
배포글 메타데이터 자동 추출, CC 항목 등록·수정·삭제·조회, 도메인 보안 규칙 관리,
4가지 파일 충돌 해결 및 업적 조회를 안전하게 호출할 수 있도록 중계합니다.
"""

from __future__ import annotations

from pathlib import Path
import sqlite3
from typing import Any
from urllib.parse import urlparse
import webbrowser

from src.core.collector import ExtractedMetadata, MetadataCollector
from src.core.downloader import (
    DownloadEngine,
    DownloadResult,
    GOOGLE_DRIVE_FOLDER_URL_GUIDE,
    MEDIAFIRE_FOLDER_URL_GUIDE,
    PATREON_POST_DOWNLOAD_URL_GUIDE,
    is_google_drive_folder_url,
    is_mediafire_folder_url,
    is_patreon_post_url,
)
from src.core.security import (
    SecurityValidationError,
    SecurityValidator,
    _is_local_or_ip_host,
    validate_subfolder_relpath,
)
from src.storage.config import MAX_SUBFOLDER_DEPTH, SYSTEM_BLOCKED_DOMAINS
from src.storage.database import (
    DEFAULT_ALLOWED_DOMAINS,
    DatabaseManager,
    SETTING_MODS_FOLDER_PATH,
)


def _ok_response(data: Any = None, message: str = "") -> dict[str, Any]:
    """성공 응답 딕셔너리를 표준 형식으로 생성합니다."""
    return {"ok": True, "data": data, "message": message}


def _error_response(message: str, data: Any = None) -> dict[str, Any]:
    """실패 응답 딕셔너리를 표준 형식으로 생성합니다."""
    return {"ok": False, "data": data, "message": message}


def _extract_clean_domain_input(raw_input: str) -> str:
    """사용자가 입력한 도메인 또는 전체 URL 문자열에서 순수 호스트명만 추출합니다."""
    cleaned: str = (raw_input or "").strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        return (parsed.hostname or "").strip().lower().rstrip(".")
    cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0].strip().rstrip(".")
    return cleaned


class ApiBridge:
    """프론트엔드 JavaScript와 백엔드 Python 모듈을 연결하는 pywebview 브릿지 클래스.

    Attributes:
        _db: 로컬 SQLite 데이터베이스 매니저 (JS 비노출 내부 속성).
        _engine: 3중 보안 검증 및 격리 다운로드 엔진 (JS 비노출 내부 속성).
        _validator: URL·파일·하위 폴더 보안 검증기.
        _collector: 배포글 오픈 그래프 메타데이터 추출기.
        _window: 폴더 선택 다이얼로그 호출에 사용하는 pywebview 창 인스턴스.
    """

    def __init__(
        self,
        db: DatabaseManager,
        engine: DownloadEngine,
        validator: SecurityValidator | None = None,
        collector: MetadataCollector | None = None,
    ) -> None:
        """브릿지 인스턴스를 초기화합니다.

        Args:
            db: DatabaseManager 인스턴스.
            engine: DownloadEngine 인스턴스.
            validator: SecurityValidator 인스턴스 (생략 시 engine.validator 사용).
            collector: MetadataCollector 인스턴스 (생략 시 기본 수집기 생성).
        """
        self._db: DatabaseManager = db
        self._engine: DownloadEngine = engine
        self._validator: SecurityValidator = (
            validator if validator is not None else engine.validator
        )
        self._collector: MetadataCollector = (
            collector
            if collector is not None
            else MetadataCollector(
                validator=self._validator,
                verify_dns=engine.verify_dns,
            )
        )
        self._window: Any | None = None

    def _attach_window(self, window: Any) -> None:
        """pywebview 창 인스턴스를 브릿지에 연결합니다 (언더스코어 접두사로 JS 비노출)."""
        self._window = window

    # ------------------------------------------------------------------
    # 환경설정 및 폴더(Mods / 하위 폴더) 선택
    # ------------------------------------------------------------------

    def get_settings(self) -> dict[str, Any]:
        """현재 저장된 기본 Mods 폴더 경로와 보안 제한 설정을 조회합니다."""
        try:
            data: dict[str, Any] = {
                "mods_folder_path": self._db.get_mods_folder_path(),
                "max_zip_size_mb": self._db.get_max_zip_size_mb(),
                "max_subfolder_depth": MAX_SUBFOLDER_DEPTH,
            }
            return _ok_response(data=data, message="환경설정을 불러왔습니다.")
        except Exception as exc:
            return _error_response(f"환경설정 조회 중 오류가 발생했습니다: {exc}")

    def select_mods_folder(self) -> dict[str, Any]:
        """네이티브 폴더 선택 다이얼로그를 열어 기본 Mods 폴더 경로를 선택하고 저장합니다."""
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
        """지정한 경로를 기본 Mods 폴더로 검증 후 저장합니다."""
        cleaned: str = (folder_path or "").strip()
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

    def select_sub_folder(self) -> dict[str, Any]:
        """Mods 폴더 내부의 하위 폴더를 탐색기로 선택하고 5단계 깊이 제한을 검증해 반환합니다."""
        mods_path_str: str = self._db.get_mods_folder_path().strip()
        if not mods_path_str:
            return _error_response(
                "상단의 'Mods 폴더 선택' 버튼으로 기본 Mods 폴더를 먼저 지정해 주세요."
            )

        mods_root: Path = Path(mods_path_str).resolve()
        if not mods_root.exists() or not mods_root.is_dir():
            return _error_response(
                f"설정된 기본 Mods 폴더가 존재하지 않습니다. 다시 지정해 주세요: {mods_root}"
            )

        if self._window is None:
            return _error_response("창 인스턴스가 연결되지 않아 폴더 선택기를 열 수 없습니다.")

        try:
            import webview

            dialog_type: Any = (
                webview.FileDialog.FOLDER
                if hasattr(webview, "FileDialog")
                else webview.FOLDER_DIALOG
            )
            selection: Any = self._window.create_file_dialog(
                dialog_type,
                directory=str(mods_root),
            )
            if not selection:
                return _ok_response(
                    data={"selected": False, "sub_folder": ""},
                    message="하위 폴더 선택이 취소되었습니다.",
                )

            chosen_dir: Path = Path(selection[0]).resolve()
            if not chosen_dir.is_relative_to(mods_root):
                return _error_response(
                    "선택한 폴더가 기본 Mods 폴더 밖에 있습니다. Mods 폴더 내부의 하위 폴더만 선택해 주세요."
                )

            rel_path: Path = chosen_dir.relative_to(mods_root)
            raw_sub: str = "" if rel_path == Path(".") else "/".join(rel_path.parts)
            validated_sub: str = validate_subfolder_relpath(
                raw_sub, max_depth=MAX_SUBFOLDER_DEPTH
            )
            return _ok_response(
                data={"selected": True, "sub_folder": validated_sub},
                message=(
                    f"하위 폴더 '{validated_sub}' 경로가 지정되었습니다."
                    if validated_sub
                    else "기본 Mods 최상위 폴더가 선택되었습니다."
                ),
            )
        except SecurityValidationError as sec_err:
            return _error_response(sec_err.reason)
        except Exception as exc:
            return _error_response(f"하위 폴더 선택 중 오류가 발생했습니다: {exc}")

    # ------------------------------------------------------------------
    # 배포글 메타데이터 자동 추출 및 브라우저 열기
    # ------------------------------------------------------------------

    def extract_source_metadata(self, source_url: str) -> dict[str, Any]:
        """배포글 URL에서 오픈 그래프 제목·제작자·추천 유형을 안전하게 추출합니다."""
        cleaned: str = (source_url or "").strip()
        if not cleaned:
            return _error_response("배포글 URL을 먼저 입력해 주세요.")

        try:
            meta: ExtractedMetadata = self._collector.extract_from_url(cleaned)
            if not meta.name and not meta.creator_name:
                return _error_response(
                    "페이지에서 제목이나 제작자 정보를 찾지 못했습니다. 수동으로 입력해 주세요."
                )
            return _ok_response(
                data={
                    "name": meta.name,
                    "creator_name": meta.creator_name,
                    "suggested_category": meta.suggested_category,
                    "resolved_url": meta.resolved_url,
                },
                message="배포글에서 CC 정보를 불러왔습니다.",
            )
        except SecurityValidationError as sec_err:
            return _error_response(sec_err.reason)
        except Exception as exc:
            return _error_response(f"배포글 정보를 불러오지 못했습니다: {exc}")

    def open_source_url(self, source_url: str) -> dict[str, Any]:
        """검증된 HTTPS 배포글 URL을 시스템 기본 웹 브라우저에서 안전하게 엽니다."""
        try:
            validated_url: str = self._validator.validate_source_url(source_url or "")
            webbrowser.open(validated_url, new=2)
            return _ok_response(
                data={"opened_url": validated_url},
                message="기본 브라우저에서 배포글 페이지를 열었습니다.",
            )
        except SecurityValidationError as sec_err:
            return _error_response(sec_err.reason)
        except Exception as exc:
            return _error_response(f"배포글 열기 중 오류가 발생했습니다: {exc}")

    # ------------------------------------------------------------------
    # CC 항목 등록·수정·삭제·목록 조회
    # ------------------------------------------------------------------

    def _validate_cc_form_inputs(
        self,
        name: str,
        creator_name: str,
        source_url: str,
        download_url: str,
        sub_folder: str,
    ) -> tuple[str, str, str]:
        """CC 등록 및 수정 시 URL 보안, .ts4script 차단, 하위 폴더 5단계 깊이를 공통 검증합니다."""
        if not (name or "").strip():
            raise ValueError("CC 이름을 입력해 주세요.")
        if not (creator_name or "").strip():
            raise ValueError("제작자 이름을 입력해 주세요.")
        if not (source_url or "").strip():
            raise ValueError("배포글 URL을 입력해 주세요.")
        if not (download_url or "").strip():
            raise ValueError("다운로드 URL을 입력해 주세요.")

        validated_source: str = self._validator.validate_source_url(source_url)
        validated_download: str = self._validator.validate_url(
            download_url, verify_dns=False
        )
        if is_patreon_post_url(validated_download):
            raise ValueError(PATREON_POST_DOWNLOAD_URL_GUIDE)
        if is_google_drive_folder_url(validated_download):
            raise ValueError(GOOGLE_DRIVE_FOLDER_URL_GUIDE)
        if is_mediafire_folder_url(validated_download):
            raise ValueError(MEDIAFIRE_FOLDER_URL_GUIDE)

        dl_path_lower: str = urlparse(validated_download).path.lower()
        if dl_path_lower.endswith(".ts4script"):
            raise SecurityValidationError(
                reason="보안 정책상 스크립트 모드(.ts4script) 파일 링크는 등록할 수 없습니다.",
                stage="file_integrity",
            )

        validated_sub: str = validate_subfolder_relpath(
            sub_folder or "", max_depth=MAX_SUBFOLDER_DEPTH
        )
        return validated_source, validated_download, validated_sub

    def register_cc_item(
        self,
        name: str,
        creator_name: str,
        source_url: str,
        download_url: str,
        category: str = "etc",
        sub_folder: str = "",
    ) -> dict[str, Any]:
        """신규 CC 항목을 보안 검증 후 제작자 정보와 함께 데이터베이스에 등록합니다.

        Args:
            name: CC 항목 이름.
            creator_name: 제작자 이름 (미등록 시 자동 생성).
            source_url: 공식 배포글 URL (HTTPS 필수).
            download_url: 다운로드 URL (허용 도메인 및 HTTPS 필수).
            category: CC 유형 (hair, clothes, makeup, skin, preset, accessory, pose, furniture, build, etc).
            sub_folder: Mods 폴더 내 배치할 하위 폴더 경로 (최대 5단계).

        Returns:
            새로 등록된 CC 항목과 달성된 업적 정보를 포함한 표준 응답 딕셔너리.
        """
        try:
            validated_source, validated_download, validated_sub = (
                self._validate_cc_form_inputs(
                    name=name,
                    creator_name=creator_name,
                    source_url=source_url,
                    download_url=download_url,
                    sub_folder=sub_folder,
                )
            )
            creator_id: int = self._db.get_or_create_creator(name=creator_name)
            item_id: int = self._db.add_cc_item(
                creator_id=creator_id,
                name=name,
                source_url=validated_source,
                download_url=validated_download,
                category=category or "etc",
                sub_folder=validated_sub,
            )
            created_item: dict[str, Any] | None = self._db.get_cc_item_by_id(item_id)
            unlocked: list[dict[str, Any]] = (
                self._db.evaluate_and_unlock_achievements()
            )
            return _ok_response(
                data={
                    "item": created_item,
                    "unlocked_achievements": unlocked,
                },
                message=f"'{name.strip()}' 항목이 목록에 등록되었습니다.",
            )
        except (ValueError, SecurityValidationError) as val_err:
            msg: str = (
                val_err.reason
                if isinstance(val_err, SecurityValidationError)
                else str(val_err)
            )
            return _error_response(msg)
        except Exception as exc:
            return _error_response(f"CC 항목 등록 중 오류가 발생했습니다: {exc}")

    def update_cc_item(
        self,
        item_id: int,
        name: str,
        creator_name: str,
        source_url: str,
        download_url: str,
        category: str = "etc",
        sub_folder: str = "",
    ) -> dict[str, Any]:
        """기존 CC 항목의 이름, 제작자, URL, 유형, 하위 폴더 정보를 검증 후 수정합니다."""
        try:
            numeric_id: int = int(item_id)
        except (TypeError, ValueError):
            return _error_response("유효하지 않은 CC 항목 ID입니다.")

        try:
            validated_source, validated_download, validated_sub = (
                self._validate_cc_form_inputs(
                    name=name,
                    creator_name=creator_name,
                    source_url=source_url,
                    download_url=download_url,
                    sub_folder=sub_folder,
                )
            )
            creator_id: int = self._db.get_or_create_creator(name=creator_name)
            updated_ok: bool = self._db.update_cc_item(
                item_id=numeric_id,
                creator_id=creator_id,
                name=name,
                source_url=validated_source,
                download_url=validated_download,
                category=category or "etc",
                sub_folder=validated_sub,
            )
            if not updated_ok:
                return _error_response("수정할 CC 항목을 찾을 수 없습니다.")

            updated_item: dict[str, Any] | None = self._db.get_cc_item_by_id(
                numeric_id
            )
            unlocked: list[dict[str, Any]] = (
                self._db.evaluate_and_unlock_achievements()
            )
            return _ok_response(
                data={
                    "item": updated_item,
                    "unlocked_achievements": unlocked,
                },
                message=f"'{name.strip()}' 항목 정보가 수정되었습니다.",
            )
        except (ValueError, SecurityValidationError) as val_err:
            msg: str = (
                val_err.reason
                if isinstance(val_err, SecurityValidationError)
                else str(val_err)
            )
            return _error_response(msg)
        except Exception as exc:
            return _error_response(f"CC 항목 수정 중 오류가 발생했습니다: {exc}")

    def delete_cc_item(
        self,
        item_id: int,
        remove_mods_files: bool = False,
    ) -> dict[str, Any]:
        """지정한 CC 항목을 삭제합니다. 선택에 따라 Mods 내 실제 파일도 백업 폴더로 이동해 제거합니다."""
        try:
            numeric_id: int = int(item_id)
        except (TypeError, ValueError):
            return _error_response("유효하지 않은 CC 항목 ID입니다.")

        try:
            existing: dict[str, Any] | None = self._db.get_cc_item_by_id(numeric_id)
            if existing is None:
                return _error_response("삭제할 CC 항목을 찾을 수 없습니다.")

            backed_up: list[Path] = []
            if bool(remove_mods_files):
                backed_up = self._engine.backup_installed_item_files(existing)

            self._db.delete_cc_item(numeric_id)
            item_name: str = str(existing.get("name") or "")
            if bool(remove_mods_files):
                msg: str = (
                    f"'{item_name}' 항목을 삭제하고 Mods 파일 {len(backed_up)}개를 "
                    f"백업 폴더(data/backups/)로 이동했습니다."
                )
            else:
                msg = f"'{item_name}' 항목을 목록에서 삭제했습니다 (Mods 폴더 파일 유지)."

            return _ok_response(
                data={
                    "deleted_id": numeric_id,
                    "backed_up_count": len(backed_up),
                },
                message=msg,
            )
        except Exception as exc:
            return _error_response(f"CC 항목 삭제 중 오류가 발생했습니다: {exc}")

    def list_cc_items(
        self,
        category: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """등록된 CC 항목 전체 또는 조건별 필터링 목록을 조회합니다."""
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
            return _ok_response(
                data=items, message=f"{len(items)}개의 CC 항목을 조회했습니다."
            )
        except Exception as exc:
            return _error_response(f"CC 목록 조회 중 오류가 발생했습니다: {exc}")

    def list_creators(self) -> dict[str, Any]:
        """등록된 제작자 목록을 이름순으로 조회합니다."""
        try:
            creators: list[dict[str, Any]] = self._db.list_creators()
            return _ok_response(data=creators, message="제작자 목록을 불러왔습니다.")
        except Exception as exc:
            return _error_response(f"제작자 목록 조회 중 오류가 발생했습니다: {exc}")

    # ------------------------------------------------------------------
    # 다운로드 실행 및 4가지 파일 충돌 해결
    # ------------------------------------------------------------------

    def _serialize_download_result(self, result: DownloadResult) -> dict[str, Any]:
        """DownloadResult를 프론트엔드 전달용 JSON 직렬화 딕셔너리로 변환합니다."""
        updated_item: dict[str, Any] | None = (
            self._db.get_cc_item_by_id(result.item_id)
            if result.item_id > 0
            else None
        )
        unlocked: list[dict[str, Any]] = (
            self._db.evaluate_and_unlock_achievements()
        )
        return {
            "item_id": result.item_id,
            "status": result.status,
            "stage": result.stage,
            "message": result.message,
            "file_hash": result.file_hash,
            "is_duplicate": result.is_duplicate,
            "final_url": result.final_url,
            "saved_files": [str(path) for path in result.saved_files],
            "backed_up_files": [str(path) for path in result.backed_up_files],
            "conflict_token": result.conflict_token,
            "conflicts": result.conflicts,
            "item": updated_item,
            "unlocked_achievements": unlocked,
        }

    def download_cc_item(self, item_id: int) -> dict[str, Any]:
        """지정한 CC 항목에 대해 3중 보안 검증 및 격리 다운로드 파이프라인을 실행합니다."""
        try:
            numeric_id: int = int(item_id)
        except (TypeError, ValueError):
            return _error_response("유효하지 않은 CC 항목 ID입니다.")

        try:
            result: DownloadResult = self._engine.download_item(numeric_id)
            payload: dict[str, Any] = self._serialize_download_result(result)
            if result.status in {"completed", "conflict"}:
                return _ok_response(data=payload, message=result.message)
            return _error_response(message=result.message, data=payload)
        except Exception as exc:
            return _error_response(f"다운로드 실행 중 예기치 않은 오류가 발생했습니다: {exc}")

    def resolve_download_conflict(
        self,
        conflict_token: str,
        action: str,
        custom_names: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """동일 파일명 충돌 모달에서 사용자가 선택한 4가지 방식 중 하나로 배치를 완료합니다."""
        token: str = (conflict_token or "").strip()
        if not token:
            return _error_response("유효하지 않은 파일 충돌 토큰입니다.")

        try:
            safe_map: dict[str, str] = (
                {str(k): str(v) for k, v in custom_names.items()}
                if isinstance(custom_names, dict)
                else {}
            )
            result: DownloadResult = self._engine.resolve_conflict(
                conflict_token=token,
                action=action,
                custom_names=safe_map,
            )
            payload: dict[str, Any] = self._serialize_download_result(result)
            if result.status == "completed":
                return _ok_response(data=payload, message=result.message)
            return _error_response(message=result.message, data=payload)
        except Exception as exc:
            return _error_response(f"파일 충돌 처리 중 오류가 발생했습니다: {exc}")

    def cancel_download_conflict(self, conflict_token: str) -> dict[str, Any]:
        """파일 충돌 선택 모달을 닫거나 취소했을 때 대기 중인 격리 파일을 정리합니다."""
        token: str = (conflict_token or "").strip()
        if not token:
            return _error_response("유효하지 않은 파일 충돌 토큰입니다.")
        cancelled: bool = self._engine.cancel_conflict(token)
        return _ok_response(
            data={"cancelled": cancelled},
            message="다운로드 배치가 취소되었으며 임시 격리 파일을 정리했습니다.",
        )

    # ------------------------------------------------------------------
    # 도메인 보안 규칙(화이트리스트·블랙리스트) 및 업적 관리
    # ------------------------------------------------------------------

    def list_domain_rules(self) -> dict[str, Any]:
        """등록된 도메인 허용·차단 규칙과 영구 시스템 차단 목록을 함께 조회합니다."""
        try:
            default_set: set[str] = {
                d.lower() for d, _ in DEFAULT_ALLOWED_DOMAINS
            }
            rules: list[dict[str, Any]] = []
            for rule in self._db.list_domain_rules():
                enriched: dict[str, Any] = dict(rule)
                enriched["is_default"] = str(rule["domain"]).lower() in default_set
                rules.append(enriched)

            return _ok_response(
                data={
                    "rules": rules,
                    "system_blocked": sorted(SYSTEM_BLOCKED_DOMAINS),
                },
                message="도메인 보안 규칙을 불러왔습니다.",
            )
        except Exception as exc:
            return _error_response(f"도메인 규칙 조회 중 오류가 발생했습니다: {exc}")

    def add_domain_rule(
        self,
        domain_or_url: str,
        rule_type: str = "allow",
        note: str = "",
    ) -> dict[str, Any]:
        """개인 제작자 홈페이지 등 신규 도메인 규칙을 추가합니다 (영구 차단 도메인은 거부)."""
        cleaned_domain: str = _extract_clean_domain_input(domain_or_url)
        if not cleaned_domain or "." not in cleaned_domain:
            return _error_response(
                "유효한 도메인 이름(예: aroundthesims4.com)을 입력해 주세요."
            )
        if _is_local_or_ip_host(cleaned_domain):
            return _error_response(
                "로컬 주소(localhost)나 직접 IP 주소는 도메인 규칙으로 추가할 수 없습니다."
            )

        try:
            rule_id: int = self._db.add_domain_rule(
                domain=cleaned_domain,
                rule_type=(rule_type or "allow").strip().lower(),
                note=note or "사용자 추가 도메인",
            )
            created: dict[str, Any] | None = self._db.get_domain_rule(cleaned_domain)
            return _ok_response(
                data={"rule_id": rule_id, "rule": created},
                message=f"도메인 '{cleaned_domain}' 규칙이 등록되었습니다.",
            )
        except sqlite3.IntegrityError:
            return _error_response(
                f"이미 등록되어 있는 도메인입니다: {cleaned_domain}"
            )
        except ValueError as val_err:
            return _error_response(str(val_err))
        except Exception as exc:
            return _error_response(f"도메인 규칙 등록 중 오류가 발생했습니다: {exc}")

    def delete_domain_rule(self, rule_id: int) -> dict[str, Any]:
        """등록된 사용자 도메인 규칙을 삭제합니다."""
        try:
            numeric_id: int = int(rule_id)
        except (TypeError, ValueError):
            return _error_response("유효하지 않은 도메인 규칙 ID입니다.")

        try:
            deleted: bool = self._db.delete_domain_rule(numeric_id)
            if not deleted:
                return _error_response("삭제할 도메인 규칙을 찾을 수 없습니다.")
            return _ok_response(
                data={"deleted_id": numeric_id},
                message="도메인 규칙이 삭제되었습니다.",
            )
        except Exception as exc:
            return _error_response(f"도메인 규칙 삭제 중 오류가 발생했습니다: {exc}")

    def list_achievements(self) -> dict[str, Any]:
        """기본 업적 시드를 보장하고 최신 달성 여부를 평가한 뒤 전체 업적 현황을 반환합니다."""
        try:
            self._db.seed_default_achievements()
            self._db.evaluate_and_unlock_achievements()
            achievements: list[dict[str, Any]] = self._db.list_achievements()
            unlocked_count: int = sum(
                1 for ach in achievements if ach.get("unlocked_at")
            )
            return _ok_response(
                data={
                    "achievements": achievements,
                    "unlocked_count": unlocked_count,
                    "total_count": len(achievements),
                },
                message="업적 현황을 불러왔습니다.",
            )
        except Exception as exc:
            return _error_response(f"업적 목록 조회 중 오류가 발생했습니다: {exc}")
