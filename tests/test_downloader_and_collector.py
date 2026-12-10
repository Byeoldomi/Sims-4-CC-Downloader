"""다운로드 엔진, 4가지 파일 충돌 해결, 배포글 수집기 및 포터블 경로 단위 테스트."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
from typing import Any
import zipfile

import pytest
import requests

from src.api.bridge import ApiBridge
from src.core.collector import MetadataCollector
from src.core.downloader import (
    CONFLICT_BACKUP_OVERWRITE,
    CONFLICT_RENAME_KEEP,
    CONFLICT_RENAME_REMOVE_OLD,
    CONFLICT_REPLACE_OVERWRITE,
    DownloadEngine,
)
from src.core.security import MAGIC_NUMBER_DBPF, SecurityValidator
from src.storage.config import AppConfig, ensure_data_directories, resolve_portable_data_dir
from src.storage.database import DatabaseManager


class _FakeStreamResponse:
    """네트워크 연결 없이 requests.Response 스트리밍 인터페이스를 모사하는 테스트용 객체."""

    def __init__(
        self,
        body: bytes,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        encoding: str = "utf-8",
    ) -> None:
        self._body: bytes = body
        self.status_code: int = status_code
        self.headers: dict[str, str] = headers or {}
        self.encoding: str = encoding
        self.closed: bool = False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 8192):
        stream = io.BytesIO(self._body)
        while chunk := stream.read(chunk_size):
            yield chunk

    def close(self) -> None:
        self.closed = True


class _FakeSession:
    """URL별 미리 정의된 응답을 반환하는 모의 HTTP 세션."""

    def __init__(self, routes: dict[str, _FakeStreamResponse]) -> None:
        self.routes: dict[str, _FakeStreamResponse] = routes
        self.headers: dict[str, str] = {}

    def get(self, url: str, **_: Any) -> _FakeStreamResponse:
        if url not in self.routes:
            raise requests.ConnectionError(f"Unmapped test URL: {url}")
        return self.routes[url]

    def close(self) -> None:
        pass


def _make_test_env(
    tmp_path: Path,
    routes: dict[str, _FakeStreamResponse],
) -> tuple[AppConfig, DatabaseManager, DownloadEngine, ApiBridge, Path]:
    """임시 Mods 폴더, DB, 다운로드 엔진, 브릿지를 일괄 초기화합니다."""
    data_dir: Path = tmp_path / "data"
    mods_dir: Path = tmp_path / "Mods"
    mods_dir.mkdir(parents=True, exist_ok=True)

    cfg = AppConfig(
        project_root=tmp_path,
        data_dir=data_dir,
        db_path=data_dir / "test.db",
        staging_dir=data_dir / "staging",
        backups_dir=data_dir / "backups",
        logs_dir=data_dir / "logs",
        ui_dir=tmp_path / "ui",
    )
    ensure_data_directories(cfg)

    db = DatabaseManager(db_path=cfg.db_path)
    db.seed_default_domain_rules()
    db.seed_default_achievements()
    db.set_setting("mods_folder_path", str(mods_dir))

    validator = SecurityValidator(db=db)
    fake_session = _FakeSession(routes=routes)
    engine = DownloadEngine(
        db=db,
        validator=validator,
        config=cfg,
        session=fake_session,  # type: ignore[arg-type]
        verify_dns=False,
    )
    collector = MetadataCollector(validator=validator, verify_dns=False)
    bridge = ApiBridge(db=db, engine=engine, validator=validator, collector=collector)
    return cfg, db, engine, bridge, mods_dir


def test_download_extensionless_zip_url_via_magic_number(tmp_path: Path) -> None:
    """URL에 확장자가 없어도 매직 넘버(PK)로 .zip을 판별해 내부 .package만 배치하는지 검증합니다."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pose_pack.package", MAGIC_NUMBER_DBPF + b"POSE_DATA")
        zf.writestr("preview.png", b"PNG_IMAGE_IGNORED")

    dl_url = "https://simfileshare.net/download/987654/"
    _, _, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={dl_url: _FakeStreamResponse(buf.getvalue())},
    )

    reg = bridge.register_cc_item(
        name="Couple Pose Pack",
        creator_name="PoseMaker",
        source_url="https://www.patreon.com/posts/987654",
        download_url=dl_url,
        category="pose",
        sub_folder="Pose/Couple",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert (mods_dir / "Pose" / "Couple" / "pose_pack.package").exists()


@pytest.mark.parametrize(
    "action",
    [
        CONFLICT_BACKUP_OVERWRITE,
        CONFLICT_REPLACE_OVERWRITE,
        CONFLICT_RENAME_KEEP,
        CONFLICT_RENAME_REMOVE_OLD,
    ],
)
def test_conflict_resolution_all_four_modes(tmp_path: Path, action: str) -> None:
    """동일 파일명이 이미 존재할 때 4가지 충돌 처리 선택지가 모두 정확히 동작하는지 검증합니다."""
    dl_url = "https://edge.forgecdn.net/files/1/2/skin_overlay.package"
    new_payload = MAGIC_NUMBER_DBPF + b"NEW_FIXED_CC_CONTENT"
    old_payload = MAGIC_NUMBER_DBPF + b"OLD_BROKEN_CC_CONTENT"

    cfg, _, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={dl_url: _FakeStreamResponse(new_payload)},
    )

    existing_file: Path = mods_dir / "skin_overlay.package"
    existing_file.write_bytes(old_payload)

    reg = bridge.register_cc_item(
        name="Soft Skin Overlay",
        creator_name="SkinCreator",
        source_url="https://www.curseforge.com/sims4/mods/soft-skin",
        download_url=dl_url,
        category="skin",
    )
    item_id: int = reg["data"]["item"]["id"]

    # 1차 호출 시 즉시 덮어쓰지 않고 conflict 상태와 토큰을 반환해야 함
    first = bridge.download_cc_item(item_id)
    assert first["ok"] is True
    assert first["data"]["status"] == "conflict"
    token: str = first["data"]["conflict_token"]
    assert token

    custom_names = {"skin_overlay.package": "skin_overlay_v2.package"}
    resolved = bridge.resolve_download_conflict(token, action, custom_names)
    assert resolved["ok"] is True
    assert resolved["data"]["status"] == "completed"

    if action == CONFLICT_BACKUP_OVERWRITE:
        assert existing_file.read_bytes() == new_payload
        backups = list(cfg.backups_dir.glob("overwrite_*_skin_overlay.package"))
        assert len(backups) == 1
        assert backups[0].read_bytes() == old_payload
    elif action == CONFLICT_REPLACE_OVERWRITE:
        assert existing_file.read_bytes() == new_payload
        assert list(cfg.backups_dir.glob("*")) == []
    elif action == CONFLICT_RENAME_KEEP:
        assert existing_file.read_bytes() == old_payload
        assert (mods_dir / "skin_overlay_v2.package").read_bytes() == new_payload
    elif action == CONFLICT_RENAME_REMOVE_OLD:
        assert not existing_file.exists()
        assert (mods_dir / "skin_overlay_v2.package").read_bytes() == new_payload


def test_delete_cc_item_list_only_vs_backup_mods(tmp_path: Path) -> None:
    """목록 삭제 시 Mods 파일 유지 옵션과 백업 이동 제거 옵션을 각각 검증합니다."""
    dl_url = "https://c10.patreonusercontent.com/4/patreon-media/pearl_necklace.package"
    payload = MAGIC_NUMBER_DBPF + b"ACCESSORY_PACKAGE"

    cfg, _, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            dl_url: _FakeStreamResponse(payload),
        },
    )

    # 1) 목록에서만 삭제 (Mods 파일 유지)
    reg1 = bridge.register_cc_item(
        name="Pearl Necklace",
        creator_name="AccCreator",
        source_url="https://www.patreon.com/posts/111",
        download_url=dl_url,
        category="accessory",
    )
    id1 = reg1["data"]["item"]["id"]
    bridge.download_cc_item(id1)
    installed = mods_dir / "pearl_necklace.package"
    assert installed.exists()

    del1 = bridge.delete_cc_item(id1, remove_mods_files=False)
    assert del1["ok"] is True
    assert installed.exists()

    # 2) Mods 파일도 백업 폴더(data/backups/)로 이동하여 제거
    reg2 = bridge.register_cc_item(
        name="Pearl Necklace Re-registered",
        creator_name="AccCreator",
        source_url="https://www.patreon.com/posts/111",
        download_url=dl_url,
        category="accessory",
    )
    id2 = reg2["data"]["item"]["id"]
    # 기존 파일이 있으므로 backup_overwrite로 완료 상태 생성
    c_res = bridge.download_cc_item(id2)
    bridge.resolve_download_conflict(
        c_res["data"]["conflict_token"], CONFLICT_REPLACE_OVERWRITE, {}
    )
    assert installed.exists()

    del2 = bridge.delete_cc_item(id2, remove_mods_files=True)
    assert del2["ok"] is True
    assert not installed.exists()
    removed_backups = list(cfg.backups_dir.glob("removed_*_pearl_necklace.package"))
    assert len(removed_backups) == 1


def test_collector_extracts_patreon_and_naver_blog_metadata(tmp_path: Path) -> None:
    """배포글 메타데이터 수집기가 Patreon 및 네이버 블로그(mainFrame) 제목·제작자·유형을 추출하는지 검증합니다."""
    patreon_url = "https://www.patreon.com/posts/cozy-lip-preset-123"
    naver_outer_url = "https://blog.naver.com/simmer_kr/223999999"
    naver_inner_url = "https://blog.naver.com/PostView.naver?blogId=simmer_kr&logNo=223999999"

    patreon_html = """
    <html><head>
      <meta property="og:title" content="Soft Lip Preset N2 | PeachSim on Patreon" />
      <meta property="og:site_name" content="Patreon" />
    </head><body></body></html>
    """.encode("utf-8")

    naver_outer_html = """
    <html><head><title>네이버 블로그</title></head>
    <body><iframe id="mainFrame" src="/PostView.naver?blogId=simmer_kr&amp;logNo=223999999"></iframe></body></html>
    """.encode("utf-8")

    naver_inner_html = """
    <html><head>
      <meta property="og:title" content="[심즈4 배포] 데일리 웨이브 헤어 : 네이버 블로그" />
      <meta property="naverblog:nickname" content="시머김씨" />
    </head><body></body></html>
    """.encode("utf-8")

    _, _, _, bridge, _ = _make_test_env(tmp_path, routes={})
    fake_session = _FakeSession(
        routes={
            patreon_url: _FakeStreamResponse(
                patreon_html, headers={"Content-Type": "text/html; charset=utf-8"}
            ),
            naver_outer_url: _FakeStreamResponse(
                naver_outer_html, headers={"Content-Type": "text/html; charset=utf-8"}
            ),
            naver_inner_url: _FakeStreamResponse(
                naver_inner_html, headers={"Content-Type": "text/html; charset=utf-8"}
            ),
        }
    )

    p_meta = bridge._collector.extract_from_url(patreon_url, session=fake_session)  # type: ignore[arg-type]
    assert p_meta.name == "Soft Lip Preset N2"
    assert p_meta.creator_name == "PeachSim"
    assert p_meta.suggested_category == "preset"

    n_meta = bridge._collector.extract_from_url(naver_outer_url, session=fake_session)  # type: ignore[arg-type]
    assert n_meta.name == "[심즈4 배포] 데일리 웨이브 헤어"
    assert n_meta.creator_name == "시머김씨"
    assert n_meta.suggested_category == "hair"


def test_portable_config_frozen_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """패키징(.exe) 환경에서 쓰기 가능 폴더는 포터블 data/를, 보호 폴더는 AppData를 선택하는지 검증합니다."""
    portable_exe_dir = tmp_path / "PortableApp"
    portable_exe_dir.mkdir(parents=True, exist_ok=True)
    fake_exe = portable_exe_dir / "Sims4CCDownloader.exe"
    fake_exe.write_bytes(b"EXE")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    assert resolve_portable_data_dir() == (portable_exe_dir / "data").resolve()

    # Program Files 보호 경로 시뮬레이션 시 %LOCALAPPDATA% 자동 우회 확인
    protected_dir = tmp_path / "FakeProgramFiles" / "Sims4CCDownloader"
    protected_dir.mkdir(parents=True, exist_ok=True)
    protected_exe = protected_dir / "Sims4CCDownloader.exe"
    protected_exe.write_bytes(b"EXE")
    fake_appdata = tmp_path / "LocalAppData"
    fake_appdata.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("ProgramFiles", str(tmp_path / "FakeProgramFiles"))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_appdata))
    monkeypatch.setattr(sys, "executable", str(protected_exe))

    assert (
        resolve_portable_data_dir()
        == (fake_appdata / "Sims4CCDownloader" / "data").resolve()
    )


@pytest.mark.parametrize(
    ("body", "headers", "expected_keyword"),
    [
        (
            b"<html><body>Server busy</body></html>",
            {"Content-Type": "text/html; charset=utf-8"},
            "웹페이지(HTML)",
        ),
        (
            b"\n  <!DOCTYPE html><html><head><title>Wait</title></head></html>",
            {"Content-Type": "application/octet-stream"},
            "웹페이지(HTML)",
        ),
        (
            b"",
            {"Content-Type": "application/octet-stream"},
            "빈 응답(0바이트)",
        ),
    ],
)
def test_download_html_or_empty_response_reports_failed_not_blocked(
    tmp_path: Path,
    body: bytes,
    headers: dict[str, str],
    expected_keyword: str,
) -> None:
    """서버가 파일 대신 HTML 웹페이지나 빈 응답을 반환하면 보안차단이 아닌 실패 사유로 안내하는지 검증합니다."""
    dl_url = "https://simfileshare.net/download/1150208/"
    dl_retry_url = f"{dl_url}?dl"
    cfg, db, _, bridge, _ = _make_test_env(
        tmp_path,
        routes={
            dl_url: _FakeStreamResponse(body, headers=headers),
            dl_retry_url: _FakeStreamResponse(body, headers=headers),
        },
    )

    reg = bridge.register_cc_item(
        name="Half Bun for Toddlers",
        creator_name="KiaraZurk",
        source_url="https://www.patreon.com/posts/1150208",
        download_url=dl_url,
        category="hair",
        sub_folder="CAS/KiaraZurk",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is False
    assert res["data"]["status"] == "failed"
    assert res["data"]["stage"] == "response"
    assert expected_keyword in res["message"]

    saved_item = db.get_cc_item_by_id(item_id)
    assert saved_item is not None
    assert saved_item["status"] == "failed"

    log_files = list(cfg.logs_dir.glob("download_*.jsonl"))
    assert len(log_files) == 1
    log_record = json.loads(log_files[0].read_text(encoding="utf-8").strip().splitlines()[-1])
    expected_final_url = dl_retry_url if body else dl_url
    assert log_record["final_url"] == expected_final_url
    assert log_record["content_type"] == headers["Content-Type"]
    if b"<title>Wait</title>" in body:
        assert log_record["response_title"] == "Wait"
    if b"Server busy" in body:
        assert "Server busy" in log_record["response_preview"]


def test_download_valid_dbpf_with_mislabeled_html_content_type_succeeds(
    tmp_path: Path,
) -> None:
    """Content-Type이 text/html로 잘못 지정되어도 실제 본문이 유효한 DBPF(.package)이면 정상 다운로드되는지 검증합니다."""
    dl_url = "https://simfileshare.net/download/1150208/"
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"VALID_SIMS4_PACKAGE_BODY"
    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            dl_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={"Content-Type": "text/html; charset=utf-8"},
            )
        },
    )

    reg = bridge.register_cc_item(
        name="Half Bun for Toddlers",
        creator_name="KiaraZurk",
        source_url="https://www.patreon.com/posts/1150208",
        download_url=dl_url,
        category="hair",
        sub_folder="CAS/KiaraZurk",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert (mods_dir / "CAS" / "KiaraZurk" / "1150208.package").exists()

    saved_item = db.get_cc_item_by_id(item_id)
    assert saved_item is not None
    assert saved_item["status"] == "completed"


def test_download_explicit_package_url_with_html_vs_forged_binary(
    tmp_path: Path,
) -> None:
    """명시적 .package 확장자 URL에서 HTML 본문은 failed/response, 비HTML 위조 파일은 blocked로 처리되는지 검증합니다."""
    html_url = "https://edge.forgecdn.net/files/1/2/hair_html_error.package"
    forged_url = "https://edge.forgecdn.net/files/1/2/hair_forged.package"
    _, db, _, bridge, _ = _make_test_env(
        tmp_path,
        routes={
            html_url: _FakeStreamResponse(
                b"<!DOCTYPE html><html><body>Temporary Error</body></html>",
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            forged_url: _FakeStreamResponse(
                b"MZ\x90\x00FORGED_BINARY_NOT_DBPF",
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
        },
    )

    reg_html = bridge.register_cc_item(
        name="HTML Error Hair",
        creator_name="CreatorA",
        source_url="https://www.curseforge.com/sims4/mods/html-error",
        download_url=html_url,
        category="hair",
    )
    assert reg_html["ok"] is True
    html_item_id: int = reg_html["data"]["item"]["id"]

    res_html = bridge.download_cc_item(html_item_id)
    assert res_html["ok"] is False
    assert res_html["data"]["status"] == "failed"
    assert res_html["data"]["stage"] == "response"
    assert "웹페이지(HTML)" in res_html["message"]
    assert db.get_cc_item_by_id(html_item_id)["status"] == "failed"  # type: ignore[index]

    reg_forged = bridge.register_cc_item(
        name="Forged Binary Hair",
        creator_name="CreatorB",
        source_url="https://www.curseforge.com/sims4/mods/forged-binary",
        download_url=forged_url,
        category="hair",
    )
    assert reg_forged["ok"] is True
    forged_item_id: int = reg_forged["data"]["item"]["id"]

    res_forged = bridge.download_cc_item(forged_item_id)
    assert res_forged["ok"] is False
    assert res_forged["data"]["status"] == "blocked"
    assert res_forged["data"]["stage"] == "file_integrity"
    assert db.get_cc_item_by_id(forged_item_id)["status"] == "blocked"  # type: ignore[index]


def test_download_blocked_hta_and_truncated_script_diagnostics(
    tmp_path: Path,
) -> None:
    """HTML로 시작하는 차단 대상 확장자(.hta)는 blocked로 차단하고, 4KB 절단 시 미종료 style/script가 preview에서 제거되는지 검증합니다."""
    hta_url = "https://edge.forgecdn.net/files/1/2/malicious.hta"
    truncated_html_url = "https://simfileshare.net/download/777777/"
    huge_unclosed_style = (
        b"<!DOCTYPE html><html><head><title>Gateway Timeout</title>"
        b"<style>body { color: red; } " + (b"/*css_padding*/" * 400) + b"</style>"
        b"<body>Actual message after 4KB</body></html>"
    )

    cfg, db, _, bridge, _ = _make_test_env(
        tmp_path,
        routes={
            hta_url: _FakeStreamResponse(
                b"<html><head><script>new ActiveXObject('WScript.Shell')</script></head></html>",
                headers={"Content-Type": "application/hta"},
            ),
            truncated_html_url: _FakeStreamResponse(
                huge_unclosed_style,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            f"{truncated_html_url}?dl": _FakeStreamResponse(
                huge_unclosed_style,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
        },
    )

    reg_hta = bridge.register_cc_item(
        name="Suspicious HTA",
        creator_name="BadActor",
        source_url="https://www.curseforge.com/sims4/mods/suspicious",
        download_url=hta_url,
        category="etc",
    )
    assert reg_hta["ok"] is True
    hta_id: int = reg_hta["data"]["item"]["id"]

    res_hta = bridge.download_cc_item(hta_id)
    assert res_hta["ok"] is False
    assert res_hta["data"]["status"] == "blocked"
    assert res_hta["data"]["stage"] == "file_integrity"
    assert db.get_cc_item_by_id(hta_id)["status"] == "blocked"  # type: ignore[index]

    reg_trunc = bridge.register_cc_item(
        name="Truncated Style HTML",
        creator_name="CreatorC",
        source_url="https://www.patreon.com/posts/777777",
        download_url=truncated_html_url,
        category="hair",
    )
    assert reg_trunc["ok"] is True
    trunc_id: int = reg_trunc["data"]["item"]["id"]

    res_trunc = bridge.download_cc_item(trunc_id)
    assert res_trunc["ok"] is False
    assert res_trunc["data"]["status"] == "failed"
    assert res_trunc["data"]["stage"] == "response"

    log_files = list(cfg.logs_dir.glob("download_*.jsonl"))
    log_record = json.loads(log_files[0].read_text(encoding="utf-8").strip().splitlines()[-1])
    assert log_record["response_title"] == "Gateway Timeout"
    assert "css_padding" not in log_record["response_preview"]


def test_download_simfileshare_html_landing_auto_retries_with_dl(
    tmp_path: Path,
) -> None:
    """SimFileShare가 안내 HTML 페이지를 반환하면 자동으로 ?dl 주소로 1회 재시도해 정상 다운로드하는지 검증합니다."""
    landing_url = "https://simfileshare.net/download/1150208/"
    direct_url = "https://simfileshare.net/download/1150208/?dl"
    landing_html = (
        b"<!DOCTYPE html><html><head><title>Sim File Share - Filehosting for Simmers</title></head>"
        b"<body>Toddlers_ HalfBun by KiaraZurk.package (2.7 MB) Download Advert: This is an advert.</body></html>"
    )
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"REAL_SIMFILESHARE_PACKAGE_CONTENT"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            landing_url: _FakeStreamResponse(
                landing_html,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            direct_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="Toddlers_ HalfBun by KiaraZurk.package"',
                },
            ),
        },
    )

    reg = bridge.register_cc_item(
        name="Half Bun for Toddlers",
        creator_name="KiaraZurk",
        source_url="https://www.patreon.com/posts/1150208",
        download_url=landing_url,
        category="hair",
        sub_folder="CAS/KiaraZurk",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == direct_url
    assert (
        mods_dir / "CAS" / "KiaraZurk" / "Toddlers_ HalfBun by KiaraZurk.package"
    ).exists()

    saved_item = db.get_cc_item_by_id(item_id)
    assert saved_item is not None
    assert saved_item["status"] == "completed"


def test_patreon_post_url_rejected_on_register_and_guided_on_download(
    tmp_path: Path,
) -> None:
    """Patreon 게시글 주소(신규 /c/ 경로 및 마침표 슬러그 포함)는 등록·수정 시 거부되고, 기존 등록 항목 다운로드 시에도 네트워크 요청 전 안내를 반환하는지 검증합니다."""
    post_url = "https://www.patreon.com/dogsill/posts/millie-hair-27834483"
    short_post_url = "https://www.patreon.com/posts/millie-hair-27834483"
    creator_c_post_url = "https://www.patreon.com/c/dogsill/posts/millie-hair-27834483"
    creator_cw_list_url = "https://www.patreon.com/cw/dogsill/posts"
    dotted_slug_post_url = "https://www.patreon.com/posts/millie-hair-v1.2-27834483"
    direct_file_url = "https://www.patreon.com/file?h=27834483&i=999999"
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"REAL_PATREON_PACKAGE_CONTENT"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            # post_url 및 dotted_slug_post_url이 HTTP 403을 반환하더라도 선제 판별로 안내 메시지가 나와야 함
            post_url: _FakeStreamResponse(
                b"Forbidden",
                status_code=403,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            dotted_slug_post_url: _FakeStreamResponse(
                b"<!DOCTYPE html><html><body>Post</body></html>",
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            direct_file_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="dogsill_millie_hair.package"',
                },
            ),
        },
    )

    # 1. 등록 단계에서 다양한 Patreon 게시글·목록 주소 입력 시 안내 메시지와 함께 거부
    for candidate_post_url in (
        post_url,
        short_post_url,
        creator_c_post_url,
        creator_cw_list_url,
        dotted_slug_post_url,
    ):
        reg_res = bridge.register_cc_item(
            name="Millie Hair",
            creator_name="dogsill",
            source_url=post_url,
            download_url=candidate_post_url,
            category="hair",
        )
        assert reg_res["ok"] is False
        assert "patreon.com/file?h=" in reg_res["message"]

    # 2. 이미 DB에 게시글 주소(403 응답 또는 마침표 포함 슬러그)가 저장된 항목도 blocked 오분류 없이 failed + 안내 반환
    creator_id = db.get_or_create_creator("dogsill")
    for legacy_url in (post_url, dotted_slug_post_url):
        legacy_item_id = db.add_cc_item(
            creator_id=creator_id,
            name="Millie Hair Legacy",
            source_url=post_url,
            download_url=legacy_url,
            category="hair",
        )
        res_legacy = bridge.download_cc_item(legacy_item_id)
        assert res_legacy["ok"] is False
        assert res_legacy["data"]["status"] == "failed"
        assert res_legacy["data"]["stage"] == "response"
        assert "patreon.com/file?h=" in res_legacy["message"]
        assert db.get_cc_item_by_id(legacy_item_id)["status"] == "failed"  # type: ignore[index]

    # 3. Patreon 직접 첨부파일 링크(/file?h=...)는 정상 등록 및 다운로드 완료, 수정 시 게시글 주소로 변경은 거부
    reg_direct = bridge.register_cc_item(
        name="Millie Hair Direct",
        creator_name="dogsill",
        source_url=post_url,
        download_url=direct_file_url,
        category="hair",
    )
    assert reg_direct["ok"] is True
    direct_item_id: int = reg_direct["data"]["item"]["id"]

    upd_invalid = bridge.update_cc_item(
        item_id=direct_item_id,
        name="Millie Hair Direct",
        creator_name="dogsill",
        source_url=post_url,
        download_url=creator_c_post_url,
        category="hair",
    )
    assert upd_invalid["ok"] is False
    assert "patreon.com/file?h=" in upd_invalid["message"]

    res_direct = bridge.download_cc_item(direct_item_id)
    assert res_direct["ok"] is True
    assert res_direct["data"]["status"] == "completed"
    assert (mods_dir / "dogsill_millie_hair.package").exists()


def test_download_google_drive_view_and_open_urls_auto_convert_and_redirect(
    tmp_path: Path,
) -> None:
    """구글 드라이브 파일 보기(/file/d/<id>/view) 및 /open?id= 링크가 직접 다운로드 주소로 자동 변환되어 정상 배치되는지 검증합니다."""
    file_id = "12uRg6qBeoXN9CQBZsEOpMqGYgEWvkv3_"
    view_url = f"https://drive.google.com/file/d/{file_id}/view"
    open_url_with_rk = (
        f"https://drive.google.com/open?id={file_id}&resourcekey=0-testkey123"
    )
    uc_url = f"https://drive.google.com/uc?export=download&id={file_id}"
    uc_url_with_rk = (
        f"https://drive.google.com/uc?export=download&id={file_id}&resourcekey=0-testkey123"
    )
    cdn_url = (
        f"https://drive.usercontent.google.com/download?id={file_id}&export=download&authuser=0"
    )
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"AUTUMN_HAIR_PACKAGE_DATA"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            uc_url: _FakeStreamResponse(
                b"",
                status_code=303,
                headers={"Location": cdn_url},
            ),
            uc_url_with_rk: _FakeStreamResponse(
                b"",
                status_code=303,
                headers={"Location": cdn_url},
            ),
            cdn_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": (
                        'attachment;filename="[greenllamas] Autumn Hair.package";'
                        "filename*=UTF-8''%5Bgreenllamas%5D%20Autumn%20Hair.package"
                    ),
                },
            ),
        },
    )

    reg = bridge.register_cc_item(
        name="Autumn Hair",
        creator_name="greenllamas",
        source_url="https://www.patreon.com/posts/autumn-hair-12345",
        download_url=view_url,
        category="hair",
        sub_folder="CAS/greenllamas",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == cdn_url
    assert (
        mods_dir / "CAS" / "greenllamas" / "[greenllamas] Autumn Hair.package"
    ).exists()
    assert db.get_cc_item_by_id(item_id)["status"] == "completed"  # type: ignore[index]

    # resourcekey가 포함된 /open?id=... 링크도 정상 변환 및 다운로드되는지 확인
    reg_open = bridge.register_cc_item(
        name="Autumn Hair ResourceKey",
        creator_name="greenllamas",
        source_url="https://www.patreon.com/posts/autumn-hair-12345",
        download_url=open_url_with_rk,
        category="hair",
        sub_folder="CAS/greenllamas_rk",
    )
    assert reg_open["ok"] is True
    res_open = bridge.download_cc_item(reg_open["data"]["item"]["id"])
    assert res_open["ok"] is True
    assert res_open["data"]["status"] == "completed"
    assert (
        mods_dir / "CAS" / "greenllamas_rk" / "[greenllamas] Autumn Hair.package"
    ).exists()


def test_download_google_drive_virus_scan_confirm_html_auto_retries(
    tmp_path: Path,
) -> None:
    """구글 드라이브 대용량 파일의 바이러스 검사 확인 HTML 폼을 파싱해 1회 자동 재시도로 정상 다운로드하는지 검증합니다."""
    file_id = "1AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    view_url = f"https://drive.google.com/file/d/{file_id}/view?usp=sharing"
    uc_url = f"https://drive.google.com/uc?export=download&id={file_id}"
    confirm_page_url = (
        f"https://drive.usercontent.google.com/download?id={file_id}&export=download"
    )
    confirmed_download_url = (
        f"https://drive.usercontent.google.com/download"
        f"?id={file_id}&export=download&confirm=t&uuid=abc-123"
    )
    confirm_html = f"""
    <!DOCTYPE html>
    <html><head><title>Google Drive - Virus scan warning</title></head>
    <body>
      <form id="download-form" action="https://drive.usercontent.google.com/download" method="get">
        <input type="submit" id="uc-download-link" value="Download anyway">
        <input type="hidden" name="id" value="{file_id}">
        <input type="hidden" name="export" value="download">
        <input type="hidden" name="confirm" value="t">
        <input type="hidden" name="uuid" value="abc-123">
      </form>
    </body></html>
    """.encode("utf-8")
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"LARGE_GDRIVE_CC_PACKAGE"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            uc_url: _FakeStreamResponse(
                b"",
                status_code=303,
                headers={"Location": confirm_page_url},
            ),
            confirm_page_url: _FakeStreamResponse(
                confirm_html,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            confirmed_download_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="LargeHairPack.package"',
                },
            ),
        },
    )

    reg = bridge.register_cc_item(
        name="Large Hair Pack",
        creator_name="greenllamas",
        source_url="https://www.patreon.com/posts/large-pack",
        download_url=view_url,
        category="hair",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == confirmed_download_url
    assert (mods_dir / "LargeHairPack.package").exists()
    assert db.get_cc_item_by_id(item_id)["status"] == "completed"  # type: ignore[index]


def test_google_drive_folder_and_private_login_redirect_handled_cleanly(
    tmp_path: Path,
) -> None:
    """구글 드라이브 폴더 링크는 등록 차단·안내하고, 비공개 파일(로그인 리다이렉트)은 보안차단이 아닌 실패로 안내하는지 검증합니다."""
    folder_url = "https://drive.google.com/drive/folders/1FolderIdAbCdEfGhIjK?usp=sharing"
    private_file_id = "1PrivateFileIdAbCdEfGhIjK"
    private_view_url = f"https://drive.google.com/file/d/{private_file_id}/view"
    private_uc_url = f"https://drive.google.com/uc?export=download&id={private_file_id}"
    login_url = "https://accounts.google.com/ServiceLogin?service=wise"

    _, db, _, bridge, _ = _make_test_env(
        tmp_path,
        routes={
            private_uc_url: _FakeStreamResponse(
                b"",
                status_code=302,
                headers={"Location": login_url},
            ),
        },
    )

    # 1. 폴더 링크는 등록 시 거부
    reg_folder = bridge.register_cc_item(
        name="CC Folder",
        creator_name="greenllamas",
        source_url="https://www.patreon.com/posts/folder",
        download_url=folder_url,
        category="hair",
    )
    assert reg_folder["ok"] is False
    assert "폴더" in reg_folder["message"]

    # 2. 비공개 파일(accounts.google.com 리다이렉트)은 blocked가 아닌 failed + 공개 공유 안내 반환
    reg_priv = bridge.register_cc_item(
        name="Private Hair",
        creator_name="greenllamas",
        source_url="https://www.patreon.com/posts/private",
        download_url=private_view_url,
        category="hair",
    )
    assert reg_priv["ok"] is True
    priv_id: int = reg_priv["data"]["item"]["id"]

    res_priv = bridge.download_cc_item(priv_id)
    assert res_priv["ok"] is False
    assert res_priv["data"]["status"] == "failed"
    assert res_priv["data"]["stage"] == "response"
    assert "비공개" in res_priv["message"]
    assert db.get_cc_item_by_id(priv_id)["status"] == "failed"  # type: ignore[index]


def test_redirect_to_google_drive_view_and_no_double_unescape(
    tmp_path: Path,
) -> None:
    """허용 도메인에서 구글 드라이브 /view 링크로 리다이렉트될 때도 자동 변환되며, 확인 폼 속성값이 이중 언이스케이프되지 않는지 검증합니다."""
    file_id = "1RedirectedGDriveFileId123"
    blog_redirect_url = "https://blog.naver.com/simmer_kr/download-hair"
    gdrive_view_url = f"https://drive.google.com/file/d/{file_id}/view?usp=sharing"
    gdrive_uc_url = f"https://drive.google.com/uc?export=download&id={file_id}"
    confirm_page_url = (
        f"https://drive.usercontent.google.com/download?id={file_id}&export=download"
    )
    # HTML 원본에 &amp;copy가 들어 있으면 HTMLParser가 '&copy'로 1회만 디코딩해야 함
    confirmed_download_url = (
        f"https://drive.usercontent.google.com/download"
        f"?id={file_id}&export=download&confirm=t&at=tok%26copy"
    )
    confirm_html = f"""
    <!DOCTYPE html>
    <html><body>
      <form id="download-form" action="https://drive.usercontent.google.com/download" method="get">
        <input type="hidden" name="id" value="{file_id}">
        <input type="hidden" name="export" value="download">
        <input type="hidden" name="confirm" value="t">
        <input type="hidden" name="at" value="tok&amp;copy">
      </form>
    </body></html>
    """.encode("utf-8")
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"REDIRECTED_GDRIVE_PACKAGE"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            blog_redirect_url: _FakeStreamResponse(
                b"",
                status_code=302,
                headers={"Location": gdrive_view_url},
            ),
            gdrive_uc_url: _FakeStreamResponse(
                b"",
                status_code=303,
                headers={"Location": confirm_page_url},
            ),
            confirm_page_url: _FakeStreamResponse(
                confirm_html,
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            confirmed_download_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": 'attachment; filename="RedirectedHair.package"',
                },
            ),
        },
    )

    reg = bridge.register_cc_item(
        name="Redirected Hair",
        creator_name="simmer_kr",
        source_url="https://blog.naver.com/simmer_kr/12345",
        download_url=blog_redirect_url,
        category="hair",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == confirmed_download_url
    assert (mods_dir / "RedirectedHair.package").exists()
    assert db.get_cc_item_by_id(item_id)["status"] == "completed"  # type: ignore[index]


def test_download_mediafire_file_page_extracts_direct_button_link(
    tmp_path: Path,
) -> None:
    """MediaFire 파일 안내 HTML에서 downloadButton의 실제 다운로드 링크를 추출해 정상 다운로드하는지 검증합니다."""
    page_url = (
        "https://www.mediafire.com/file/35c9y9maorclj4g/"
        "%255Bsimplesimmer%255D_toddler_hair_-_ballerina.package/file"
    )
    direct_url = (
        "https://download2263.mediafire.com/abcdef123456/35c9y9maorclj4g/"
        "%5Bsimplesimmer%5D_toddler_hair_-_ballerina.package"
    )
    page_html = f"""
    <!DOCTYPE html>
    <html><head><title>[simplesimmer] toddler hair - ballerina</title></head>
    <body>
      <a class="input popsok" aria-label="Download file"
         href="{direct_url}" id="downloadButton">
        Download (2.4MB)
      </a>
    </body></html>
    """.encode("utf-8")
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"MEDIAFIRE_SIMS4_HAIR_PACKAGE"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            page_url: _FakeStreamResponse(
                page_html,
                headers={"Content-Type": "text/html; charset=UTF-8"},
            ),
            direct_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": (
                        'attachment; filename="[simplesimmer] toddler hair - ballerina.package"'
                    ),
                },
            ),
        },
    )

    reg = bridge.register_cc_item(
        name="Toddler Hair - Ballerina",
        creator_name="simplesimmer",
        source_url="https://blogsimplesimmer.tumblr.com/post/12345",
        download_url=page_url,
        category="hair",
        sub_folder="CAS/simplesimmer",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == direct_url
    assert (
        mods_dir
        / "CAS"
        / "simplesimmer"
        / "[simplesimmer] toddler hair - ballerina.package"
    ).exists()
    assert db.get_cc_item_by_id(item_id)["status"] == "completed"  # type: ignore[index]


def test_download_mediafire_scrambled_url_and_folder_guard(
    tmp_path: Path,
) -> None:
    """MediaFire의 Base64 인코딩(data-scrambled-url) 복원 다운로드와 폴더 링크 차단을 검증합니다."""
    import base64

    page_url = "https://www.mediafire.com/file/xyz987654321/cozy_dress.package/file"
    direct_url = "https://download1500.mediafire.com/tok999/xyz987654321/cozy_dress.package"
    encoded_direct = base64.b64encode(direct_url.encode("utf-8")).decode("ascii")
    scrambled_html = f"""
    <!DOCTYPE html>
    <html><head><title>cozy_dress</title></head>
    <body>
      <a href="https://evil-ad.example.com/fake.package">Ad</a>
      <a class="popsok" href="https://www.mediafire.com/upgrade">Upgrade</a>
      <a id="downloadButton" href="https://www.mediafire.com/download_repair.php?key=xyz"
         data-scrambled-url="{encoded_direct}">Download</a>
    </body></html>
    """.encode("utf-8")
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"MEDIAFIRE_SCRAMBLED_PACKAGE"

    _, db, _, bridge, mods_dir = _make_test_env(
        tmp_path,
        routes={
            page_url: _FakeStreamResponse(
                scrambled_html,
                headers={"Content-Type": "text/html; charset=UTF-8"},
            ),
            direct_url: _FakeStreamResponse(
                valid_package_bytes,
                headers={"Content-Type": "application/octet-stream"},
            ),
        },
    )

    # 1. MediaFire 폴더 링크는 등록 차단
    reg_folder = bridge.register_cc_item(
        name="MediaFire Folder",
        creator_name="simplesimmer",
        source_url="https://blogsimplesimmer.tumblr.com/post/folder",
        download_url="https://www.mediafire.com/folder/abc123def/Sims4CC",
        category="hair",
    )
    assert reg_folder["ok"] is False
    assert "폴더" in reg_folder["message"]

    # 2. data-scrambled-url 복원 후 정상 다운로드
    reg = bridge.register_cc_item(
        name="Cozy Dress",
        creator_name="simplesimmer",
        source_url="https://blogsimplesimmer.tumblr.com/post/67890",
        download_url=page_url,
        category="clothes",
    )
    assert reg["ok"] is True
    item_id: int = reg["data"]["item"]["id"]

    res = bridge.download_cc_item(item_id)
    assert res["ok"] is True
    assert res["data"]["status"] == "completed"
    assert res["data"]["final_url"] == direct_url
    assert (mods_dir / "cozy_dress.package").exists()
    assert db.get_cc_item_by_id(item_id)["status"] == "completed"  # type: ignore[index]


def test_direct_retry_reuses_same_http_session_and_cookies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """1회 자동 재시도 시 새 세션을 열지 않고 1차 요청의 HTTP 세션(쿠키)을 그대로 유지한 뒤 1회만 닫는지 검증합니다."""
    page_url = "https://www.mediafire.com/file/cookiekey123/cookie_hair.package/file"
    direct_url = (
        "https://download1999.mediafire.com/sec/cookiekey123/cookie_hair.package"
    )
    page_html = f"""
    <!DOCTYPE html>
    <html><body>
      <a id="downloadButton" href="{direct_url}">Download</a>
    </body></html>
    """.encode("utf-8")
    valid_package_bytes = MAGIC_NUMBER_DBPF + b"COOKIE_SESSION_PACKAGE"

    created_sessions: list[_CookieTrackingSession] = []

    class _CookieTrackingSession:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}
            self.cookies: dict[str, str] = {}
            self.closed: bool = False
            self.close_count: int = 0
            created_sessions.append(self)

        def get(self, url: str, **_: Any) -> _FakeStreamResponse:
            assert not self.closed, "닫힌 세션으로 재시도 요청이 수행되었습니다."
            if url == page_url:
                self.cookies["ukey"] = "mf_session_cookie_ok"
                return _FakeStreamResponse(
                    page_html,
                    headers={"Content-Type": "text/html; charset=UTF-8"},
                )
            if url == direct_url:
                assert self.cookies.get("ukey") == "mf_session_cookie_ok"
                return _FakeStreamResponse(
                    valid_package_bytes,
                    headers={"Content-Type": "application/octet-stream"},
                )
            raise requests.ConnectionError(f"Unexpected URL: {url}")

        def close(self) -> None:
            self.closed = True
            self.close_count += 1

    cfg, db, _, _, mods_dir = _make_test_env(tmp_path, routes={})
    monkeypatch.setattr("src.core.downloader.requests.Session", _CookieTrackingSession)

    real_lifecycle_engine = DownloadEngine(
        db=db,
        validator=SecurityValidator(db),
        config=cfg,
        session=None,
        verify_dns=False,
    )
    creator_id = db.add_creator("CookieSimmer")
    item_id = db.add_cc_item(
        creator_id=creator_id,
        name="Cookie Hair",
        source_url="https://www.patreon.com/posts/123",
        download_url=page_url,
        category="hair",
    )

    result = real_lifecycle_engine.download_item(item_id)
    assert result.status == "completed"
    assert (mods_dir / "cookie_hair.package").exists()
    assert len(created_sessions) == 1
    assert created_sessions[0].close_count == 1
