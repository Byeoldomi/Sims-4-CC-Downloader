# -*- mode: python ; coding: utf-8 -*-
"""Sims 4 CC Downloader용 PyInstaller 단일 실행 파일(.exe) 빌드 스펙.

실행 명령어:
    pyinstaller build.spec

특징:
- src/ui 정적 리소스(HTML, CSS, JS)를 읽기 전용 번들 내부('src/ui')로 포함합니다.
- 사용자 데이터베이스 및 백업 파일은 번들에 포함하지 않으며, 실행 시 config.py의
  resolve_portable_data_dir()가 .exe 옆의 포터블 data/ 폴더(또는 권한 제한 시 AppData)에 영구 생성합니다.
"""

from pathlib import Path

PROJECT_DIR = Path(SPECPATH).resolve()
UI_SOURCE_DIR = PROJECT_DIR / "src" / "ui"

block_cipher = None

a = Analysis(
    [str(PROJECT_DIR / "src" / "main.py")],
    pathex=[str(PROJECT_DIR)],
    binaries=[],
    datas=[
        (str(UI_SOURCE_DIR), "src/ui"),
    ],
    hiddenimports=[
        "webview",
        "sqlite3",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "pytest",
        "tests",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="Sims4_CC_Downloader_v0.1.0",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
