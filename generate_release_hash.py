"""Sims 4 CC Downloader 릴리즈 실행 파일(.exe)의 SHA-256 해시값 자동 생성 스크립트.

dist/ 폴더의 최신 빌드 실행 파일(또는 --target으로 지정한 파일)에 대해
SHA-256 암호화 해시를 계산하고, 프로그램 정보와 함께 checksum.txt 및
release_hash.txt 파일에 UTF-8 인코딩으로 기록합니다.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import unicodedata

PROJECT_ROOT: Path = Path(__file__).resolve().parent
DIST_DIR: Path = PROJECT_ROOT / "dist"
PROGRAM_NAME: str = "Sims 4 CC Downloader"
HASH_CHUNK_SIZE: int = 8192


def calculate_sha256(file_path: Path) -> str:
    """대상 파일의 SHA-256 해시값을 스트리밍 방식으로 계산합니다.

    Args:
        file_path: 해시를 계산할 파일 경로.

    Returns:
        소문자 16진수 64자리 SHA-256 해시 문자열.
    """
    hasher = hashlib.sha256()
    with file_path.open("rb") as file_obj:
        while chunk := file_obj.read(HASH_CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def extract_version_from_filename(filename: str) -> str:
    """파일명에서 버전 문자열(예: v0.1.0)을 추출합니다."""
    normalized: str = unicodedata.normalize("NFC", filename)
    match = re.search(r"(v\d+\.\d+\.\d+(?:[-+._a-zA-Z0-9]*)?)", normalized)
    return match.group(1) if match else "unknown"


def find_latest_release_exe(dist_dir: Path = DIST_DIR) -> Path:
    """dist/ 폴더에서 가장 최근에 수정된 .exe 실행 파일을 탐색합니다.

    Args:
        dist_dir: 빌드 출력 디렉터리 경로.

    Returns:
        가장 최근에 생성된 .exe 파일 경로.

    Raises:
        FileNotFoundError: dist/ 폴더 또는 .exe 파일이 존재하지 않는 경우.
    """
    if not dist_dir.exists() or not dist_dir.is_dir():
        raise FileNotFoundError(f"빌드 출력 폴더를 찾을 수 없습니다: {dist_dir}")

    exe_files: list[Path] = sorted(
        dist_dir.glob("*.exe"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not exe_files:
        raise FileNotFoundError(
            f"빌드된 .exe 실행 파일을 찾을 수 없습니다: {dist_dir}"
        )
    return exe_files[0]


def write_hash_files(
    target_exe: Path,
    output_dir: Path = PROJECT_ROOT,
) -> tuple[Path, Path, str]:
    """대상 실행 파일의 SHA-256 해시를 계산해 checksum.txt와 release_hash.txt를 생성합니다.

    Args:
        target_exe: 해시를 생성할 실행 파일 경로.
        output_dir: checksum.txt와 release_hash.txt를 저장할 디렉터리 경로.

    Returns:
        (checksum.txt 경로, release_hash.txt 경로, 계산된 SHA-256 해시값) 튜플.
    """
    resolved_exe: Path = target_exe.resolve()
    if not resolved_exe.exists() or not resolved_exe.is_file():
        raise FileNotFoundError(f"대상 실행 파일을 찾을 수 없습니다: {resolved_exe}")

    file_name: str = unicodedata.normalize("NFC", resolved_exe.name)
    file_size_bytes: int = resolved_exe.stat().st_size
    file_size_mb: float = file_size_bytes / (1024 * 1024)
    version: str = extract_version_from_filename(file_name)
    sha256_lower: str = calculate_sha256(resolved_exe)
    sha256_upper: str = sha256_lower.upper()
    generated_at_utc: str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    output_dir.mkdir(parents=True, exist_ok=True)
    checksum_path: Path = output_dir / "checksum.txt"
    release_hash_path: Path = output_dir / "release_hash.txt"

    checksum_content: str = (
        f"# {PROGRAM_NAME} ({version}) SHA-256 Checksum\n"
        f"# File: {file_name} ({file_size_mb:.2f} MB / {file_size_bytes:,} bytes)\n"
        f"# Generated: {generated_at_utc}\n"
        f"{sha256_lower}  {file_name}\n"
    )

    release_hash_content: str = (
        f"============================================================\n"
        f"프로그램명 : {PROGRAM_NAME}\n"
        f"버전       : {version}\n"
        f"파일명     : {file_name}\n"
        f"파일 크기  : {file_size_mb:.2f} MB ({file_size_bytes:,} bytes)\n"
        f"생성 일시  : {generated_at_utc}\n"
        f"알고리즘   : SHA-256\n"
        f"============================================================\n"
        f"\n"
        f"[SHA-256 해시값 (소문자)]\n"
        f"{sha256_lower}\n"
        f"\n"
        f"[SHA-256 해시값 (대문자)]\n"
        f"{sha256_upper}\n"
        f"\n"
        f"[Windows PowerShell 무결성 검증 명령어]\n"
        f"Get-FileHash .\\{file_name} -Algorithm SHA256\n"
    )

    checksum_path.write_text(checksum_content, encoding="utf-8")
    release_hash_path.write_text(release_hash_content, encoding="utf-8")
    return checksum_path, release_hash_path, sha256_lower


def main() -> None:
    """CLI 인자를 파싱하여 릴리즈 실행 파일의 SHA-256 해시 문서를 생성합니다."""
    parser = argparse.ArgumentParser(
        description="Sims 4 CC Downloader 릴리즈 실행 파일의 SHA-256 해시 문서 생성기"
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=None,
        help="해시를 계산할 실행 파일 경로 (생략 시 dist/ 폴더의 최신 .exe 자동 선택)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_ROOT,
        help="checksum.txt 및 release_hash.txt 저장 디렉터리 (기본값: 프로젝트 루트)",
    )
    args = parser.parse_args()

    target_exe: Path = (
        args.target if args.target is not None else find_latest_release_exe()
    )
    checksum_path, release_hash_path, sha256_hex = write_hash_files(
        target_exe=target_exe,
        output_dir=args.output_dir,
    )

    print(f"대상 파일: {target_exe.name}")
    print(f"SHA-256  : {sha256_hex}")
    print(f"생성 완료: {checksum_path}")
    print(f"생성 완료: {release_hash_path}")


if __name__ == "__main__":
    main()
