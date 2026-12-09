# Sims 4 CC Downloader

심즈 4(The Sims 4) 커스텀 콘텐츠(CC)를 안전하게 관리하고, 3중 보안 검증을 거쳐 지정된 `Mods` 폴더로 자동 다운로드·배치하는 Windows 데스크톱 애플리케이션입니다.

---

## 주요 기능

1. **Mods 폴더 및 하위 폴더 지정**
   * 네이티브 폴더 선택 다이얼로그를 통해 심즈 4 기본 `Mods` 폴더 경로를 저장합니다.
   * CC 항목마다 원하는 하위 폴더(`sub_folder`, 예: `Hair/SimCreator`)를 지정하여 자동으로 분류·배치할 수 있습니다.
2. **CC 목록 등록 및 관리**
   * CC 이름, 제작자, 배포글 URL, 다운로드 URL, 유형(헤어·의상·메이크업·가구·건축·기타)을 등록하고 로컬 SQLite(단일 파일 경량 관계형 데이터베이스)에 저장합니다.
   * 심즈 4 무드렛(Moodlet) 컬러 스타일의 상태 뱃지(`대기`, `진행중`, `완료`, `보안차단`, `실패`)와 필터 버튼을 제공합니다.
3. **3중 보안 검증 및 격리 다운로드**
   * 모든 파일은 먼저 `data/staging/` 임시 격리 폴더에 내려받은 뒤, 1~3단계 검증을 모두 통과한 파일만 `Mods` 폴더로 이동합니다.
   * 모든 다운로드 성공·실패·보안 차단 내역은 `data/logs/` 폴더에 일자별 JSONL(한 줄에 하나의 JSON 객체를 기록하는 로그 형식) 파일로 기록됩니다.

---

## 3중 보안 검증 구조

1. **1단계: URL 및 네트워크 검증**
   * 암호화 통신 규약인 HTTPS 프로토콜만 허용하며, 일반 HTTP 및 로컬·직접 IP 접근을 차단합니다.
   * `domain_rules` 테이블의 화이트리스트(허용 목록)·블랙리스트(차단 목록)를 대조하며, 리다이렉트(자동 이동) 발생 시 최종 목적지 URL까지 재검증합니다.
   * 기본 허용 도메인: `simfileshare.net`, `curseforge.com`, `patreon.com`, `blog.naver.com`, `tistory.com`
2. **2단계: 파일 형식 및 무결성 검증**
   * 허용 확장자(`.package`, `.ts4script`, `.zip`) 외 실행 파일(`.exe`, `.bat`, `.ps1` 등)은 탐지 즉시 삭제하고 차단합니다.
   * 파일 헤더의 고유 이진 서명인 매직 넘버(`.package`: `DBPF`, `.zip`/`.ts4script`: `PK`)와 확장자 일치 여부를 검증하고, SHA-256(파일 고유 지문 암호화 해시)으로 중복 여부를 확인합니다.
3. **3단계: 압축 해제 방어**
   * `.zip` 파일 해제 전 내부 경로를 절대 경로로 검사하여 상위 폴더 덮어쓰기 공격(Zip Slip)을 차단합니다.
   * 해제 총용량이 설정된 `max_zip_size_mb`(기본값 500MB)를 초과하는 용량 팽창 공격(Zip Bomb)을 차단합니다.

---

## 기술 스택 및 프로젝트 구조

* **언어 및 런타임:** Python 3.10 이상 (Windows 기준)
* **데스크톱 UI:** `pywebview`, HTML5, CSS3, Vanilla JavaScript
* **데이터베이스:** Python 내장 `sqlite3`
* **네트워크 및 테스트:** `requests`, `pytest`

```text
Sims 4 CC Downloader/
├─ src/
│  ├─ main.py                # 프로그램 진입점 및 pywebview 창 실행
│  ├─ api/
│  │  └─ bridge.py           # 프론트엔드(JS)-백엔드(Python) 브릿지
│  ├─ core/
│  │  ├─ security.py         # 3중 보안 검증 모듈
│  │  └─ downloader.py       # 임시 격리 다운로드 및 JSONL 로그 기록 엔진
│  ├─ storage/
│  │  ├─ config.py           # 기본 경로 및 보안 제한 수치 설정
│  │  └─ database.py         # SQLite 스키마 초기화 및 CRUD 모듈
│  └─ ui/
│     ├─ index.html          # 메인 UI 화면
│     ├─ css/style.css       # 캐주얼 시뮬레이션 + 무드렛 컬러 스타일시트
│     └─ js/app.js           # 프론트엔드 상태 관리 및 브릿지 호출 로직
├─ tests/
│  ├─ test_security.py       # 보안 검증 단위 테스트
│  └─ test_database.py       # 데이터베이스 단위 테스트
├─ data/                     # 실행 시 자동 생성 (DB, staging, logs)
└─ requirements.txt          # 외부 의존성 패키지 목록
```

---

## 설치 및 실행 방법

```powershell
# 1. 외부 의존성 패키지 설치
pip install -r requirements.txt

# 2. 단위 테스트 실행
pytest

# 3. 데스크톱 프로그램 실행
python src/main.py
```

---

## 정책 및 주의사항

* 저작권 보호와 사용자 PC 보안을 위해 유료 결제 벽(Paywall) 우회 기능이나 비공식 무단 재배포 사이트 지원 로직은 구현하지 않습니다.
* 제작자가 공식적으로 무료 공개한 배포 링크만 등록해 주세요.
