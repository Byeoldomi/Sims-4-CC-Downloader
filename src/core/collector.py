"""Sims 4 CC Downloader의 공개 배포글 메타데이터 자동 추출(Collector) 모듈.

사용자가 입력한 배포글 URL(source_url)에 대해 1단계 보안 검증(HTTPS, 영구·DB 블랙리스트,
DNS 사설망 IP 차단)을 먼저 수행한 뒤, 공개 HTML 페이지의 상단 메타데이터(오픈 그래프 등)만
제한된 크기(최대 256KB)로 읽어 CC 이름, 제작자 이름 및 추천 유형을 안전하게 추출합니다.
유료 결제 벽(Paywall) 우회나 로그인 쿠키 주입 로직은 일절 포함하지 않습니다.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
from html.parser import HTMLParser
import re
from typing import Any
import unicodedata
from urllib.parse import ParseResult, urljoin, urlparse

import requests

from src.core.downloader import (
    DEFAULT_USER_AGENT,
    MAX_REDIRECT_HOPS,
    REDIRECT_STATUS_CODES,
    _verify_connected_peer_ip,
)
from src.core.security import SecurityValidator, UrlSecurityError

MAX_HTML_BYTES: int = 256 * 1024  # 최대 256KB까지만 읽어 메모리 폭주 방지
COLLECTOR_TIMEOUT_SECONDS: int = 12

# 제목 기반 CC 유형 자동 추천 키워드 매핑
CATEGORY_KEYWORD_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("hair", ("hair", "hairstyle", "ponytail", "braid", "bangs", "헤어", "앞머리", "머리")),
    ("pose", ("pose", "poses", "posepack", "animation", "포즈")),
    ("skin", ("skin", "skintone", "skinblend", "overlay", "스킨", "피부")),
    ("preset", ("preset", "presets", "body preset", "face preset", "lip preset", "프리셋")),
    (
        "accessory",
        (
            "accessory",
            "accessories",
            "necklace",
            "earring",
            "earrings",
            "glasses",
            "ring",
            "bracelet",
            "piercing",
            "hat",
            "bag",
            "액세서리",
            "악세사리",
            "귀걸이",
            "목걸이",
            "안경",
        ),
    ),
    (
        "makeup",
        (
            "makeup",
            "blush",
            "lipstick",
            "lipgloss",
            "eyeshadow",
            "eyeliner",
            "eyelashes",
            "lashes",
            "메이크업",
            "블러셔",
            "립",
            "섀도우",
            "속눈썹",
        ),
    ),
    (
        "clothes",
        (
            "dress",
            "shirt",
            "top",
            "pants",
            "jeans",
            "skirt",
            "jacket",
            "coat",
            "sweater",
            "cardigan",
            "outfit",
            "shoes",
            "boots",
            "clothes",
            "clothing",
            "의상",
            "원피스",
            "상의",
            "하의",
            "신발",
        ),
    ),
    (
        "furniture",
        (
            "furniture",
            "sofa",
            "chair",
            "table",
            "desk",
            "bed",
            "clutter",
            "decor",
            "kitchen",
            "bathroom",
            "가구",
            "소파",
            "침대",
            "테이블",
            "오브젝트",
        ),
    ),
    (
        "build",
        (
            "wallpaper",
            "flooring",
            "window",
            "door",
            "roof",
            "fence",
            "stairs",
            "build",
            "건축",
            "벽지",
            "바닥재",
            "창문",
            "문",
        ),
    ),
)

GENERIC_SITE_NAMES: frozenset[str] = frozenset(
    {
        "patreon",
        "curseforge",
        "tumblr",
        "simfileshare",
        "naver blog",
        "네이버 블로그",
        "티스토리",
        "tistory",
        "google drive",
        "dropbox",
    }
)


@dataclass(frozen=True)
class ExtractedMetadata:
    """공개 배포글 웹페이지에서 추출된 메타데이터 결과 객체.

    Attributes:
        name: 추출된 CC 항목 제목.
        creator_name: 추출된 제작자 이름.
        suggested_category: 제목 키워드로부터 추론된 추천 유형 코드 (없으면 빈 문자열).
        resolved_url: 리다이렉트 완료 후 최종 배포글 URL.
    """

    name: str
    creator_name: str
    suggested_category: str
    resolved_url: str


class _HeadMetaParser(HTMLParser):
    """HTML 상단 <head> 영역에서 title, meta 태그 및 네이버 블로그 mainFrame을 추출하는 파서."""

    def __init__(self) -> None:
        super().__init__()
        self.meta: dict[str, str] = {}
        self.title_parts: list[str] = []
        self.naver_frame_src: str = ""
        self._in_title: bool = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower_tag: str = tag.lower()
        attr_map: dict[str, str] = {
            k.lower(): (v or "").strip() for k, v in attrs if k
        }

        if lower_tag == "title":
            self._in_title = True
        elif lower_tag == "meta":
            key: str = (
                attr_map.get("property")
                or attr_map.get("name")
                or attr_map.get("itemprop")
                or ""
            ).lower()
            content: str = attr_map.get("content", "")
            if key and content and key not in self.meta:
                self.meta[key] = html.unescape(content).strip()
        elif lower_tag in {"frame", "iframe"}:
            frame_id: str = attr_map.get("id", "")
            src: str = attr_map.get("src", "")
            if frame_id == "mainFrame" and src and not self.naver_frame_src:
                self.naver_frame_src = src

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)

    @property
    def page_title(self) -> str:
        """결합 및 언이스케이프된 <title> 문자열을 반환합니다."""
        raw: str = "".join(self.title_parts)
        return re.sub(r"\s+", " ", html.unescape(raw)).strip()


def _clean_text(value: str) -> str:
    """공백을 정리하고 한글 NFC 정규화를 적용합니다."""
    collapsed: str = re.sub(r"\s+", " ", value or "").strip()
    return unicodedata.normalize("NFC", collapsed)


def _guess_category_from_title(title: str) -> str:
    """제목 문자열에 포함된 키워드를 바탕으로 CC 유형을 추천합니다."""
    lowered: str = title.lower()
    for category_code, keywords in CATEGORY_KEYWORD_RULES:
        for kw in keywords:
            if kw.isascii():
                if re.search(rf"\b{re.escape(kw)}\b", lowered):
                    return category_code
            elif kw in lowered:
                return category_code
    return ""


def _refine_title_and_creator(
    raw_title: str,
    raw_author: str,
    site_name: str,
    final_url: str,
) -> tuple[str, str]:
    """플랫폼별 제목 패턴(Patreon, CurseForge, Tumblr, 네이버, 티스토리)에서 이름과 제작자를 정제합니다."""
    title: str = _clean_text(raw_title)
    creator: str = _clean_text(raw_author)
    cleaned_site: str = _clean_text(site_name)
    parsed: ParseResult = urlparse(final_url)
    hostname: str = (parsed.hostname or "").lower()

    # 1. Patreon: "Cozy Wave Hair | SimCreator on Patreon" 또는 "Cozy Wave Hair | SimCreator"
    if hostname == "patreon.com" or hostname.endswith(".patreon.com"):
        patreon_match = re.match(
            r"^(?P<item>.+?)\s*\|\s*(?P<creator>.+?)(?:\s+on\s+Patreon)?$",
            title,
            flags=re.IGNORECASE,
        )
        if patreon_match:
            candidate_item: str = patreon_match.group("item").strip()
            candidate_creator: str = patreon_match.group("creator").strip()
            if candidate_creator.lower() != "patreon":
                title = candidate_item
                if not creator:
                    creator = candidate_creator
        title = re.sub(r"\s*\|\s*Patreon$", "", title, flags=re.IGNORECASE).strip()

    # 2. CurseForge: "Cozy Wave Hair - The Sims 4 Mods - CurseForge"
    elif hostname == "curseforge.com" or hostname.endswith(".curseforge.com"):
        title = re.sub(
            r"\s*-\s*The Sims 4(?:\s+Mods|\s+Custom Content)?\s*-\s*CurseForge$",
            "",
            title,
            flags=re.IGNORECASE,
        ).strip()
        title = re.sub(
            r"\s*-\s*CurseForge$", "", title, flags=re.IGNORECASE
        ).strip()

    # 3. 네이버 블로그: "제목 : 네이버 블로그" 및 URL 경로 /<blog_id>/<post_no>
    elif hostname == "blog.naver.com" or hostname.endswith(".blog.naver.com"):
        title = re.sub(r"\s*:\s*네이버\s*블로그$", "", title).strip()
        if not creator:
            path_parts: list[str] = [p for p in parsed.path.split("/") if p]
            if path_parts and path_parts[0].lower() not in {"postview.naver", "postlist.naver"}:
                creator = path_parts[0]

    # 4. 티스토리: "<blog>.tistory.com"
    elif hostname.endswith(".tistory.com"):
        sub_name: str = hostname[: -len(".tistory.com")]
        if not creator and cleaned_site and cleaned_site.lower() not in GENERIC_SITE_NAMES:
            creator = cleaned_site
        if not creator and sub_name and sub_name != "www":
            creator = sub_name

    # 5. 텀블러: "<creator>.tumblr.com" 또는 "www.tumblr.com/<creator>/..."
    elif hostname == "tumblr.com" or hostname.endswith(".tumblr.com"):
        if hostname.endswith(".tumblr.com"):
            sub_name = hostname[: -len(".tumblr.com")]
            if not creator and sub_name and sub_name not in {"www", "at", "assets"}:
                creator = sub_name
        else:
            path_parts = [p for p in parsed.path.split("/") if p]
            if not creator and path_parts and path_parts[0] not in {"blog", "tagged", "search"}:
                creator = path_parts[0]

    # 공통 폴백: og:site_name이 일반 플랫폼명이 아니면 개인 블로그/제작자명으로 활용
    if not creator and cleaned_site and cleaned_site.lower() not in GENERIC_SITE_NAMES:
        creator = cleaned_site

    if creator.startswith("@"):
        creator = creator[1:].strip()

    return title, creator


class MetadataCollector:
    """공개 배포글 URL에서 오픈 그래프(Open Graph) 제목·제작자 메타데이터를 추출하는 수집기.

    Attributes:
        validator: URL 및 DNS 보안 정책 검증기.
        timeout_seconds: HTTP 요청 타임아웃(초).
        verify_dns: DNS 사설망 IP 검증 활성화 여부.
    """

    def __init__(
        self,
        validator: SecurityValidator,
        timeout_seconds: int = COLLECTOR_TIMEOUT_SECONDS,
        verify_dns: bool = True,
    ) -> None:
        """메타데이터 수집기를 초기화합니다.

        Args:
            validator: SecurityValidator 인스턴스.
            timeout_seconds: 웹페이지 조회 타임아웃(초).
            verify_dns: DNS 사설망 IP 차단 활성화 여부.
        """
        self.validator: SecurityValidator = validator
        self.timeout_seconds: int = timeout_seconds
        self.verify_dns: bool = verify_dns

    def _fetch_html_head(
        self,
        url: str,
        session: requests.Session,
    ) -> tuple[str, str]:
        """리다이렉트 전 구간과 DNS IP를 검증하며 최대 256KB의 HTML 텍스트를 가져옵니다."""
        current_url: str = self.validator.validate_source_url(url)
        for _ in range(MAX_REDIRECT_HOPS + 1):
            parsed: ParseResult = urlparse(current_url)
            hostname: str = (parsed.hostname or "").strip().lower().rstrip(".")
            if self.verify_dns:
                self.validator.validate_dns_resolution(hostname)

            response: requests.Response = session.get(
                current_url,
                stream=True,
                timeout=self.timeout_seconds,
                allow_redirects=False,
            )
            try:
                if self.verify_dns:
                    _verify_connected_peer_ip(response)

                if response.status_code in REDIRECT_STATUS_CODES:
                    location: str | None = response.headers.get("Location")
                    if not location:
                        raise UrlSecurityError(
                            "배포글 리다이렉트 응답에 이동할 주소가 없습니다."
                        )
                    next_url: str = urljoin(current_url, location.strip())
                    current_url = self.validator.validate_source_url(next_url)
                    continue

                response.raise_for_status()
                content_type: str = response.headers.get("Content-Type", "").lower()
                if content_type and not any(
                    token in content_type
                    for token in ("text/html", "application/xhtml+xml", "text/plain")
                ):
                    raise ValueError(
                        "배포글 URL이 웹페이지(HTML)가 아닌 파일 다운로드 링크를 가리키고 있습니다."
                    )

                chunks: list[bytes] = []
                read_bytes: int = 0
                for chunk in response.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    remaining: int = MAX_HTML_BYTES - read_bytes
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    read_bytes += min(len(chunk), remaining)
                    if hostname != "blog.naver.com" and b"</head>" in chunk.lower():
                        break
                    if hostname == "blog.naver.com" and b"mainframe" in chunk.lower():
                        break

                raw_bytes: bytes = b"".join(chunks)
                encoding: str = response.encoding or "utf-8"
                try:
                    html_text: str = raw_bytes.decode(encoding, errors="replace")
                except LookupError:
                    html_text = raw_bytes.decode("utf-8", errors="replace")
                return html_text, current_url
            finally:
                response.close()

        raise UrlSecurityError(
            f"배포글 리다이렉트 허용 횟수({MAX_REDIRECT_HOPS}회)를 초과했습니다."
        )

    def extract_from_url(
        self,
        source_url: str,
        session: requests.Session | None = None,
    ) -> ExtractedMetadata:
        """공개 배포글 URL에서 CC 이름, 제작자 이름, 추천 유형을 추출합니다.

        Args:
            source_url: 메타데이터를 추출할 공식 배포글 URL.
            session: 테스트용 주입 requests.Session (생략 시 독립 세션 생성).

        Returns:
            추출된 제목, 제작자, 추천 유형을 담은 ExtractedMetadata 객체.

        Raises:
            UrlSecurityError: HTTPS 위반, 영구 차단 사이트 또는 사설망 IP가 탐지된 경우.
            ValueError: 웹페이지가 아니거나 추출 가능한 제목 정보가 없는 경우.
            requests.RequestException: 네트워크 조회 실패 시.
        """
        own_session: bool = session is None
        active_session: requests.Session = (
            session if session is not None else requests.Session()
        )
        if own_session:
            active_session.headers.update(
                {
                    "User-Agent": DEFAULT_USER_AGENT,
                    "Accept-Language": "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7",
                }
            )

        try:
            html_text, resolved_url = self._fetch_html_head(
                source_url, active_session
            )
            parser = _HeadMetaParser()
            parser.feed(html_text)

            # 네이버 블로그 외부 프레임 구조인 경우 실제 본문 프레임(/PostView.naver) 재조회
            parsed_resolved: ParseResult = urlparse(resolved_url)
            if (
                parser.naver_frame_src
                and (parsed_resolved.hostname or "").lower() == "blog.naver.com"
            ):
                inner_url: str = urljoin(resolved_url, parser.naver_frame_src)
                inner_html, _ = self._fetch_html_head(inner_url, active_session)
                inner_parser = _HeadMetaParser()
                inner_parser.feed(inner_html)
                parser = inner_parser

            raw_title: str = (
                parser.meta.get("og:title")
                or parser.meta.get("twitter:title")
                or parser.page_title
            )
            raw_author: str = (
                parser.meta.get("naverblog:nickname")
                or parser.meta.get("author")
                or parser.meta.get("article:author")
                or parser.meta.get("og:article:author")
                or parser.meta.get("twitter:creator")
                or ""
            )
            site_name: str = parser.meta.get("og:site_name", "")

            refined_title, refined_creator = _refine_title_and_creator(
                raw_title=raw_title,
                raw_author=raw_author,
                site_name=site_name,
                final_url=resolved_url,
            )
            suggested_category: str = (
                _guess_category_from_title(refined_title) if refined_title else ""
            )

            return ExtractedMetadata(
                name=refined_title,
                creator_name=refined_creator,
                suggested_category=suggested_category,
                resolved_url=resolved_url,
            )
        finally:
            if own_session:
                active_session.close()
