"""Auth-aware async crawler that discovers links and forms within scope."""

from __future__ import annotations

import logging
from collections import deque
from urllib import robotparser
from urllib.parse import urldefrag, urljoin, urlparse

from bs4 import BeautifulSoup

from .http_client import HttpClient
from .models import Form, FormField, Page

logger = logging.getLogger("ghostmap.crawler")

# Schemes and link prefixes we never follow.
_SKIP_PREFIXES = ("mailto:", "tel:", "javascript:", "data:", "#")


def same_domain(a: str, b: str) -> bool:
    """Return True if two URLs share the same host (port-insensitive)."""
    ha = urlparse(a).hostname or ""
    hb = urlparse(b).hostname or ""
    return ha.lower() == hb.lower()


def normalize_url(url: str) -> str:
    """Strip fragments so #anchors do not produce duplicate pages."""
    clean, _frag = urldefrag(url)
    return clean


def parse_forms(base_url: str, html: str) -> list[Form]:
    """Extract forms (action, method, fields) from an HTML document."""
    soup = BeautifulSoup(html, "html.parser")
    forms: list[Form] = []
    for form_el in soup.find_all("form"):
        action = form_el.get("action") or base_url
        action = urljoin(base_url, action)
        method = (form_el.get("method") or "GET").upper()

        fields: list[FormField] = []
        for inp in form_el.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            ftype = inp.get("type", "text") if inp.name == "input" else inp.name
            value = inp.get("value", "")
            fields.append(FormField(name=name, field_type=ftype, value=value))
        forms.append(Form(action=action, method=method, fields=fields))
    return forms


def parse_links(base_url: str, html: str) -> list[str]:
    """Extract followable, normalized absolute links from an HTML document."""
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.lower().startswith(_SKIP_PREFIXES):
            continue
        absolute = normalize_url(urljoin(base_url, href))
        if urlparse(absolute).scheme in ("http", "https"):
            links.append(absolute)
    return links


class Crawler:
    """Breadth-first crawler with scope, depth, page caps, and robots.txt."""

    def __init__(
        self,
        client: HttpClient,
        *,
        max_depth: int = 2,
        max_pages: int = 100,
        same_domain_only: bool = True,
        respect_robots: bool = True,
    ):
        self.client = client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.same_domain_only = same_domain_only
        self.respect_robots = respect_robots
        self._robots: dict[str, robotparser.RobotFileParser | None] = {}

    async def _load_robots(self, url: str) -> robotparser.RobotFileParser | None:
        if not self.respect_robots:
            return None
        parsed = urlparse(url)
        key = f"{parsed.scheme}://{parsed.netloc}"
        if key in self._robots:
            return self._robots[key]

        rp = robotparser.RobotFileParser()
        robots_url = urljoin(key, "/robots.txt")
        resp = await self.client.get(robots_url)
        if resp is not None and resp.status_code == 200:
            rp.parse(resp.text.splitlines())
        else:
            # No robots.txt means everything is allowed.
            rp.parse([])
        self._robots[key] = rp
        return rp

    async def _allowed(self, url: str) -> bool:
        rp = await self._load_robots(url)
        if rp is None:
            return True
        return rp.can_fetch(self.client.config.user_agent, url)

    def _in_scope(self, start: str, url: str) -> bool:
        if not self.same_domain_only:
            return True
        return same_domain(start, url)

    async def crawl(self, start_url: str) -> list[Page]:
        """Crawl from start_url, returning the discovered pages."""
        start_url = normalize_url(start_url)
        seen: set[str] = {start_url}
        pages: list[Page] = []
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])

        while queue and len(pages) < self.max_pages:
            url, depth = queue.popleft()

            if self.respect_robots and not await self._allowed(url):
                logger.info("robots.txt disallows %s; skipping", url)
                continue

            resp = await self.client.get(url)
            if resp is None:
                continue

            content_type = resp.headers.get("content-type", "")
            html = resp.text if "html" in content_type or not content_type else ""

            links = parse_links(url, html) if html else []
            forms = parse_forms(url, html) if html else []
            pages.append(
                Page(
                    url=url,
                    status_code=resp.status_code,
                    links=links,
                    forms=forms,
                    depth=depth,
                )
            )

            if depth >= self.max_depth:
                continue

            for link in links:
                if link in seen:
                    continue
                if not self._in_scope(start_url, link):
                    continue
                seen.add(link)
                queue.append((link, depth + 1))

        return pages
