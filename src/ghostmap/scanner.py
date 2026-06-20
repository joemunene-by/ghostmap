"""Scanner orchestration: crawl, derive injection points, run detectors."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlparse, urlunparse

from .crawler import Crawler
from .http_client import HttpClient
from .injectors import SqliInjector, XssInjector
from .models import Finding, InjectionPoint, Page

logger = logging.getLogger("ghostmap.scanner")


def _strip_query(url: str) -> str:
    parts = urlparse(url)
    return urlunparse((parts.scheme, parts.netloc, parts.path, parts.params, "", parts.fragment))


def injection_points_from_url(url: str) -> list[InjectionPoint]:
    """Derive GET injection points from a URL's query parameters."""
    parts = urlparse(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if not query:
        return []
    base = _strip_query(url)
    points = []
    for name in query:
        points.append(
            InjectionPoint(
                url=base,
                method="GET",
                parameter=name,
                base_params=dict(query),
                location="query",
            )
        )
    return points


def injection_points_from_page(page: Page) -> list[InjectionPoint]:
    """Derive injection points from a page's URL query and its forms."""
    points: list[InjectionPoint] = []
    points.extend(injection_points_from_url(page.url))

    for form in page.forms:
        base_params = {f.name: (f.value or "1") for f in form.fields if f.name}
        location = "body" if form.method == "POST" else "query"
        for name in form.field_names:
            points.append(
                InjectionPoint(
                    url=form.action,
                    method=form.method,
                    parameter=name,
                    base_params=dict(base_params),
                    location=location,
                )
            )
    return points


def _dedup_points(points: list[InjectionPoint]) -> list[InjectionPoint]:
    seen: set[tuple] = set()
    unique: list[InjectionPoint] = []
    for p in points:
        key = (p.method, p.url, p.parameter, p.location)
        if key in seen:
            continue
        seen.add(key)
        unique.append(p)
    return unique


@dataclass
class ScanConfig:
    """Top-level scan configuration."""

    max_depth: int = 2
    max_pages: int = 100
    same_domain_only: bool = True
    respect_robots: bool = True
    checks: tuple[str, ...] = ("xss", "sqli")
    time_based_sqli: bool = False


@dataclass
class ScanResult:
    """Outcome of a scan: discovered pages, points probed, and findings."""

    target: str
    pages: list[Page] = field(default_factory=list)
    points_tested: int = 0
    findings: list[Finding] = field(default_factory=list)


class Scanner:
    """Drives a full scan over a single authorized target."""

    def __init__(self, client: HttpClient, config: ScanConfig):
        self.client = client
        self.config = config

    async def _send(self, method: str, url: str, params: dict, data: dict) -> str | None:
        resp = await self.client.request(method, url, params=params, data=data or None)
        return resp.text if resp is not None else None

    def _build_injectors(self):
        injectors = []
        if "xss" in self.config.checks:
            injectors.append(XssInjector(self._send))
        if "sqli" in self.config.checks:
            injectors.append(
                SqliInjector(self._send, time_based=self.config.time_based_sqli)
            )
        return injectors

    async def crawl(self, target: str) -> list[Page]:
        crawler = Crawler(
            self.client,
            max_depth=self.config.max_depth,
            max_pages=self.config.max_pages,
            same_domain_only=self.config.same_domain_only,
            respect_robots=self.config.respect_robots,
        )
        return await crawler.crawl(target)

    async def scan(self, target: str) -> ScanResult:
        result = ScanResult(target=target)
        result.pages = await self.crawl(target)

        points: list[InjectionPoint] = []
        for page in result.pages:
            points.extend(injection_points_from_page(page))
        points = _dedup_points(points)
        result.points_tested = len(points)

        injectors = self._build_injectors()
        for point in points:
            for injector in injectors:
                try:
                    result.findings.extend(await injector.probe(point))
                except Exception as exc:  # per-point isolation
                    logger.warning(
                        "probe failed (%s) %s param=%s: %s",
                        injector.name,
                        point.url,
                        point.parameter,
                        exc,
                    )

        result.findings.sort(key=lambda f: f.severity, reverse=True)
        return result
