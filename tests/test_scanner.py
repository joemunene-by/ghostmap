"""End-to-end scanner tests over the in-process vulnerable app."""

from __future__ import annotations

import asyncio

from ghostmap.scanner import (
    ScanConfig,
    Scanner,
    injection_points_from_url,
)

from .conftest import BASE_URL


def test_injection_points_from_url():
    points = injection_points_from_url("http://a.com/x?a=1&b=2")
    names = {p.parameter for p in points}
    assert names == {"a", "b"}
    assert all(p.method == "GET" for p in points)


def test_scan_finds_xss_and_sqli(http_client):
    scanner = Scanner(http_client, ScanConfig(respect_robots=False, max_depth=2))
    result = asyncio.run(scanner.scan(f"{BASE_URL}/"))

    types = {f.type for f in result.findings}
    cwes = {f.cwe for f in result.findings}

    assert any("Cross-Site Scripting" in t for t in types)
    assert "CWE-79" in cwes
    assert "CWE-89" in cwes
    assert result.points_tested > 0
    # Findings are severity-sorted descending.
    severities = [f.severity for f in result.findings]
    assert severities == sorted(severities, reverse=True)


def test_scan_checks_filter(http_client):
    scanner = Scanner(
        http_client, ScanConfig(respect_robots=False, checks=("xss",))
    )
    result = asyncio.run(scanner.scan(f"{BASE_URL}/"))
    assert all(f.cwe == "CWE-79" for f in result.findings)
    assert result.findings  # at least the reflected XSS
