"""Detector tests: XSS reflection, false-positive guard, SQLi error/boolean."""

from __future__ import annotations

import asyncio

from ghostmap.injectors import SqliInjector, XssInjector
from ghostmap.models import InjectionPoint

from .conftest import BASE_URL


def _sender(http_client):
    async def send(method, url, params, data):
        resp = await http_client.request(method, url, params=params, data=data or None)
        return resp.text if resp is not None else None

    return send


def test_xss_flags_reflected_param(http_client):
    point = InjectionPoint(
        url=f"{BASE_URL}/search",
        method="GET",
        parameter="q",
        base_params={"q": "hello"},
        location="query",
    )
    injector = XssInjector(_sender(http_client))
    findings = asyncio.run(injector.probe(point))
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-79"
    assert findings[0].parameter == "q"


def test_xss_does_not_flag_escaped_param(http_client):
    point = InjectionPoint(
        url=f"{BASE_URL}/safe",
        method="GET",
        parameter="q",
        base_params={"q": "hi"},
        location="query",
    )
    injector = XssInjector(_sender(http_client))
    findings = asyncio.run(injector.probe(point))
    assert findings == []


def test_sqli_error_based_detection(http_client):
    point = InjectionPoint(
        url=f"{BASE_URL}/product",
        method="GET",
        parameter="id",
        base_params={"id": "1"},
        location="query",
    )
    injector = SqliInjector(_sender(http_client))
    findings = asyncio.run(injector.probe(point))
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-89"
    assert "error-based" in findings[0].type


def test_sqli_boolean_based_detection(http_client):
    point = InjectionPoint(
        url=f"{BASE_URL}/item",
        method="GET",
        parameter="id",
        base_params={"id": "1"},
        location="query",
    )
    injector = SqliInjector(_sender(http_client))
    findings = asyncio.run(injector.probe(point))
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-89"
    assert "boolean" in findings[0].type


def test_sqli_safe_param_not_flagged(http_client):
    # /search reflects but emits no SQL error and no boolean differential.
    point = InjectionPoint(
        url=f"{BASE_URL}/search",
        method="GET",
        parameter="q",
        base_params={"q": "hello"},
        location="query",
    )
    injector = SqliInjector(_sender(http_client))
    findings = asyncio.run(injector.probe(point))
    assert findings == []
