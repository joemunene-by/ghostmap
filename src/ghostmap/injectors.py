"""Injection engine: base injector plus XSS and SQLi detectors.

Each detector receives an InjectionPoint and a request callback, sends probe
requests, and yields Findings. Detectors are context-aware enough to limit
false positives: XSS confirms unescaped reflection, and SQLi requires either
a database error signature or a stable boolean differential.
"""

from __future__ import annotations

import html as html_lib
import logging
import uuid
from collections.abc import Awaitable, Callable

from . import payloads
from .models import Finding, InjectionPoint, Severity

logger = logging.getLogger("ghostmap.injectors")

# A request sender: (method, url, params, data) -> body text (or None on error).
RequestFn = Callable[[str, str, dict, dict], Awaitable[str | None]]


def _split_params(point: InjectionPoint) -> tuple[dict, dict]:
    """Return (query_params, body_data) baselines for a point's request."""
    if point.location == "body":
        return {}, dict(point.base_params)
    return dict(point.base_params), {}


def _apply(point: InjectionPoint, value: str) -> tuple[dict, dict]:
    """Build request params/data with the target parameter set to value."""
    params, data = _split_params(point)
    if point.location == "body":
        data[point.parameter] = value
    else:
        params[point.parameter] = value
    return params, data


class Injector:
    """Base class for injection detectors.

    Subclasses implement ``probe`` to return a list of Findings for a single
    injection point. The base class exposes the request callback and a name.
    """

    name: str = "injector"

    def __init__(self, send: RequestFn):
        self._send = send

    async def request(self, point: InjectionPoint, value: str) -> str | None:
        params, data = _apply(point, value)
        return await self._send(point.method, point.url, params, data)

    async def probe(self, point: InjectionPoint) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError


class XssInjector(Injector):
    """Reflected XSS detection via uniquely-marked, context-aware reflection."""

    name = "xss"

    @staticmethod
    def _reflected_unescaped(token: str, body: str) -> str | None:
        """Return matched evidence if the token appears unescaped, else None.

        We require the raw token to be present AND that the HTML-encoded form
        is not the only occurrence. If every occurrence of the token is part of
        an HTML-encoded sequence (for example inside ``&lt;script&gt;``), the
        reflection is considered safely escaped and is not flagged.
        """
        if token not in body:
            return None

        # Require the active, angle-bracket payload context to appear verbatim.
        # If only its HTML-encoded form is present, the reflection is escaped.
        for marker in (f"<script>{token}</script>", f"onload={token}", f"onerror={token}"):
            encoded = html_lib.escape(marker, quote=True)
            if marker != encoded and marker in body:
                return marker
        return None

    async def probe(self, point: InjectionPoint) -> list[Finding]:
        findings: list[Finding] = []
        token = f"{payloads.XSS_MARKER}{uuid.uuid4().hex[:10]}"
        for payload in payloads.xss_payloads(token):
            body = await self.request(point, payload)
            if body is None:
                continue
            evidence = self._reflected_unescaped(token, body)
            if evidence is not None:
                findings.append(
                    Finding(
                        type="Reflected Cross-Site Scripting",
                        check=self.name,
                        url=point.url,
                        parameter=point.parameter,
                        method=point.method,
                        payload=payload,
                        evidence=f"Unescaped reflection of payload: {evidence}",
                        severity=Severity.HIGH,
                        cwe="CWE-79",
                        remediation=(
                            "Contextually output-encode user input and apply a strict "
                            "Content-Security-Policy. Prefer framework auto-escaping."
                        ),
                    )
                )
                break  # One confirmed reflection per point is enough.
        return findings


class SqliInjector(Injector):
    """SQL injection detection: error-based and boolean-based differential."""

    name = "sqli"

    def __init__(self, send: RequestFn, *, time_based: bool = False):
        super().__init__(send)
        self.time_based = time_based

    async def _error_based(self, point: InjectionPoint) -> Finding | None:
        for payload in payloads.SQLI_ERROR_PAYLOADS:
            body = await self.request(point, payload)
            if body is None:
                continue
            match = payloads.match_sql_error(body)
            if match is not None:
                engine, evidence = match
                return Finding(
                    type="SQL Injection (error-based)",
                    check=self.name,
                    url=point.url,
                    parameter=point.parameter,
                    method=point.method,
                    payload=payload,
                    evidence=f"{engine} error signature: {evidence}",
                    severity=Severity.CRITICAL,
                    cwe="CWE-89",
                    remediation=(
                        "Use parameterized queries or prepared statements, validate input, "
                        "and apply least-privilege database accounts."
                    ),
                )
        return None

    async def _boolean_based(self, point: InjectionPoint) -> Finding | None:
        base_value = point.base_params.get(point.parameter, "1")
        for true_suffix, false_suffix in payloads.SQLI_BOOLEAN_PAIRS:
            true_body = await self.request(point, f"{base_value}{true_suffix}")
            false_body = await self.request(point, f"{base_value}{false_suffix}")
            if true_body is None or false_body is None:
                continue
            # A real injection makes the TRUE condition behave like the baseline
            # while the FALSE condition diverges. Require a clear differential.
            if true_body != false_body and len(true_body) > len(false_body):
                return Finding(
                    type="SQL Injection (boolean-based blind)",
                    check=self.name,
                    url=point.url,
                    parameter=point.parameter,
                    method=point.method,
                    payload=f"{base_value}{true_suffix} / {base_value}{false_suffix}",
                    evidence=(
                        "Differential response between TRUE and FALSE conditions "
                        f"(true={len(true_body)} bytes, false={len(false_body)} bytes)."
                    ),
                    severity=Severity.HIGH,
                    cwe="CWE-89",
                    remediation=(
                        "Use parameterized queries or prepared statements, validate input, "
                        "and apply least-privilege database accounts."
                    ),
                )
        return None

    async def probe(self, point: InjectionPoint) -> list[Finding]:
        findings: list[Finding] = []
        error = await self._error_based(point)
        if error is not None:
            findings.append(error)
            return findings  # Error-based is the strongest signal; stop here.

        boolean = await self._boolean_based(point)
        if boolean is not None:
            findings.append(boolean)
        return findings
