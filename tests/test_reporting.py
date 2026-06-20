"""Reporter tests: JSON round-trip and SARIF 2.1.0 validity."""

from __future__ import annotations

import json

from ghostmap.models import Finding, Severity
from ghostmap.reporting import render_json, render_sarif
from ghostmap.scanner import ScanResult


def _result() -> ScanResult:
    findings = [
        Finding(
            type="SQL Injection (error-based)",
            check="sqli",
            url="http://a.com/product",
            parameter="id",
            method="GET",
            payload="'",
            evidence="SQLite error signature",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            remediation="Use parameterized queries.",
        ),
        Finding(
            type="Reflected Cross-Site Scripting",
            check="xss",
            url="http://a.com/search",
            parameter="q",
            method="GET",
            payload="<script>x</script>",
            evidence="Unescaped reflection",
            severity=Severity.HIGH,
            cwe="CWE-79",
            remediation="Output-encode user input.",
        ),
    ]
    return ScanResult(target="http://a.com/", points_tested=2, findings=findings)


def test_json_round_trip():
    document = json.loads(render_json(_result()))
    assert document["tool"] == "ghostmap"
    assert document["summary"]["findings"] == 2
    assert {f["cwe"] for f in document["findings"]} == {"CWE-79", "CWE-89"}
    assert document["findings"][0]["severity"] in {"Critical", "High"}


def test_sarif_structure_is_valid():
    document = json.loads(render_sarif(_result()))
    assert document["version"] == "2.1.0"
    assert document["$schema"].endswith("sarif-2.1.0.json")
    runs = document["runs"]
    assert len(runs) == 1

    driver = runs[0]["tool"]["driver"]
    assert driver["name"] == "ghostmap"
    rule_ids = {r["id"] for r in driver["rules"]}

    results = runs[0]["results"]
    assert len(results) == 2
    for r in results:
        assert r["ruleId"] in rule_ids
        assert r["level"] in {"error", "warning", "note"}
        assert r["message"]["text"]
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_sarif_levels_map_severity():
    document = json.loads(render_sarif(_result()))
    levels = {r["properties"]["severity"]: r["level"] for r in document["runs"][0]["results"]}
    assert levels["Critical"] == "error"
    assert levels["High"] == "error"
