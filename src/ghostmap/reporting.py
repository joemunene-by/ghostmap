"""Reporters: rich console table, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json

from rich.console import Console
from rich.table import Table

from . import __version__
from .models import Finding, Severity
from .scanner import ScanResult

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_console(result: ScanResult, console: Console | None = None) -> None:
    """Render a severity-sorted findings table to the console."""
    console = console or Console()
    console.print(
        f"[bold]ghostmap[/bold] scan of [cyan]{result.target}[/cyan]: "
        f"{len(result.pages)} pages crawled, {result.points_tested} injection points tested."
    )

    if not result.findings:
        console.print("[green]No vulnerabilities detected.[/green]")
        return

    table = Table(title="Findings", show_lines=True, header_style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Type")
    table.add_column("Param", no_wrap=True)
    table.add_column("Method", no_wrap=True)
    table.add_column("CWE", no_wrap=True)
    table.add_column("URL")

    for f in result.findings:
        style = _SEVERITY_STYLE.get(f.severity, "")
        table.add_row(
            f"[{style}]{f.severity.label}[/{style}]",
            f.type,
            f.parameter,
            f.method,
            f.cwe,
            f.url,
        )
    console.print(table)


def render_json(result: ScanResult) -> str:
    """Serialize a scan result to a JSON document."""
    document = {
        "tool": "ghostmap",
        "version": __version__,
        "target": result.target,
        "summary": {
            "pages_crawled": len(result.pages),
            "points_tested": result.points_tested,
            "findings": len(result.findings),
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(document, indent=2)


def _rule_for(finding: Finding) -> str:
    return f"ghostmap/{finding.check or 'finding'}/{finding.cwe}"


def render_sarif(result: ScanResult) -> str:
    """Serialize a scan result to a valid SARIF 2.1.0 document."""
    rules: dict[str, dict] = {}
    sarif_results = []

    for f in result.findings:
        rule_id = _rule_for(f)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.type.replace(" ", ""),
                "shortDescription": {"text": f.type},
                "fullDescription": {"text": f.remediation},
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.split('-')[-1]}.html",
                "properties": {"cwe": f.cwe},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "warning")},
            }
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {
                    "text": (
                        f"{f.type} in parameter '{f.parameter}' ({f.method}). "
                        f"Evidence: {f.evidence}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.url},
                        },
                        "logicalLocations": [
                            {"name": f.parameter, "kind": "parameter"}
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity.label,
                    "cwe": f.cwe,
                    "payload": f.payload,
                },
            }
        )

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ghostmap",
                        "version": __version__,
                        "informationUri": "https://github.com/joemunene-by/ghostmap",
                        "rules": list(rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def render(result: ScanResult, fmt: str, console: Console | None = None) -> str | None:
    """Dispatch to the requested output format. Console returns None."""
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    render_console(result, console=console)
    return None
