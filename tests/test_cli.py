"""CLI tests: end-to-end invocation, formats, and fail-on exit codes."""

from __future__ import annotations

import json

import httpx
from typer.testing import CliRunner

from ghostmap import cli
from ghostmap.http_client import ClientConfig, HttpClient

from .conftest import BASE_URL
from .vulnerable_app import create_app

runner = CliRunner()


def _patch_offline(monkeypatch):
    """Force the CLI's HttpClient to use the in-process WSGI transport."""
    transport = httpx.ASGITransport(app=create_app())

    def fake_build_client(**kwargs):
        return HttpClient(ClientConfig(concurrency=4), transport=transport)

    monkeypatch.setattr(cli, "_build_client", fake_build_client)


def test_version_command():
    result = runner.invoke(cli.app, ["version"])
    assert result.exit_code == 0
    assert "ghostmap" in result.stdout


def test_scan_json_output(monkeypatch):
    _patch_offline(monkeypatch)
    result = runner.invoke(
        cli.app, ["scan", f"{BASE_URL}/", "--format", "json", "--ignore-robots"]
    )
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["tool"] == "ghostmap"
    assert document["summary"]["findings"] >= 1


def test_scan_sarif_output(monkeypatch):
    _patch_offline(monkeypatch)
    result = runner.invoke(
        cli.app, ["scan", f"{BASE_URL}/", "--format", "sarif", "--ignore-robots"]
    )
    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["version"] == "2.1.0"


def test_fail_on_triggers_nonzero_exit(monkeypatch):
    _patch_offline(monkeypatch)
    result = runner.invoke(
        cli.app,
        ["scan", f"{BASE_URL}/", "--format", "json", "--ignore-robots", "--fail-on", "high"],
    )
    assert result.exit_code == 2


def test_fail_on_below_threshold_exits_zero(monkeypatch):
    _patch_offline(monkeypatch)
    # No SQLi/XSS checks run on a benign-only scope would still find issues,
    # so set fail-on above the worst finding (critical) to confirm zero exit.
    result = runner.invoke(
        cli.app,
        [
            "scan",
            f"{BASE_URL}/safe?q=hi",
            "--format",
            "json",
            "--ignore-robots",
            "--fail-on",
            "critical",
            "--checks",
            "xss",
        ],
    )
    assert result.exit_code == 0


def test_crawl_command(monkeypatch):
    _patch_offline(monkeypatch)
    result = runner.invoke(cli.app, ["crawl", f"{BASE_URL}/", "--ignore-robots"])
    assert result.exit_code == 0
    assert "Discovered pages" in result.stdout
