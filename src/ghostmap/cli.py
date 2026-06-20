"""ghostmap command-line interface (Typer + rich)."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .http_client import ClientConfig, HttpClient
from .models import Severity
from .reporting import render
from .scanner import ScanConfig, Scanner

app = typer.Typer(
    add_completion=False,
    help=(
        "ghostmap: authorized web application vulnerability scanner (XSS, SQLi).\n\n"
        "AUTHORIZED USE ONLY. Scan only systems you own or have explicit written "
        "permission to test. Unauthorized scanning may be illegal."
    ),
)
console = Console()
err_console = Console(stderr=True)

_AUTHORIZED_USE_NOTICE = (
    "ghostmap is for authorized security testing only. By proceeding you confirm "
    "you have explicit permission to test the target."
)


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s %(name)s: %(message)s",
    )


def _parse_kv(items: list[str], kind: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items:
        if kind == "cookie":
            if "=" not in raw:
                raise typer.BadParameter(f"cookie must be name=value, got {raw!r}")
            name, _, value = raw.partition("=")
        else:
            if ":" not in raw:
                raise typer.BadParameter(f"header must be Name:Value, got {raw!r}")
            name, _, value = raw.partition(":")
        out[name.strip()] = value.strip()
    return out


def _parse_auth(auth: str | None) -> tuple[str, str] | None:
    if not auth:
        return None
    if ":" not in auth:
        raise typer.BadParameter("auth must be user:password")
    user, _, password = auth.partition(":")
    return (user, password)


def _resolve_checks(checks: str) -> tuple[str, ...]:
    checks = checks.lower().strip()
    if checks == "all":
        return ("xss", "sqli")
    if checks in ("xss", "sqli"):
        return (checks,)
    raise typer.BadParameter("checks must be one of: xss, sqli, all")


def _build_client(
    *,
    cookies: list[str],
    headers: list[str],
    auth: str | None,
    delay: float,
    concurrency: int,
    insecure: bool,
) -> HttpClient:
    config = ClientConfig(
        headers=_parse_kv(headers, "header"),
        cookies=_parse_kv(cookies, "cookie"),
        auth=_parse_auth(auth),
        delay=delay,
        concurrency=concurrency,
        verify=not insecure,
    )
    return HttpClient(config)


def _emit(result, fmt: str, output: Path | None) -> None:
    rendered = render(result, fmt, console=console)
    if rendered is None:
        return
    if output:
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Wrote {fmt} report to {output}[/green]")
    else:
        # Plain print so machine-readable output is not decorated.
        print(rendered)


@app.command()
def scan(
    url: str = typer.Argument(..., help="Target URL to scan (you must be authorized)."),
    fmt: str = typer.Option("console", "--format", help="console, json, or sarif."),
    depth: int = typer.Option(2, "--depth", help="Maximum crawl depth."),
    max_pages: int = typer.Option(100, "--max-pages", help="Maximum pages to crawl."),
    scope: bool = typer.Option(
        True, "--scope/--no-scope", help="Restrict crawling to the same domain."
    ),
    checks: str = typer.Option("all", "--checks", help="xss, sqli, or all."),
    cookie: list[str] = typer.Option([], "--cookie", help="Cookie name=value (repeatable)."),
    header: list[str] = typer.Option([], "--header", help="Header Name:Value (repeatable)."),
    auth: str | None = typer.Option(None, "--auth", help="HTTP basic auth user:password."),
    delay: float = typer.Option(0.0, "--delay", help="Delay between requests (seconds)."),
    concurrency: int = typer.Option(5, "--concurrency", help="Max concurrent requests."),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="Exit non-zero if a finding at/above this severity exists."
    ),
    ignore_robots: bool = typer.Option(
        False, "--ignore-robots", help="Ignore robots.txt (use only when authorized)."
    ),
    time_based: bool = typer.Option(
        False, "--time-based", help="Enable time-based SQLi probes (slower)."
    ),
    output: Path | None = typer.Option(None, "--output", help="Write report to a file."),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS verification."),
    verbose: bool = typer.Option(False, "--verbose", help="Verbose logging."),
) -> None:
    """Crawl a target and probe discovered injection points for XSS and SQLi."""
    _configure_logging(verbose)
    err_console.print(f"[yellow]{_AUTHORIZED_USE_NOTICE}[/yellow]")

    resolved_checks = _resolve_checks(checks)
    fail_severity = Severity.from_name(fail_on) if fail_on else None

    scan_config = ScanConfig(
        max_depth=depth,
        max_pages=max_pages,
        same_domain_only=scope,
        respect_robots=not ignore_robots,
        checks=resolved_checks,
        time_based_sqli=time_based,
    )

    async def _run():
        client = _build_client(
            cookies=cookie,
            headers=header,
            auth=auth,
            delay=delay,
            concurrency=concurrency,
            insecure=insecure,
        )
        try:
            scanner = Scanner(client, scan_config)
            return await scanner.scan(url)
        finally:
            await client.aclose()

    result = asyncio.run(_run())
    _emit(result, fmt, output)

    if fail_severity is not None:
        worst = max((f.severity for f in result.findings), default=Severity.INFO)
        if result.findings and worst >= fail_severity:
            raise typer.Exit(code=2)


@app.command()
def crawl(
    url: str = typer.Argument(..., help="Target URL to crawl (discovery only)."),
    depth: int = typer.Option(2, "--depth", help="Maximum crawl depth."),
    max_pages: int = typer.Option(100, "--max-pages", help="Maximum pages to crawl."),
    scope: bool = typer.Option(
        True, "--scope/--no-scope", help="Restrict crawling to the same domain."
    ),
    cookie: list[str] = typer.Option([], "--cookie", help="Cookie name=value (repeatable)."),
    header: list[str] = typer.Option([], "--header", help="Header Name:Value (repeatable)."),
    auth: str | None = typer.Option(None, "--auth", help="HTTP basic auth user:password."),
    delay: float = typer.Option(0.0, "--delay", help="Delay between requests (seconds)."),
    concurrency: int = typer.Option(5, "--concurrency", help="Max concurrent requests."),
    ignore_robots: bool = typer.Option(
        False, "--ignore-robots", help="Ignore robots.txt (use only when authorized)."
    ),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS verification."),
    verbose: bool = typer.Option(False, "--verbose", help="Verbose logging."),
) -> None:
    """Crawl a target and list discovered pages and forms (no probing)."""
    _configure_logging(verbose)
    err_console.print(f"[yellow]{_AUTHORIZED_USE_NOTICE}[/yellow]")

    scan_config = ScanConfig(
        max_depth=depth,
        max_pages=max_pages,
        same_domain_only=scope,
        respect_robots=not ignore_robots,
    )

    async def _run():
        client = _build_client(
            cookies=cookie,
            headers=header,
            auth=auth,
            delay=delay,
            concurrency=concurrency,
            insecure=insecure,
        )
        try:
            scanner = Scanner(client, scan_config)
            return await scanner.crawl(url)
        finally:
            await client.aclose()

    pages = asyncio.run(_run())

    table = Table(title=f"Discovered pages for {url}", header_style="bold")
    table.add_column("Depth", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Forms", no_wrap=True)
    table.add_column("Links", no_wrap=True)
    table.add_column("URL")
    for page in pages:
        table.add_row(
            str(page.depth),
            str(page.status_code),
            str(len(page.forms)),
            str(len(page.links)),
            page.url,
        )
    console.print(table)


@app.command()
def version() -> None:
    """Print the ghostmap version."""
    console.print(f"ghostmap {__version__}")


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
