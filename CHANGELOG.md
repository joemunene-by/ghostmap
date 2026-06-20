# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog, and the project adheres to Semantic Versioning.

## [0.1.0] - 2026-06-20

### Added
- Initial release of ghostmap, an authorized web application vulnerability
  scanner for XSS and SQL injection.
- Async, auth-aware crawler (httpx plus BeautifulSoup) with link and form
  discovery, same-domain scope enforcement, robots.txt support, URL
  deduplication, depth and page caps, and polite rate limiting.
- Injection engine with an Injector base class and two detectors:
  - Reflected XSS detection (CWE-79) using uniquely-marked, context-aware
    reflection checks that suppress HTML-escaped false positives.
  - SQL injection detection (CWE-89): error-based via database error
    signatures and boolean-based differential detection, plus an optional
    time-based probe behind a flag.
- Output formats: rich console table (severity-sorted), JSON, and valid
  SARIF 2.1.0 for code-scanning ingestion.
- Typer CLI with `scan`, `crawl`, and `version` subcommands, and flags for
  format, depth, max-pages, scope, auth (cookie/header/basic), rate limiting,
  check selection, fail-on severity gating, robots handling, and output.
- Conservative, non-destructive default payload set and prominent
  authorized-use warnings.
- Deterministic, offline test suite driving an in-process deliberately
  vulnerable ASGI app.
