<p align="center">
  <img src="assets/logo.svg" width="120" height="120" alt="ghostmap logo">
</p>

<h1 align="center">ghostmap</h1>

<!-- ghostsuite-badges -->
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+"></a>
  <a href="https://github.com/joemunene-by/ghostsuite"><img src="https://img.shields.io/badge/part%20of-GhostSuite-6f42c1" alt="Part of GhostSuite"></a>
</p>
<!-- /ghostsuite-badges -->

ghostmap is an authorized web application vulnerability scanner. It crawls a
target web app (auth-aware), probes discovered injection points for reflected
cross-site scripting (XSS) and SQL injection (SQLi), and reports
severity-ranked findings as a console table, JSON, or SARIF 2.1.0.

## Authorized use only (read this first)

ghostmap sends crafted requests that exercise injection vulnerabilities. Run it
only against systems you own or have explicit, written permission to test.
Unauthorized scanning of computer systems is illegal in most jurisdictions and
may carry civil and criminal penalties. You are solely responsible for how you
use this tool. The authors accept no liability for misuse. By default, ghostmap
restricts crawling to the target domain, respects robots.txt, and uses a
conservative, non-destructive payload set.

## Features

- Async, auth-aware crawler that discovers links and forms, enforces
  same-domain scope by default, respects robots.txt, deduplicates URLs, and
  caps work by depth and page count with polite rate limiting.
- Two detectors built on a small `Injector` base class:
  - Reflected XSS (CWE-79): injects uniquely-marked payloads and confirms the
    marker is reflected in an unescaped, executable context, suppressing
    HTML-escaped false positives.
  - SQL injection (CWE-89): error-based detection via database error
    signatures, and boolean-based blind detection via a true-vs-false response
    differential. An optional time-based probe sits behind a flag.
- Output as a rich console table (severity-sorted), JSON, or valid SARIF 2.1.0.
- Severity gating via `--fail-on` for CI pipelines (non-zero exit at or above a
  chosen severity).

## Installation

Requires Python 3.11 or newer.

```
git clone https://github.com/joemunene-by/ghostmap.git
cd ghostmap
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

This installs the `ghostmap` command.

## Quickstart

The repository ships a deliberately vulnerable app used by the test suite. You
can stand up an equivalent local target and scan it without touching any
external system. A minimal vulnerable server (XSS, error-based SQLi,
boolean-based SQLi) can be served on localhost, then:

```
ghostmap scan http://127.0.0.1:8731/ --ignore-robots
```

Sample console output against such a local target:

```
ghostmap scan of http://127.0.0.1:8731/: 5 pages crawled, 4 injection points tested.
                                    Findings
  Severity   Type                            Param   Method   CWE      URL
  Critical   SQL Injection (error-based)     id      GET      CWE-89   .../product
  High       Reflected Cross-Site Scripting  q       GET      CWE-79   .../search
  High       SQL Injection (boolean-based)   id      GET      CWE-89   .../item
```

JSON and SARIF:

```
ghostmap scan http://127.0.0.1:8731/ --ignore-robots --format json --output report.json
ghostmap scan http://127.0.0.1:8731/ --ignore-robots --format sarif --output report.sarif
```

Discovery only (no probing):

```
ghostmap crawl http://127.0.0.1:8731/ --ignore-robots
```

## CLI

```
ghostmap scan <url> [options]
ghostmap crawl <url> [options]
ghostmap version
```

Common options:

- `--format {console,json,sarif}`: output format (default console).
- `--depth N`: maximum crawl depth (default 2).
- `--max-pages N`: maximum pages to crawl (default 100).
- `--scope` / `--no-scope`: restrict crawling to the same domain (default on).
- `--checks {xss,sqli,all}`: which detectors to run (default all).
- `--cookie name=value`, `--header Name:Value`, `--auth user:password`:
  authenticated scanning (repeatable for cookies and headers).
- `--delay SECONDS`, `--concurrency N`: rate limiting and parallelism.
- `--fail-on {info,low,medium,high,critical}`: exit non-zero if a finding at or
  above this severity exists.
- `--ignore-robots`: ignore robots.txt (use only when authorized).
- `--time-based`: enable time-based SQLi probes (slower).
- `--output PATH`: write the report to a file.
- `--insecure`: disable TLS verification.
- `--verbose`: verbose logging.

## Crawler and checks

The crawler performs a breadth-first walk from the start URL. It parses anchors
and forms, normalizes URLs (dropping fragments), keeps within the target domain
unless `--no-scope` is given, and honors robots.txt unless `--ignore-robots` is
set. Each discovered query parameter and form field becomes an injection point.

For every injection point, the selected detectors send probe requests:

- The XSS detector injects payloads carrying a per-point unique token and flags
  the point only when the active, unescaped payload context is reflected
  verbatim. A reflection that is HTML-encoded is treated as safe.
- The SQLi detector first looks for known database error signatures (MySQL,
  PostgreSQL, SQLite, MSSQL, Oracle). If none appear, it compares responses for
  a tautology versus a contradiction and flags a stable boolean differential.

Every finding records the type, URL, parameter, method, payload, evidence,
severity, CWE id, and a remediation note.

## SARIF and code scanning

`--format sarif` emits a SARIF 2.1.0 document. This can be uploaded to GitHub
code scanning (for example via the `github/codeql-action/upload-sarif` action)
or consumed by any SARIF-aware viewer, so findings surface alongside other
static and dynamic analysis results.

## Safety notes

- Same-domain scope is enabled by default; off-domain links are not crawled.
- robots.txt is respected by default.
- The default payload set is read-only and non-destructive; it never attempts
  to modify, drop, or delete data.
- ghostmap only ever scans the target you provide on the command line.

## Limitations and false positives

ghostmap focuses on reflected XSS and on error-based and boolean-based SQLi. It
does not cover stored or DOM-based XSS, second-order injection, authentication
or authorization flaws, CSRF, SSRF, or business-logic issues. Boolean-based
detection relies on response differentials and can occasionally misfire on
highly dynamic pages, so treat findings as leads to verify manually rather than
proof. Always confirm results before reporting.

## Roadmap

- Stored and DOM-based XSS detection.
- Additional injection classes (command injection, path traversal, SSTI).
- Authenticated login-sequence recording and session refresh.
- Configurable payload profiles and an allowlist/denylist for paths.
- HTML report output and richer evidence capture.

## License

MIT. See [LICENSE](LICENSE).

---

<sub>Part of <a href="https://github.com/joemunene-by/ghostsuite">ghostsuite</a>: eleven open-source security tools, one ghost.</sub>
