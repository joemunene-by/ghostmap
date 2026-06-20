"""Conservative, non-destructive payload sets and detection signatures.

The default payload set is intentionally read-only: it never attempts to
modify, drop, or delete data. Boolean-based SQLi probes use harmless
tautologies, and XSS probes use uniquely-marked, inert reflections.
"""

from __future__ import annotations

import re

# Unique marker base used to confirm reflection without ambiguity.
XSS_MARKER = "ghm"


def xss_payloads(token: str) -> list[str]:
    """Return reflected-XSS probes carrying a per-point unique token.

    Each payload contains the token so reflection can be tied back to the
    exact injection point and is unlikely to collide with page content.
    """
    return [
        f"<script>{token}</script>",
        f'"><svg onload={token}>',
        f"'><img src=x onerror={token}>",
    ]


# Boolean-based SQLi: pairs of (true_condition, false_condition) suffixes.
# These are non-destructive tautologies/contradictions appended to a value.
SQLI_BOOLEAN_PAIRS: list[tuple[str, str]] = [
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
    (" AND 1=1", " AND 1=2"),
    ("') AND ('1'='1", "') AND ('1'='2"),
]

# Error-based SQLi: payloads that tend to break query syntax.
SQLI_ERROR_PAYLOADS: list[str] = [
    "'",
    '"',
    "')",
    "';",
    "' OR '1",
]

# Time-based SQLi (behind a flag): kept simple and clearly labelled.
SQLI_TIME_PAYLOADS: list[str] = [
    "' AND SLEEP(3)-- -",
    "'; WAITFOR DELAY '0:0:3'-- -",
]

# Database error signatures, by engine family. Used for error-based detection.
SQL_ERROR_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("MySQL", re.compile(r"SQL syntax.*?MySQL", re.IGNORECASE)),
    ("MySQL", re.compile(r"\bMySQL\b.*?error", re.IGNORECASE)),
    ("MySQL", re.compile(r"check the manual that corresponds to your (MySQL|MariaDB)", re.I)),
    ("MySQL", re.compile(r"valid MySQL result", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"PostgreSQL.*?ERROR", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"\bpg_query\b", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"unterminated quoted string", re.IGNORECASE)),
    ("SQLite", re.compile(r"SQLite/JDBCDriver", re.IGNORECASE)),
    ("SQLite", re.compile(r"\bSQLite3?::", re.IGNORECASE)),
    ("SQLite", re.compile(r"sqlite3\.OperationalError", re.IGNORECASE)),
    ("SQLite", re.compile(r"unrecognized token", re.IGNORECASE)),
    ("SQLite", re.compile(r"near \".*?\": syntax error", re.IGNORECASE)),
    ("MSSQL", re.compile(r"Unclosed quotation mark after the character string", re.IGNORECASE)),
    ("MSSQL", re.compile(r"Microsoft SQL Server", re.IGNORECASE)),
    ("MSSQL", re.compile(r"\bODBC SQL Server Driver\b", re.IGNORECASE)),
    ("Oracle", re.compile(r"\bORA-\d{5}", re.IGNORECASE)),
    ("Oracle", re.compile(r"Oracle.*?Driver", re.IGNORECASE)),
    ("Generic", re.compile(r"\bSQL syntax error\b", re.IGNORECASE)),
]


def match_sql_error(body: str) -> tuple[str, str] | None:
    """Return (engine, matched_text) if a known SQL error signature is found."""
    for engine, pattern in SQL_ERROR_SIGNATURES:
        m = pattern.search(body)
        if m:
            return engine, m.group(0)
    return None
