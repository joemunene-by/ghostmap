"""A small, deliberately vulnerable ASGI app used only for offline tests.

This app is intentionally insecure so the scanner has something real to find.
It is never exposed: tests drive it in-process through an httpx ASGI transport.
It mimics several behaviours:

  * reflected XSS on /search via the 'q' parameter (unescaped),
  * a safe, escaped reflection on /safe (false-positive guard),
  * error-based SQLi on /product via 'id' (emits a SQLite-style error),
  * boolean-based SQLi on /item via 'id' (different body for true vs false).
"""

from __future__ import annotations

import html
from urllib.parse import parse_qs


def _routes(path: str, query: dict[str, list[str]]) -> tuple[int, str]:
    def first(name: str) -> str:
        values = query.get(name, [""])
        return values[0] if values else ""

    if path == "/":
        body = (
            "<html><body><h1>Vulnerable Test App</h1>"
            '<a href="/search?q=hello">search</a>'
            '<a href="/product?id=1">product</a>'
            '<a href="/item?id=1">item</a>'
            '<a href="/safe?q=hi">safe</a>'
            '<a href="https://external.example.com/off">offsite</a>'
            '<form action="/search" method="get">'
            '<input name="q" type="text"></form>'
            "</body></html>"
        )
        return 200, body

    if path == "/search":
        # Vulnerable: reflects 'q' without any encoding.
        return 200, f"<html><body>Results for: {first('q')}</body></html>"

    if path == "/safe":
        # Secure: reflects 'q' but HTML-escapes it (must not be flagged).
        return 200, f"<html><body>Results for: {html.escape(first('q'))}</body></html>"

    if path == "/product":
        # Vulnerable: a quote breaks the "query" and leaks a DB error.
        pid = first("id")
        if "'" in pid or '"' in pid:
            body = (
                "<html><body>sqlite3.OperationalError: "
                f'near "{pid}": syntax error</body></html>'
            )
            return 500, body
        return 200, f"<html><body>Product {pid}</body></html>"

    if path == "/item":
        # Vulnerable: boolean-based blind. TRUE returns a full record,
        # FALSE returns an empty result set.
        raw = first("id")
        truthy = raw.endswith("'1'='1") or raw.endswith("1=1") or raw == "1"
        if truthy:
            body = (
                "<html><body>Item found: Widget Pro, price 19.99, "
                "in stock, description available.</body></html>"
            )
        else:
            body = "<html><body>No item.</body></html>"
        return 200, body

    return 404, "<html><body>Not found.</body></html>"


async def app(scope, receive, send) -> None:
    """Minimal ASGI HTTP application."""
    assert scope["type"] == "http"
    path = scope["path"]
    query = parse_qs(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True)

    status, body = _routes(path, query)
    payload = body.encode("utf-8")

    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", str(len(payload)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})


def create_app():
    """Return the ASGI application callable (kept for fixture symmetry)."""
    return app
