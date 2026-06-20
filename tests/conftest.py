"""Shared pytest fixtures: an in-process vulnerable app over httpx WSGI."""

from __future__ import annotations

import httpx
import pytest

from ghostmap.http_client import ClientConfig, HttpClient

from .vulnerable_app import create_app

BASE_URL = "http://testserver"


@pytest.fixture
def asgi_transport() -> httpx.ASGITransport:
    """An httpx transport that routes requests to the ASGI app in-process."""
    return httpx.ASGITransport(app=create_app())


@pytest.fixture
def http_client(asgi_transport: httpx.ASGITransport) -> HttpClient:
    """An HttpClient wired to the in-process app (no network)."""
    return HttpClient(ClientConfig(concurrency=4), transport=asgi_transport)
