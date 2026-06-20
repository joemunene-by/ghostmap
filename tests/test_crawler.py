"""Crawler tests: discovery, scope, depth, and form parsing."""

from __future__ import annotations

import asyncio

from ghostmap.crawler import Crawler, parse_forms, parse_links, same_domain
from ghostmap.http_client import HttpClient

from .conftest import BASE_URL


def test_same_domain():
    assert same_domain("http://a.com/x", "http://a.com/y")
    assert same_domain("http://a.com:80/x", "http://a.com/y")
    assert not same_domain("http://a.com/x", "http://b.com/y")


def test_parse_links_skips_non_http():
    html = (
        '<a href="/page">ok</a>'
        '<a href="mailto:x@y.com">mail</a>'
        '<a href="javascript:void(0)">js</a>'
        '<a href="#frag">frag</a>'
    )
    links = parse_links("http://a.com/", html)
    assert "http://a.com/page" in links
    assert all("mailto" not in link for link in links)
    assert len(links) == 1


def test_parse_forms_extracts_fields_and_method():
    html = (
        '<form action="/login" method="post">'
        '<input name="user" type="text">'
        '<input name="pass" type="password">'
        '<input type="submit"></form>'
    )
    forms = parse_forms("http://a.com/", html)
    assert len(forms) == 1
    form = forms[0]
    assert form.action == "http://a.com/login"
    assert form.method == "POST"
    assert form.field_names == ["user", "pass"]


async def _crawl(client: HttpClient, **kwargs):
    crawler = Crawler(client, respect_robots=False, **kwargs)
    return await crawler.crawl(f"{BASE_URL}/")


def test_crawler_discovers_links_and_forms(http_client):
    pages = asyncio.run(_crawl(http_client, max_depth=2, max_pages=50))
    urls = {p.url for p in pages}

    assert f"{BASE_URL}/" in urls
    assert f"{BASE_URL}/search?q=hello" in urls
    assert f"{BASE_URL}/product?id=1" in urls

    index = next(p for p in pages if p.url == f"{BASE_URL}/")
    assert len(index.forms) == 1
    assert index.forms[0].field_names == ["q"]


def test_crawler_respects_scope(http_client):
    pages = asyncio.run(_crawl(http_client, max_depth=2, max_pages=50))
    urls = {p.url for p in pages}
    assert all("external.example.com" not in u for u in urls)


def test_crawler_respects_depth(http_client):
    pages = asyncio.run(_crawl(http_client, max_depth=0, max_pages=50))
    # Depth 0 means only the start page is fetched.
    assert len(pages) == 1
    assert pages[0].url == f"{BASE_URL}/"


def test_crawler_caps_max_pages(http_client):
    pages = asyncio.run(_crawl(http_client, max_depth=5, max_pages=2))
    assert len(pages) <= 2
