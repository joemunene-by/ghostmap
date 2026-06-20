"""Async HTTP client wrapper with auth, retries, rate limiting, and isolation."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger("ghostmap.http")


@dataclass
class ClientConfig:
    """Configuration for the scanner HTTP client."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    auth: tuple[str, str] | None = None
    timeout: float = 15.0
    retries: int = 2
    delay: float = 0.0
    concurrency: int = 5
    user_agent: str = "ghostmap/0.1.0 (authorized-security-testing)"
    verify: bool = True


class HttpClient:
    """A thin, polite wrapper over httpx.AsyncClient.

    Adds bounded concurrency, an inter-request delay, simple retry with
    backoff, and per-request failure isolation so one bad target does not
    abort an entire scan.
    """

    def __init__(self, config: ClientConfig, transport: httpx.AsyncBaseTransport | None = None):
        self.config = config
        self._semaphore = asyncio.Semaphore(max(1, config.concurrency))
        self._delay_lock = asyncio.Lock()

        headers = {"User-Agent": config.user_agent}
        headers.update(config.headers)

        self._client = httpx.AsyncClient(
            headers=headers,
            cookies=config.cookies,
            auth=config.auth,
            timeout=config.timeout,
            follow_redirects=True,
            verify=config.verify,
            transport=transport,
        )

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _throttle(self) -> None:
        if self.config.delay > 0:
            async with self._delay_lock:
                await asyncio.sleep(self.config.delay)

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        data: dict | None = None,
    ) -> httpx.Response | None:
        """Perform a request, returning the response or None on failure.

        Failures are isolated: timeouts, connection errors, and HTTP-level
        transport errors are logged and swallowed so a single broken endpoint
        does not crash the scan.
        """
        async with self._semaphore:
            attempt = 0
            while True:
                await self._throttle()
                try:
                    response = await self._client.request(
                        method.upper(), url, params=params, data=data
                    )
                    return response
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    attempt += 1
                    if attempt > self.config.retries:
                        logger.warning("request failed (%s) %s: %s", method, url, exc)
                        return None
                    backoff = min(2.0, 0.25 * attempt)
                    logger.debug("retry %d for %s after %s", attempt, url, exc)
                    await asyncio.sleep(backoff)

    async def get(self, url: str, *, params: dict | None = None) -> httpx.Response | None:
        return await self.request("GET", url, params=params)
