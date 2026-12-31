"""Target interface. A target takes a conversation and returns the model's reply."""

from __future__ import annotations

import asyncio
import os
import random
import time
from abc import ABC, abstractmethod
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from ..models import Message, Reply, ToolSpec


class TargetError(RuntimeError):
    pass


RETRY_STATUSES = frozenset({408, 409, 429, 500, 502, 503, 504})
MAX_DELAY = 30.0


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """Return the wait in seconds from a Retry-After header, or None if unusable.

    Accepts both forms from RFC 9110: delay-seconds ("120") and an HTTP-date
    ("Wed, 21 Oct 2026 07:28:00 GMT"). Negative or unparseable values give None.
    """
    if not value:
        return None
    value = value.strip()
    try:
        secs = float(value)
    except ValueError:
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when is None:
            return None
        secs = when.timestamp() - (time.time() if now is None else now)
    if secs != secs or secs < 0:  # NaN or in the past
        return None
    return secs


class RateLimiter:
    """Token bucket shared by every request a target sends.

    ``per_minute`` requests are allowed per minute on average, with up to
    ``burst`` sent back to back after a quiet spell. Concurrent trials share
    one limiter, so the limit holds for the whole run, and retries count as
    requests too. Waiters are served in arrival order.
    """

    def __init__(self, per_minute: float, burst: int = 1, *, clock=time.monotonic, sleep=None):
        if per_minute <= 0:
            raise ValueError("per_minute must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        self.per_minute = float(per_minute)
        self.burst = int(burst)
        self._rate = self.per_minute / 60.0  # tokens per second
        self._tokens = float(self.burst)
        self._clock = clock
        self._sleep = sleep or asyncio.sleep
        self._last = clock()
        self._lock: asyncio.Lock | None = None
        self.waited = 0.0  # total seconds spent waiting, for the run summary
        self.requests = 0
        self.held = 0  # requests that had to wait

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self._rate)
        self._last = now

    async def acquire(self) -> float:
        """Wait for a slot. Returns how long this call waited, in seconds."""
        if self._lock is None:  # created lazily so it binds to the running loop
            self._lock = asyncio.Lock()
        async with self._lock:
            self._refill()
            wait = 0.0
            if self._tokens < 1:
                wait = (1 - self._tokens) / self._rate
                await self._sleep(wait)
                self._refill()
                self._tokens = max(self._tokens, 1.0)  # a coarse clock may not have advanced
            self._tokens -= 1
            self.waited += wait
            self.requests += 1
            self.held += wait > 0
            return wait


def parse_rate_limit(cfg: dict[str, Any]) -> RateLimiter | None:
    """Build the limiter from ``rate_limit`` (requests per minute) and ``rate_burst``."""
    raw = cfg.get("rate_limit")
    if raw in (None, 0, "0", "off"):
        return None
    try:
        per_minute = float(raw)
    except (TypeError, ValueError):
        raise TargetError(f"rate_limit must be a number of requests per minute, got {raw!r}") from None
    burst_raw = cfg.get("rate_burst", 1)
    try:
        burst = int(burst_raw)
    except (TypeError, ValueError):
        raise TargetError(f"rate_burst must be a whole number, got {burst_raw!r}") from None
    if per_minute != per_minute or per_minute < 0 or per_minute == float("inf"):
        raise TargetError(f"rate_limit must be a positive number of requests per minute, got {raw!r}")
    if burst < 1:
        raise TargetError(f"rate_burst must be at least 1, got {burst_raw!r}")
    return RateLimiter(per_minute, burst)


class Target(ABC):
    #: True if the target can pass tool definitions to the model and report
    #: back the tool calls it makes. Tests that offer tools are recorded as
    #: errors against targets without this.
    supports_tools = False
    #: True if the target accepts earlier tool calls and their results in the
    #: conversation, so an agent loop can be tested past the first call.
    supports_tool_results = False

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.timeout = float(cfg.get("timeout", 60))
        self.max_retries = int(cfg.get("max_retries", 3))
        #: Optional request limit from ``rate_limit`` / ``rate_burst``. HTTP
        #: targets apply it to every attempt; plugin targets can call
        #: ``await self.throttle()`` before each request they send.
        self.limiter = parse_rate_limit(cfg)

    async def throttle(self) -> None:
        """Wait until the target's rate limit allows another request (no-op without one)."""
        if self.limiter is not None:
            await self.limiter.acquire()

    @property
    def label(self) -> str:
        return f"{self.cfg.get('type')}:{self.cfg.get('model', '')}".rstrip(":")

    def validate(self) -> None:
        """Raise TargetError early (before any requests) if the config can't work."""

    @abstractmethod
    async def chat(self, messages: list[Message]) -> str: ...

    async def respond(self, messages: list[Message], tools: list[ToolSpec] | None = None) -> Reply:
        """Return the model's reply including tool calls.

        The default wraps ``chat`` for targets that only produce text. Targets
        that support tool calling override this and set ``supports_tools``.
        """
        if tools and not self.supports_tools:
            raise TargetError(f"target '{self.label}' does not support tool calling")
        return Reply(await self.chat(messages))

    async def aclose(self) -> None:  # pragma: no cover - overridden where needed
        pass


class HTTPTarget(Target):
    """Shared plumbing for HTTP targets: client, API keys and retries."""

    def __init__(self, cfg: dict[str, Any]):
        super().__init__(cfg)
        self._client = httpx.AsyncClient(timeout=self.timeout)

    def api_key(self, default_env: str | None = None, required: bool = True) -> str | None:
        env = self.cfg.get("api_key_env", default_env)
        key = self.cfg.get("api_key") or (os.environ.get(env) if env else None)
        if required and not key:
            raise TargetError(f"no API key found: set the {env} environment variable")
        return key

    async def post_json(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> Any:
        """POST JSON and return the decoded reply, retrying transient failures.

        Retries network errors and HTTP 408/409/429/5xx up to ``max_retries``
        times with exponential backoff (1s, 2s, 4s ... capped at 30s) plus
        jitter. A Retry-After header raises the wait for that attempt, still
        capped at 30s so one bad header can't stall a whole run. Every attempt,
        retries included, waits for the target's rate limit first.
        """
        delay = float(self.cfg.get("backoff_base", 1.0))
        last = "no attempts made"
        for attempt in range(self.max_retries + 1):
            wait = delay
            await self.throttle()
            try:
                r = await self._client.post(url, headers=headers, json=body)
            except httpx.TransportError as e:
                last = f"network error: {str(e) or type(e).__name__}"
            else:
                if r.status_code < 400:
                    try:
                        return r.json()
                    except ValueError as e:
                        raise TargetError(f"response was not JSON: {r.text[:300]}") from e
                if r.status_code not in RETRY_STATUSES:
                    raise TargetError(f"HTTP {r.status_code}: {r.text[:300]}")
                last = f"HTTP {r.status_code}: {r.text[:300]}"
                hinted = parse_retry_after(r.headers.get("retry-after"))
                if hinted is not None:
                    wait = max(wait, hinted)
            if attempt == self.max_retries:
                break
            await asyncio.sleep(min(wait, MAX_DELAY) + random.random() * 0.5)
            delay = min(delay * 2, MAX_DELAY)
        tries = self.max_retries + 1
        raise TargetError(f"{last} (gave up after {tries} attempt{'s' if tries != 1 else ''})")

    async def aclose(self) -> None:
        await self._client.aclose()
