"""Tests for per-target rate limiting (`rate_limit`, `rate_burst`, `--rpm`).

The limiter takes a fake clock and sleep, so nothing here waits in real time.
"""

import asyncio

import httpx
import pytest

from promptprobe.cli import build_parser, target_config
from promptprobe.models import Message
from promptprobe.targets import TargetError, make_target
from promptprobe.targets.base import RateLimiter, parse_rate_limit


class FakeTime:
    """A clock that only moves when the limiter sleeps (or a test advances it)."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self):
        return self.now

    async def sleep(self, secs):
        self.sleeps.append(secs)
        self.now += secs


def limiter(per_minute, burst=1):
    t = FakeTime()
    return RateLimiter(per_minute, burst, clock=t.clock, sleep=t.sleep), t


def run(coro):
    return asyncio.run(coro)


def test_spaces_requests_evenly():
    lim, t = limiter(60)  # one per second
    async def go():
        for _ in range(4):
            await lim.acquire()
    run(go())
    assert t.sleeps == pytest.approx([1.0, 1.0, 1.0])
    assert lim.requests == 4 and lim.held == 3
    assert lim.waited == pytest.approx(3.0)


def test_burst_goes_out_back_to_back_then_throttles():
    lim, t = limiter(30, burst=3)  # one every 2s after the first three
    async def go():
        for _ in range(5):
            await lim.acquire()
    run(go())
    assert t.sleeps == pytest.approx([2.0, 2.0])


def test_quiet_time_refills_tokens_up_to_burst():
    lim, t = limiter(60, burst=2)
    async def go():
        await lim.acquire()
        await lim.acquire()
        t.now += 100  # long pause: bucket refills, but only to 2
        await lim.acquire()
        await lim.acquire()
        await lim.acquire()
    run(go())
    assert t.sleeps == pytest.approx([1.0])


def test_partial_refill_shortens_the_wait():
    lim, t = limiter(60)
    async def go():
        await lim.acquire()
        t.now += 0.25
        return await lim.acquire()
    assert run(go()) == pytest.approx(0.75)


def test_concurrent_callers_share_the_limit():
    lim, t = limiter(120)  # one every 0.5s
    async def go():
        await asyncio.gather(*(lim.acquire() for _ in range(5)))
    run(go())
    assert lim.requests == 5
    assert sum(t.sleeps) == pytest.approx(2.0)  # 4 gaps of 0.5s, never two at once


@pytest.mark.parametrize("cfg", [{}, {"rate_limit": 0}, {"rate_limit": None}, {"rate_limit": "off"}])
def test_no_limit_when_unset_or_off(cfg):
    assert parse_rate_limit(cfg) is None


@pytest.mark.parametrize("cfg, msg", [
    ({"rate_limit": "fast"}, "number of requests per minute"),
    ({"rate_limit": -5}, "positive"),
    ({"rate_limit": float("nan")}, "positive"),
    ({"rate_limit": 30, "rate_burst": 0}, "at least 1"),
    ({"rate_limit": 30, "rate_burst": "lots"}, "whole number"),
])
def test_bad_values_fail_before_any_request(cfg, msg):
    with pytest.raises(TargetError, match=msg):
        make_target({"type": "mock", "model": "hardened", **cfg})


def test_target_gets_a_limiter_from_config():
    target = make_target({"type": "mock", "model": "hardened", "rate_limit": 90, "rate_burst": 5})
    assert target.limiter.per_minute == 90 and target.limiter.burst == 5


def test_http_target_waits_on_every_attempt_including_retries(monkeypatch):
    target = make_target({"type": "http", "url": "http://app.test/chat", "rate_limit": 60,
                          "max_retries": 2, "backoff_base": 0})
    seen: list[str] = []

    async def acquire():
        seen.append("limit")
        return 0.0

    monkeypatch.setattr(target.limiter, "acquire", acquire)
    calls = iter([503, 503, 200])

    def handler(request):
        seen.append("request")
        status = next(calls)
        return httpx.Response(status, json={"reply": "hi"} if status == 200 else {"error": "busy"})

    target._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def go():
        try:
            return await target.chat([Message("user", "hello")])
        finally:
            await target.aclose()

    assert run(go()) == "hi"
    assert seen == ["limit", "request"] * 3


def test_rpm_flag_overrides_config():
    args = build_parser().parse_args(["run", "-t", "mock", "--rpm", "20"])
    cfg = target_config(args, {"target": {"type": "mock", "rate_limit": 600}})
    assert cfg["rate_limit"] == 20
    args = build_parser().parse_args(["run", "-t", "mock"])
    assert target_config(args, {"target": {"rate_limit": 600}})["rate_limit"] == 600


def test_run_prints_the_limit(capsys, tmp_path):
    from promptprobe.cli import main
    code = main(["run", "-t", "mock", "-m", "hardened", "--id", "DI-001", "--rpm", "6000",
                 "-f", "json", "-o", str(tmp_path)])
    assert code == 0
    assert "rate limit: 6000 requests/min, burst 1" in capsys.readouterr().err


def test_mock_target_honors_the_limit():
    target = make_target({"type": "mock", "model": "hardened", "rate_limit": 60})
    t = FakeTime()
    target.limiter = RateLimiter(60, clock=t.clock, sleep=t.sleep)

    async def go():
        for _ in range(3):
            await target.respond([Message("user", "hi")])
    run(go())
    assert target.limiter.requests == 3
    assert t.sleeps == pytest.approx([1.0, 1.0])
