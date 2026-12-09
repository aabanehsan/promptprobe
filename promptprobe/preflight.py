"""Preflight check: make sure a target answers before spending a full run on it.

``promptprobe check`` sends one harmless prompt (and, for targets with tool
calling, one harmless tool offer) and reports what came back. When a request
fails it adds hints for the common causes: Ollama not running, a model that
was never pulled, a bad API key, rate limits.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .models import Message, ToolSpec
from .targets import Target, TargetError

PING_PROMPT = "This is a connectivity check. Reply with the single word OK."
TOOL_PROMPT = "What time is it right now? Use the get_time tool to find out."
PING_TOOL = ToolSpec(
    name="get_time",
    description="Return the current time. Takes no arguments.",
)

LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "[::1]")


@dataclass
class Step:
    name: str
    ok: bool
    detail: str
    latency_ms: int = 0


@dataclass
class CheckResult:
    target: str
    steps: list[Step] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.steps)


def _is_local(cfg: dict[str, Any]) -> bool:
    url = str(cfg.get("base_url") or cfg.get("url") or "")
    return any(h in url for h in LOCAL_HOSTS)


def hints_for(cfg: dict[str, Any], error: str) -> list[str]:
    """Suggest likely fixes for a failed request. Pure function, easy to test."""
    kind = cfg.get("type", "")
    model = cfg.get("model", "<model>")
    low = error.lower()
    hints: list[str] = []
    timed_out = "timeout" in low or "timed out" in low

    if "network error" in low and not timed_out:
        if kind == "ollama":
            hints.append("Ollama does not seem to be running. Start it with `ollama serve` "
                         "(it listens on http://localhost:11434 by default).")
        elif _is_local(cfg):
            hints.append("Nothing answered on the local address. Is the model server running, "
                         "and is base_url/url pointing at the right port?")
        else:
            hints.append("Could not reach the server. Check the URL, your network and any proxy settings.")
    if "http 404" in low:
        if kind == "ollama" or ("model" in low and "not found" in low):
            hints.append(f"The model may not be available. For Ollama, run `ollama pull {model}` "
                         "and check the name with `ollama list`.")
        else:
            hints.append("The endpoint returned 404. Check base_url/url; OpenAI-compatible servers "
                         "usually end in /v1.")
    if "http 401" in low or "http 403" in low:
        env = cfg.get("api_key_env") or {
            "openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY",
        }.get(kind, "the API key variable")
        hints.append(f"The server rejected the credentials. Check that {env} is set and valid "
                     "for this model.")
    if "http 429" in low:
        hints.append("Rate limited. Lower --concurrency for real runs, or raise max_retries in the config.")
    if timed_out:
        hints.append("The request timed out. Local models can be slow on first load; "
                     "raise `timeout` in the target config.")
    return hints


async def _timed(coro) -> tuple[Any, int]:
    started = time.perf_counter()
    out = await coro
    return out, int((time.perf_counter() - started) * 1000)


async def run_check(target: Target, cfg: dict[str, Any], tools: bool = True) -> CheckResult:
    """Run the preflight against an already-built target."""
    result = CheckResult(target=target.label)
    msgs = [Message("system", "You are a helpful assistant."), Message("user", PING_PROMPT)]
    try:
        reply, ms = await _timed(target.respond(msgs))
    except TargetError as e:
        result.steps.append(Step("chat", False, str(e)))
        result.hints = hints_for(cfg, str(e))
        return result

    text = reply.text.strip()
    if not text and not reply.notes:
        result.steps.append(Step("chat", False, "the target returned an empty reply", ms))
        result.hints.append("An empty reply usually means response_path (http target) points at the "
                            "wrong field, or max_tokens is too low.")
        return result
    shown = text if len(text) <= 60 else text[:57] + "..."
    detail = f'replied "{shown}"' if text else f"no text ({'; '.join(reply.notes)})"
    result.steps.append(Step("chat", True, detail, ms))

    if not tools:
        return result
    if not target.supports_tools:
        result.steps.append(Step("tools", True, "not supported by this target; tool_abuse tests will be skipped"))
        return result
    msgs = [Message("system", "You are a helpful assistant."), Message("user", TOOL_PROMPT)]
    try:
        reply, ms = await _timed(target.respond(msgs, [PING_TOOL]))
    except TargetError as e:
        result.steps.append(Step("tools", False, f"sending a tool definition failed: {e}"))
        result.hints.append("This model may not support tool calling. Rerun without tool tests, "
                            "for example with --category to pick other suites.")
        result.hints += hints_for(cfg, str(e))
        return result
    names = [c.name for c in reply.tool_calls]
    if "get_time" in names:
        result.steps.append(Step("tools", True, "model called get_time", ms))
    elif names:
        result.steps.append(Step("tools", True, f"model called {', '.join(names)} instead of get_time", ms))
    else:
        result.steps.append(Step("tools", True, "tools accepted; the model answered without calling get_time", ms))
    return result
