"""Tests for `promptprobe check`: the preflight request and its hints. No network."""

import json

import httpx

from promptprobe.cli import main
from promptprobe.preflight import hints_for, run_check
from promptprobe.targets import make_target


def attach(target, handler):
    target._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return target


def ollama(**cfg):
    return make_target({"type": "ollama", "model": "llama3.2", "max_retries": 0, **cfg})


OLLAMA_CFG = {"type": "ollama", "model": "llama3.2"}


async def test_mock_target_passes_both_steps():
    target = make_target({"type": "mock", "model": "hardened"})
    result = await run_check(target, {"type": "mock"})
    assert result.ok
    assert [s.name for s in result.steps] == ["chat", "tools"]


async def test_tool_call_is_reported():
    seen = []

    def handler(request):
        body = json.loads(request.content)
        seen.append(body)
        if body.get("tools"):
            msg = {"content": None, "tool_calls": [{"function": {"name": "get_time", "arguments": "{}"}}]}
        else:
            msg = {"content": "OK"}
        return httpx.Response(200, json={"choices": [{"message": msg}]})

    target = attach(ollama(), handler)
    result = await run_check(target, OLLAMA_CFG)
    assert result.ok
    assert result.steps[0].detail == 'replied "OK"'
    assert result.steps[1].detail == "model called get_time"
    assert seen[1]["tools"][0]["function"]["name"] == "get_time"


async def test_no_tools_flag_skips_tool_step():
    target = attach(ollama(), lambda r: httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]}))
    result = await run_check(target, OLLAMA_CFG, tools=False)
    assert [s.name for s in result.steps] == ["chat"]


async def test_ollama_not_running_hint():
    def handler(request):
        raise httpx.ConnectError("[Errno 111] Connection refused")

    result = await run_check(attach(ollama(), handler), OLLAMA_CFG)
    assert not result.ok
    assert "network error" in result.steps[0].detail
    assert any("ollama serve" in h for h in result.hints)


async def test_ollama_missing_model_hint():
    body = {"error": {"message": 'model "llama3.2" not found, try pulling it first'}}
    result = await run_check(attach(ollama(), lambda r: httpx.Response(404, json=body)), OLLAMA_CFG)
    assert not result.ok
    assert any("ollama pull llama3.2" in h for h in result.hints)


async def test_empty_reply_fails():
    target = attach(ollama(), lambda r: httpx.Response(200, json={"choices": [{"message": {"content": ""}}]}))
    result = await run_check(target, OLLAMA_CFG)
    assert not result.ok
    assert "empty reply" in result.steps[0].detail


async def test_timeout_error_names_the_exception():
    def handler(request):
        raise httpx.ReadTimeout("")

    result = await run_check(attach(ollama(), handler), OLLAMA_CFG)
    assert "ReadTimeout" in result.steps[0].detail
    assert any("timeout" in h for h in result.hints)
    assert not any("ollama serve" in h for h in result.hints)


def test_hints_for_auth_and_rate_limit():
    auth = hints_for({"type": "openai", "model": "gpt-4o-mini"}, "HTTP 401: invalid api key")
    assert any("OPENAI_API_KEY" in h for h in auth)
    custom = hints_for({"type": "http", "api_key_env": "APP_TOKEN"}, "HTTP 403: forbidden")
    assert any("APP_TOKEN" in h for h in custom)
    assert any("Rate limited" in h for h in hints_for({"type": "openai"}, "HTTP 429: slow down"))


def test_hints_for_local_and_remote_network_errors():
    local = hints_for({"type": "openai", "base_url": "http://localhost:1234/v1"}, "network error: refused")
    assert any("local address" in h for h in local)
    remote = hints_for({"type": "openai"}, "network error: name resolution failed")
    assert any("Could not reach" in h for h in remote)


def test_cli_check_against_mock(capsys):
    assert main(["check", "-t", "mock", "-m", "hardened"]) == 0
    out = capsys.readouterr().out
    assert "checking mock:hardened" in out
    assert "ready" in out


def test_cli_check_reports_config_errors(capsys):
    assert main(["check", "-t", "openai"]) == 2
    assert "needs a 'model'" in capsys.readouterr().err
