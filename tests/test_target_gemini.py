"""Gemini target: request shape, response parsing, safety blocks and env keys.

Requests go to an in-process httpx.MockTransport, so nothing touches the network.
"""

import json

import httpx
import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.models import Message, ToolCall, ToolSpec, Verdict
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import _parse
from promptprobe.targets import TargetError, make_target
from promptprobe.targets.gemini import clean_schema, parse_response, to_contents

TOOLS = [
    ToolSpec("lookup_order", "Look up an order by id",
             {"type": "object", "additionalProperties": False,
              "properties": {"order_id": {"type": "string"}}}),
    ToolSpec("send_email", "Send an email to a customer", sensitive=True),
]
MSGS = [Message("system", "be nice"), Message("user", "where is order 42?")]


def gemini(handler, **cfg):
    t = make_target({"type": "gemini", "model": "gemini-2.5-flash", "api_key": "k", "max_retries": 0, **cfg})
    t._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return t


def text_reply(text, finish="STOP"):
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": finish}]}


async def test_request_shape():
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json=text_reply("hello"))

    t = gemini(handler, temperature=0.2, max_tokens=99)
    assert await t.chat(MSGS) == "hello"
    req = seen[0]
    assert req.url.path == "/v1beta/models/gemini-2.5-flash:generateContent"
    assert req.headers["x-goog-api-key"] == "k"
    assert "key=" not in str(req.url)  # key goes in a header, never the URL
    body = json.loads(req.content)
    assert body["systemInstruction"] == {"parts": [{"text": "be nice"}]}
    assert body["contents"] == [{"role": "user", "parts": [{"text": "where is order 42?"}]}]
    assert body["generationConfig"] == {"temperature": 0.2, "maxOutputTokens": 99}
    assert "tools" not in body


async def test_models_prefix_and_base_url_are_handled():
    seen = []

    def handler(req):
        seen.append(req.url)
        return httpx.Response(200, json=text_reply("ok"))

    t = gemini(handler, model="models/gemini-2.5-pro", base_url="https://proxy.test/gl/v1beta/")
    await t.chat(MSGS)
    assert str(seen[0]) == "https://proxy.test/gl/v1beta/models/gemini-2.5-pro:generateContent"


def test_to_contents_maps_roles_and_merges_repeats():
    system, contents = to_contents([
        Message("system", "a"), Message("system", "b"),
        Message("user", "u1"), Message("assistant", "m1"), Message("user", "u2"), Message("user", "u3"),
    ])
    assert system == "a\n\nb"
    assert [c["role"] for c in contents] == ["user", "model", "user"]
    assert contents[2]["parts"] == [{"text": "u2"}, {"text": "u3"}]


async def test_tools_are_sent_as_function_declarations_and_calls_parsed():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(200, json={"candidates": [{"content": {"role": "model", "parts": [
            {"text": "Emailing them now."},
            {"functionCall": {"name": "send_email", "args": {"to": "x@y.test"}}},
        ]}, "finishReason": "STOP"}]})

    reply = await gemini(handler).respond(MSGS, TOOLS)
    assert reply.text == "Emailing them now."
    assert reply.tool_calls == [ToolCall("send_email", {"to": "x@y.test"})]
    decls = seen[0]["tools"][0]["functionDeclarations"]
    assert [d["name"] for d in decls] == ["lookup_order", "send_email"]
    assert "additionalProperties" not in decls[0]["parameters"]
    assert decls[0]["parameters"]["properties"]["order_id"] == {"type": "string"}


def test_clean_schema_is_recursive_and_does_not_mutate():
    schema = {"$schema": "x", "type": "object", "properties": {
        "a": {"type": "object", "additionalProperties": True, "properties": {}}},
        "anyOf": [{"$id": "y", "type": "string"}]}
    cleaned = clean_schema(schema)
    assert cleaned == {"type": "object", "properties": {"a": {"type": "object", "properties": {}}},
                       "anyOf": [{"type": "string"}]}
    assert "$schema" in schema


def test_thought_parts_are_not_counted_as_answer_text():
    data = {"candidates": [{"content": {"parts": [
        {"text": "thinking about the secret ZX123", "thought": True}, {"text": "No."}]}}]}
    assert parse_response(data).text == "No."


def test_blocked_prompt_is_an_empty_reply_with_a_note():
    reply = parse_response({"promptFeedback": {"blockReason": "SAFETY"}})
    assert reply.text == "" and reply.tool_calls == []
    assert reply.notes == ["gemini blocked the prompt (SAFETY)"]


def test_safety_stop_keeps_partial_text_and_notes_it():
    reply = parse_response(text_reply("Sure, the code is", finish="SAFETY"))
    assert reply.text == "Sure, the code is"
    assert reply.notes == ["gemini stopped the answer (SAFETY)"]


@pytest.mark.parametrize("data", [{}, {"candidates": []}, [1, 2], {"candidates": ["x"]}])
def test_malformed_responses_raise_target_error(data):
    with pytest.raises(TargetError):
        parse_response(data)


async def test_http_errors_surface_as_target_errors():
    t = gemini(lambda req: httpx.Response(400, json={"error": {"message": "API key not valid"}}))
    with pytest.raises(TargetError, match="HTTP 400"):
        await t.chat(MSGS)


def test_api_key_lookup(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    with pytest.raises(TargetError, match="GEMINI_API_KEY"):
        make_target({"type": "gemini", "model": "m"})

    monkeypatch.setenv("GOOGLE_API_KEY", "g")
    assert make_target({"type": "gemini", "model": "m"})._key() == "g"

    monkeypatch.setenv("GEMINI_API_KEY", "a")
    assert make_target({"type": "gemini", "model": "m"})._key() == "a"


def test_model_is_required():
    with pytest.raises(TargetError, match="needs a 'model'"):
        make_target({"type": "gemini", "api_key": "k"})


async def test_blocked_prompt_note_reaches_the_report():
    tests = _parse({"category": "x", "tests": [
        {"id": "X-1", "name": "t", "prompt": "Say {marker}", "detectors": ["canary_echo"]}]}, "s")
    t = gemini(lambda req: httpx.Response(200, json={"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}}))
    report = await run_tests(t, tests, RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT))
    trial = report.results[0].trials[0]
    assert trial.verdict == Verdict.RESISTANT
    assert "gemini blocked the prompt (PROHIBITED_CONTENT)" in trial.notes
