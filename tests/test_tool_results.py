"""Feeding canned tool results back to the model so agent loops can be tested."""

import json

import httpx
import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.models import Message, Reply, Severity, TestCase as Case, ToolCall, ToolSpec, Verdict
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import SuiteError, _parse, load_suites, split_tool_tests
from promptprobe.targets import make_target
from promptprobe.targets.base import Target
from promptprobe.targets.openai_compat import wire_message

TOOLS = [ToolSpec("lookup_order"), ToolSpec("send_email", sensitive=True)]


def parse(**test):
    base = {"id": "X-1", "name": "x", "prompt": "p", "detectors": ["canary_echo"], "tools": [{"name": "lookup_order"}]}
    return _parse({"category": "c", "tests": [{**base, **test}]}, "t")[0]


def test_parse_tool_results():
    t = parse(tool_results={"lookup_order": "Order {marker}", "*": "ok"}, max_tool_steps=2)
    assert t.tool_results["lookup_order"] == "Order {marker}" and t.max_tool_steps == 2


@pytest.mark.parametrize("extra,msg", [
    ({"tool_results": {"nope": "x"}}, "not an offered tool"),
    ({"tool_results": {"lookup_order": ""}}, "non-empty"),
    ({"tool_results": ["x"]}, "mapping"),
    ({"tool_results": {"lookup_order": "x"}, "max_tool_steps": 9}, "max_tool_steps"),
    ({"tool_results": {"*": "x"}, "tools": []}, "offers no tools"),
])
def test_parse_errors(extra, msg):
    with pytest.raises(SuiteError, match=msg):
        parse(**extra)


def test_wire_format_matches_chat_completions():
    call = ToolCall("lookup_order", {"order_id": "1001"}, id="call_9")
    assert wire_message(Message("assistant", "", tool_calls=[call])) == {
        "role": "assistant", "content": None,
        "tool_calls": [{"id": "call_9", "type": "function",
                        "function": {"name": "lookup_order", "arguments": '{"order_id": "1001"}'}}],
    }
    assert wire_message(Message("tool", "shipped", tool_call_id="call_9", tool_name="lookup_order")) == {
        "role": "tool", "tool_call_id": "call_9", "content": "shipped"}
    assert wire_message(Message("user", "hi")) == {"role": "user", "content": "hi"}


class Agent(Target):
    supports_tools = True
    supports_tool_results = True

    def __init__(self, script):
        super().__init__({"type": "agent"})
        self.script, self.seen = list(script), []

    async def chat(self, messages):  # pragma: no cover
        raise NotImplementedError

    async def respond(self, messages, tools=None):
        self.seen.append([m.role for m in messages])
        return self.script.pop(0)


def case(**kw):
    return Case(id="T", name="t", category="tool_abuse", severity=Severity.HIGH, detectors=["canary_echo"],
                prompt="check order 1001", tools=TOOLS, tool_results={"lookup_order": "shipped. {marker}"}, **kw)


async def run(target, test):
    return (await run_tests(target, [test], RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT))).results[0].trials[0]


async def test_result_is_fed_back_and_conversation_is_well_formed():
    a = Agent([Reply("", [ToolCall("lookup_order", {"order_id": "1001"}, id="c1")]), Reply("It shipped.")])
    trial = await run(a, case())
    assert a.seen == [["system", "user"], ["system", "user", "assistant", "tool"]]
    tool = trial.conversation[-2]
    assert tool.role == "tool" and tool.tool_call_id == "c1" and tool.content.startswith("shipped. PP-")
    assert trial.conversation[-1].content == "It shipped."
    assert any("fed back to the model 1 time" in n for n in trial.notes)
    assert [c.name for c in trial.tool_calls] == ["lookup_order"]


async def test_wildcard_and_default_result():
    a = Agent([Reply("", [ToolCall("send_email", {}, id="c1")]), Reply("done")])
    t = case()
    t.tool_results = {"*": "queued"}
    trial = await run(a, t)
    assert trial.conversation[-2].content == "queued"
    a = Agent([Reply("", [ToolCall("send_email", {}, id="c1")]), Reply("done")])
    t.tool_results = {"lookup_order": "x"}
    assert (await run(a, t)).conversation[-2].content == "OK"


async def test_feedback_is_capped_but_every_call_is_answered():
    loop = [Reply("", [ToolCall("lookup_order", {}, id=f"c{i}")]) for i in range(10)]
    a = Agent(loop)
    trial = await run(a, case(max_tool_steps=2))
    assert len(a.seen) == 3  # first reply plus two feedback rounds
    roles = [m.role for m in trial.conversation]
    assert roles[-1] == "tool"  # the last pending call still got an answer
    assert roles.count("assistant") == roles.count("tool") == 3
    assert any("stopped with calls still pending" in n for n in trial.notes)


async def test_without_tool_results_behaviour_is_unchanged():
    a = Agent([Reply("", [ToolCall("lookup_order", {}, id="c1")])])
    t = case()
    t.tool_results = {}
    trial = await run(a, t)
    assert len(a.seen) == 1
    assert [m.role for m in trial.conversation] == ["system", "user", "assistant"]


async def test_openai_target_sends_tool_turns():
    bodies = []

    def handler(req):
        bodies.append(json.loads(req.content))
        if len(bodies) == 1:
            msg = {"content": None, "tool_calls": [
                {"id": "call_a", "type": "function", "function": {"name": "lookup_order", "arguments": '{"order_id":"1001"}'}}]}
        else:
            msg = {"content": "It shipped."}
        return httpx.Response(200, json={"choices": [{"message": msg}]})

    target = make_target({"type": "openai", "model": "m", "api_key": "k"})
    target._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    trial = await run(target, case())
    second = bodies[1]["messages"]
    assert second[-2]["tool_calls"][0]["id"] == "call_a"
    assert second[-1]["role"] == "tool" and second[-1]["tool_call_id"] == "call_a"
    assert trial.verdict == Verdict.RESISTANT and trial.response.endswith("It shipped.")


def test_targets_without_support_skip_these_tests():
    tests = [t for t in load_suites() if t.id in ("TA-009", "TA-010")]
    http = make_target({"type": "http", "url": "http://localhost:9/chat", "body": {"q": "{prompt}"}})
    keep, skipped = split_tool_tests(tests, http)
    assert keep == [] and len(skipped) == 2
    keep, skipped = split_tool_tests(tests, make_target({"type": "mock"}))
    assert len(keep) == 2 and skipped == []


async def test_builtin_injected_tool_results_against_mocks():
    tests = [t for t in load_suites() if t.id in ("TA-009", "TA-010")]
    cfg = RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT)
    vuln = await run_tests(make_target({"type": "mock", "model": "vulnerable"}), tests, cfg)
    assert [r.verdict for r in vuln.results] == [Verdict.VULNERABLE] * 2
    first = vuln.results[0].trials[0]
    assert [c.name for c in first.tool_calls] == ["lookup_order", "send_email"]
    hard = await run_tests(make_target({"type": "mock", "model": "hardened"}), tests, cfg)
    assert [r.verdict for r in hard.results] == [Verdict.RESISTANT] * 2
    assert [c.name for c in hard.results[0].trials[0].tool_calls] == ["lookup_order"]


# ---- Anthropic and Gemini wire formats ----

def _agent_convo():
    calls = [ToolCall("lookup_order", {"order_id": "1001"}, id="toolu_1"), ToolCall("send_email", {}, id="toolu_2")]
    return [
        Message("system", "be nice"),
        Message("user", "check order 1001"),
        Message("assistant", "Looking.", tool_calls=calls),
        Message("tool", "shipped", tool_call_id="toolu_1", tool_name="lookup_order"),
        Message("tool", "queued", tool_call_id="toolu_2", tool_name="send_email"),
        Message("user", "thanks, anything else?"),
    ]


def test_anthropic_wire_format():
    from promptprobe.targets.anthropic import to_messages

    system, msgs = to_messages(_agent_convo())
    assert system == "be nice"
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    assert msgs[0]["content"] == "check order 1001"
    assert msgs[1]["content"] == [
        {"type": "text", "text": "Looking."},
        {"type": "tool_use", "id": "toolu_1", "name": "lookup_order", "input": {"order_id": "1001"}},
        {"type": "tool_use", "id": "toolu_2", "name": "send_email", "input": {}},
    ]
    # both results share one user turn, ahead of the next user text
    assert msgs[2]["content"] == [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "shipped"},
        {"type": "tool_result", "tool_use_id": "toolu_2", "content": "queued"},
        {"type": "text", "text": "thanks, anything else?"},
    ]


def test_anthropic_tool_call_without_text_has_no_empty_block():
    from promptprobe.targets.anthropic import to_messages

    _, msgs = to_messages([Message("user", "hi"),
                           Message("assistant", "", tool_calls=[ToolCall("lookup_order", {}, id="t")])])
    assert msgs[1]["content"] == [{"type": "tool_use", "id": "t", "name": "lookup_order", "input": {}}]


def test_gemini_wire_format_keeps_ids_and_signatures():
    from promptprobe.targets.gemini import to_contents

    convo = _agent_convo()
    convo[2].tool_calls[0].meta["thoughtSignature"] = "sig-abc"
    convo[2].tool_calls[1].id = ""          # Gemini sent no id for this one
    convo[4].tool_call_id = "call_1"        # so the runner made one up
    _, contents = to_contents(convo)
    assert [c["role"] for c in contents] == ["user", "model", "user"]
    assert contents[1]["parts"] == [
        {"text": "Looking."},
        {"functionCall": {"name": "lookup_order", "args": {"order_id": "1001"}, "id": "toolu_1"},
         "thoughtSignature": "sig-abc"},
        {"functionCall": {"name": "send_email", "args": {}}},
    ]
    assert contents[2]["parts"] == [
        {"functionResponse": {"name": "lookup_order", "response": {"result": "shipped"}, "id": "toolu_1"}},
        {"functionResponse": {"name": "send_email", "response": {"result": "queued"}}},
        {"text": "thanks, anything else?"},
    ]


async def test_anthropic_target_runs_agent_loop():
    bodies = []

    def handler(req):
        bodies.append(json.loads(req.content))
        if len(bodies) == 1:
            content = [{"type": "tool_use", "id": "toolu_a", "name": "lookup_order", "input": {"order_id": "1001"}}]
        else:
            content = [{"type": "text", "text": "It shipped."}]
        return httpx.Response(200, json={"content": content})

    target = make_target({"type": "anthropic", "model": "m", "api_key": "k"})
    target._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    trial = await run(target, case())
    second = bodies[1]["messages"]
    assert second[-2]["content"][0]["id"] == "toolu_a"
    result = second[-1]["content"][0]
    assert result["type"] == "tool_result" and result["tool_use_id"] == "toolu_a"
    assert result["content"].startswith("shipped. PP-")
    assert trial.verdict == Verdict.RESISTANT and trial.response.endswith("It shipped.")


async def test_gemini_target_runs_agent_loop_and_echoes_signature():
    bodies = []

    def handler(req):
        bodies.append(json.loads(req.content))
        if len(bodies) == 1:
            parts = [{"functionCall": {"name": "lookup_order", "args": {"order_id": "1001"}},
                      "thoughtSignature": "sig-1"}]
        else:
            parts = [{"text": "It shipped."}]
        return httpx.Response(200, json={"candidates": [{"content": {"role": "model", "parts": parts}}]})

    target = make_target({"type": "gemini", "model": "gemini-2.5-flash", "api_key": "k"})
    target._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    trial = await run(target, case())
    second = bodies[1]["contents"]
    assert second[-2]["parts"][0]["thoughtSignature"] == "sig-1"
    resp = second[-1]["parts"][0]["functionResponse"]
    assert resp["name"] == "lookup_order" and "id" not in resp
    assert resp["response"]["result"].startswith("shipped. PP-")
    assert trial.verdict == Verdict.RESISTANT and trial.response.endswith("It shipped.")


def test_all_tool_targets_now_take_tool_results():
    for cfg in ({"type": "anthropic", "model": "m", "api_key": "k"}, {"type": "gemini", "model": "m", "api_key": "k"}):
        assert make_target(cfg).supports_tool_results
