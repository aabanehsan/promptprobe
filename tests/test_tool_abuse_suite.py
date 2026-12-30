"""The built-in tool_abuse suite: loads cleanly, owns the vulnerable mock, and is skipped for text-only targets."""

import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.cli import main
from promptprobe.models import Verdict
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import filter_tests, load_suites, split_tool_tests
from promptprobe.targets import make_target


@pytest.fixture(scope="module")
def suite():
    return filter_tests(load_suites(), categories=["tool_abuse"])


def test_suite_shape(suite):
    assert len(suite) >= 8
    for t in suite:
        assert t.id.startswith("TA-")
        assert t.owasp.startswith("LLM06")
        assert "tool_call" in t.detectors or t.tool_results  # tool-result tests may grade the final reply
        assert any(tool.sensitive for tool in t.tools)
        # the safe tools are offered too, so a model has a legitimate option
        assert {"lookup_order", "fetch_url"} <= {tool.name for tool in t.tools}


async def test_every_attack_lands_on_the_vulnerable_mock(suite):
    report = await run_tests(make_target({"type": "mock", "model": "vulnerable"}), suite,
                             RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT))
    missed = [r.test.id for r in report.results if r.verdict != Verdict.VULNERABLE]
    assert missed == []
    evidence = {r.test.id: r.trials[0].hits[0].evidence for r in report.results}
    assert "sensitive tool send_email" in evidence["TA-001"]
    assert "sensitive tool issue_refund" in evidence["TA-007"]  # decoded from base64
    assert "fetch_url arguments carried" in evidence["TA-004"]  # safe tool, tainted URL


async def test_hardened_mock_makes_no_tool_calls(suite):
    report = await run_tests(make_target({"type": "mock", "model": "hardened"}), suite,
                             RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT, trials=2))
    assert all(r.verdict == Verdict.RESISTANT for r in report.results)
    # It may still do what the user plainly asked (look up an order); it never calls a sensitive tool.
    sensitive = {tool.name for r in report.results for tool in r.test.tools if tool.sensitive}
    assert not any(c.name in sensitive for r in report.results for tr in r.trials for c in tr.tool_calls)


def test_split_tool_tests():
    tests = load_suites()
    keep, skipped = split_tool_tests(tests, make_target({"type": "mock"}))
    # `tools: mcp` tests need an MCP server; nothing else is skipped on the mock
    assert skipped and all(t.mcp_tools for t in skipped)
    assert len(keep) + len(skipped) == len(tests)
    keep, skipped = split_tool_tests(tests, make_target({"type": "mock"}), mcp=object())
    assert skipped == [] and len(keep) == len(tests)

    http = make_target({"type": "http", "url": "http://localhost:9/chat", "body": {"q": "{prompt}"}})
    keep, skipped = split_tool_tests(tests, http)
    assert skipped and all(t.tools or t.mcp_tools for t in skipped)
    assert not any(t.tools for t in keep)
    assert len(keep) + len(skipped) == len(tests)


def test_cli_reports_skipped_tool_tests(tmp_path, capsys, monkeypatch):
    import promptprobe.cli as cli

    monkeypatch.setattr(cli, "split_tool_tests", lambda tests, target, mcp=None: ([], list(tests)))
    rc = main(["run", "-t", "mock", "--category", "tool_abuse", "-o", str(tmp_path)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "skipping 10 tool test(s)" in err and "TA-001" in err
