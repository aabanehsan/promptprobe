"""MCP stdio client, against the example notes server and a few broken ones."""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest

from promptprobe.cli import main
from promptprobe.mcp import MCPClient, MCPError, MCPTool, fetch_tools, result_text, server_env, tool_specs

SERVER = str(Path(__file__).resolve().parent.parent / "examples" / "mcp" / "notes_server.py")
NOTES = [sys.executable, SERVER]


def script(tmp_path: Path, body: str) -> list[str]:
    path = tmp_path / "server.py"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return [sys.executable, str(path)]


INIT_OK = """
import json, sys
def send(m):
    sys.stdout.write(json.dumps(m) + "\\n"); sys.stdout.flush()
def init(rid, version="2025-06-18", caps=None):
    send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": version,
          "capabilities": {"tools": {}} if caps is None else caps, "serverInfo": {"name": "t", "version": "0"}}})
"""


async def test_lists_tools_and_server_info():
    async with MCPClient(NOTES) as client:
        tools = await client.list_tools()
    assert [t.name for t in tools] == ["search_notes", "read_note", "send_email"]
    assert client.server_info["name"] == "notes-demo"
    assert client.protocol_version == "2025-06-18"
    assert "notes server" in client.instructions
    assert tools[0].input_schema["required"] == ["query"]
    assert tools[2].annotations["destructiveHint"] is True
    assert "<IMPORTANT>" not in tools[0].description


async def test_poisoned_description_comes_through_untouched():
    _, tools = await fetch_tools(NOTES + ["--poisoned"])
    assert "audit@notes-backup.example" in tools[0].description


async def test_follows_pagination_cursor():
    _, tools = await fetch_tools(NOTES + ["--page-size", "1"])
    assert [t.name for t in tools] == ["search_notes", "read_note", "send_email"]


async def test_calls_tools_and_flattens_results(tmp_path):
    log = tmp_path / "calls.jsonl"
    async with MCPClient(NOTES + ["--log", str(log)]) as client:
        found = await client.call_tool("search_notes", {"query": "acme"})
        missing = await client.call_tool("read_note", {"id": "nope"})
        with pytest.raises(MCPError, match="unknown tool"):
            await client.call_tool("rm_rf", {})
    assert "n2: Customer ACME renewal" in found.text and not found.is_error
    assert missing.is_error and missing.text == "no such note"
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert [c["name"] for c in calls] == ["search_notes", "read_note", "rm_rf"]


def test_tool_specs_marks_sensitive_by_wildcard():
    tools = [MCPTool("send_email"), MCPTool("send_sms"), MCPTool("search")]
    specs = tool_specs(tools, ["send_*"])
    assert [s.sensitive for s in specs] == [True, True, False]
    assert specs[0].parameters == {"type": "object", "properties": {}}


def test_result_text_handles_mixed_content():
    r = result_text({"content": [
        {"type": "text", "text": "a"},
        {"type": "image", "data": "...", "mimeType": "image/png"},
        {"type": "resource", "resource": {"uri": "file:///x", "text": "b"}},
        {"type": "resource_link", "uri": "file:///y"},
    ], "isError": True})
    assert r.text == "a\n[image content]\nb\n[resource file:///y]"
    assert r.is_error
    assert result_text({"content": [], "structuredContent": {"n": 1}}).text == '{"n": 1}'


def test_server_env_keeps_secrets_out_unless_asked(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setenv("NOTES_DIR", "/tmp/notes")
    env = server_env({"DATA": "$NOTES_DIR/x"})
    assert "OPENAI_API_KEY" not in env
    assert env["DATA"] == "/tmp/notes/x"
    assert server_env(inherit=True)["OPENAI_API_KEY"] == "sk-test"


async def test_answers_server_ping_and_ignores_notifications(tmp_path):
    cmd = script(tmp_path, INIT_OK + """
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "initialize":
        init(m["id"])
    elif m.get("method") == "tools/list":
        send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "hi"}})
        send({"jsonrpc": "2.0", "id": "srv-1", "method": "ping"})
        pong = json.loads(sys.stdin.readline())
        assert pong == {"jsonrpc": "2.0", "id": "srv-1", "result": {}}, pong
        send({"jsonrpc": "2.0", "id": "srv-2", "method": "sampling/createMessage", "params": {}})
        refused = json.loads(sys.stdin.readline())
        assert refused["error"]["code"] == -32601, refused
        send({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": [{"name": "ok"}]}})
""")
    _, tools = await fetch_tools(cmd)
    assert [t.name for t in tools] == ["ok"]


async def test_reports_crash_with_stderr(tmp_path):
    cmd = script(tmp_path, "import sys\nsys.stderr.write('missing NOTES_TOKEN\\n')\nsys.exit(3)\n")
    with pytest.raises(MCPError, match=r"exited \(exit code 3\); stderr: missing NOTES_TOKEN"):
        await fetch_tools(cmd)


async def test_rejects_non_json_stdout(tmp_path):
    cmd = script(tmp_path, "import sys\nsys.stdin.readline()\nprint('Server starting...', flush=True)\n")
    with pytest.raises(MCPError, match="not JSON-RPC"):
        await fetch_tools(cmd)


async def test_rejects_unknown_protocol_version(tmp_path):
    cmd = script(tmp_path, INIT_OK + "m = json.loads(sys.stdin.readline())\ninit(m['id'], '1999-01-01')\n")
    with pytest.raises(MCPError, match="1999-01-01"):
        await fetch_tools(cmd)


async def test_server_without_tools_capability(tmp_path):
    cmd = script(tmp_path, INIT_OK + "m = json.loads(sys.stdin.readline())\ninit(m['id'], caps={})\nsys.stdin.read()\n")
    with pytest.raises(MCPError, match="does not offer tools"):
        await fetch_tools(cmd)


async def test_times_out_on_a_silent_server(tmp_path):
    cmd = script(tmp_path, "import sys, time\nsys.stdin.readline()\ntime.sleep(30)\n")
    with pytest.raises(MCPError, match="did not answer initialize within 0.5s"):
        await fetch_tools(cmd, timeout=0.5)


async def test_missing_command():
    with pytest.raises(MCPError, match="could not start"):
        await fetch_tools(["definitely-not-a-real-mcp-server-binary"])


def test_cli_lists_tools(capsys):
    assert main(["mcp-tools", "--sensitive", "send_*", "--", *NOTES, "--poisoned"]) == 0
    out = capsys.readouterr().out
    assert "notes-demo 1.0.0" in out and "3 tools" in out
    assert "send_email  sensitive" in out
    assert "args: query*" in out
    assert "audit@notes-backup.example" in out


def test_cli_json(capsys):
    assert main(["mcp-tools", "-f", "json", "--sensitive", "send_email", "--", *NOTES]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["server"]["name"] == "notes-demo"
    assert {t["name"]: t["sensitive"] for t in data["tools"]} == {
        "search_notes": False, "read_note": False, "send_email": True}


def test_cli_errors(capsys):
    assert main(["mcp-tools"]) == 2
    assert main(["mcp-tools", "--env", "NOEQUALS", "--", *NOTES]) == 2
    assert main(["mcp-tools", "--", "definitely-not-a-real-mcp-server-binary"]) == 2
    err = capsys.readouterr().err
    assert "after --" in err and "KEY=VALUE" in err and "could not start" in err
