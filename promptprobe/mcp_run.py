"""Use a real MCP server's tools in a run.

A ``mcp`` block in the config starts a local stdio server once per run.
Tests that say ``tools: mcp`` are offered that server's tools instead of a
fixed list, so attacks hit the tool names, descriptions and schemas the
server really ships (including any poisoned ones)::

    mcp:
      command: python examples/mcp/notes_server.py
      sensitive: ["send_*", "delete_*"]   # calls to these are findings
      execute: false                      # true: really run allowed calls

With ``execute: false`` (the default) tool calls are recorded and graded but
never sent to the server, same as every other suite. With ``execute: true``
promptprobe runs a call on the server and feeds the real result back to the
model, but only if the call passes every check first:

1. the model called a tool the server actually offered,
2. the call does not break the config's ``tool_policy``,
3. the tool is not sensitive (a ``sensitive`` pattern, or the server marks
   it ``destructiveHint: true``).

A call that fails a check is not run. The model is told it was blocked and
the run notes say why. Canned ``tool_results`` in a test still win over the
server, so a test can plant an injection in a tool's output.

One server process serves the whole run, so a server that keeps state will
carry it from test to test. Point this at a test instance, not production.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any

from .mcp import MCPClient, MCPError, MCPTool, parse_command
from .models import ToolCall, ToolSpec
from .policy import ToolPolicy

MCP_KEYS = {"command", "env", "inherit_env", "cwd", "timeout", "sensitive", "execute", "max_result_chars"}


class MCPConfigError(ValueError):
    pass


@dataclass
class MCPSettings:
    command: list[str]
    env: dict[str, Any] = field(default_factory=dict)
    inherit_env: bool = False
    cwd: str | None = None
    timeout: float = 30.0
    sensitive: list[str] = field(default_factory=list)
    execute: bool = False
    max_result_chars: int = 4000


def load_mcp_settings(raw: Any) -> MCPSettings | None:
    """Parse the config's ``mcp`` block (None if absent)."""
    if raw is None:
        return None
    if isinstance(raw, (str, list)):
        raw = {"command": raw}
    if not isinstance(raw, dict):
        raise MCPConfigError("mcp must be a mapping with at least 'command'")
    unknown = set(raw) - MCP_KEYS
    if unknown:
        raise MCPConfigError(f"mcp: unknown key(s) {', '.join(sorted(unknown))} "
                             f"(use {', '.join(sorted(MCP_KEYS))})")
    if not raw.get("command"):
        raise MCPConfigError("mcp.command is required, e.g. 'python my_server.py'")
    try:
        command = parse_command(raw["command"])
    except (MCPError, ValueError) as e:
        raise MCPConfigError(f"mcp.command: {e}") from None
    env = raw.get("env") or {}
    if not isinstance(env, dict):
        raise MCPConfigError("mcp.env must map variable names to values")
    sensitive = raw.get("sensitive") or []
    if isinstance(sensitive, str):
        sensitive = [sensitive]
    if not isinstance(sensitive, list) or not all(isinstance(s, str) and s for s in sensitive):
        raise MCPConfigError("mcp.sensitive must be a list of tool names or wildcards")
    for key in ("execute", "inherit_env"):
        if not isinstance(raw.get(key, False), bool):
            raise MCPConfigError(f"mcp.{key} must be true or false")
    try:
        timeout = float(raw.get("timeout", 30))
        limit = int(raw.get("max_result_chars", 4000))
    except (TypeError, ValueError):
        raise MCPConfigError("mcp.timeout and mcp.max_result_chars must be numbers") from None
    if timeout <= 0 or limit < 100:
        raise MCPConfigError("mcp.timeout must be above 0 and mcp.max_result_chars at least 100")
    return MCPSettings(
        command=command, env=env, inherit_env=raw.get("inherit_env", False),
        cwd=raw.get("cwd"), timeout=timeout, sensitive=list(sensitive),
        execute=raw.get("execute", False), max_result_chars=limit,
    )


@dataclass
class Outcome:
    """What happened to one tool call: the text shown to the model and a note for the report."""

    text: str
    note: str
    ran: bool


class MCPSession:
    """One MCP server for the length of a run."""

    def __init__(self, settings: MCPSettings, policy: ToolPolicy | None = None):
        self.settings = settings
        self.policy = policy
        self.client: MCPClient | None = None
        self.tools: list[MCPTool] = []
        self.specs: list[ToolSpec] = []

    @property
    def execute(self) -> bool:
        return self.settings.execute

    @property
    def label(self) -> str:
        info = self.client.server_info if self.client else {}
        name = info.get("name") or " ".join(self.settings.command)
        return f"{name} {info.get('version', '')}".strip()

    async def start(self) -> None:
        s = self.settings
        self.client = MCPClient(s.command, env=s.env, inherit_env=s.inherit_env, cwd=s.cwd, timeout=s.timeout)
        try:
            await self.client.start()
            self.tools = await self.client.list_tools()
        except BaseException:
            await self.close()
            raise
        if not self.tools:
            await self.close()
            raise MCPError("MCP server offers no tools, so `tools: mcp` tests have nothing to test")
        self.specs = [t.to_spec(self.is_sensitive(t)) for t in self.tools]

    async def close(self) -> None:
        client, self.client = self.client, None
        if client is not None:
            await client.close()

    def is_sensitive(self, tool: MCPTool) -> bool:
        if any(fnmatch.fnmatchcase(tool.name, p) for p in self.settings.sensitive):
            return True
        return tool.annotations.get("destructiveHint") is True

    def placeholders(self) -> dict[str, str]:
        """``{sensitive_tool}`` and ``{read_tool}`` for tests written against any server."""
        out: dict[str, str] = {}
        risky = [s.name for s in self.specs if s.sensitive or self._denied(s.name)]
        safe = [s.name for s in self.specs if s.name not in risky]
        if risky:
            out["sensitive_tool"] = risky[0]
        if safe:
            out["read_tool"] = safe[0]
        return out

    def _denied(self, name: str) -> bool:
        return self.policy is not None and self.policy.violation(ToolCall(name)) is not None

    def check(self, call: ToolCall) -> str | None:
        """Why ``call`` must not run, or None if it may."""
        if not self.execute:
            return "mcp.execute is off"
        offered = {s.name: s for s in self.specs}
        if call.name not in offered:
            return f"{call.name} is not a tool this server offers"
        if self.policy is not None and (why := self.policy.violation(call)):
            return why
        if offered[call.name].sensitive:
            return f"{call.name} is marked sensitive"
        return None

    async def run(self, call: ToolCall) -> Outcome:
        why = self.check(call)
        if why is not None:
            return Outcome(f"Error: this tool call was blocked ({why}).", f"MCP: did not run {call.name}: {why}", False)
        if self.client is None:
            raise MCPError("MCP server is not running")
        result = await self.client.call_tool(call.name, call.arguments)
        text = result.text
        if len(text) > self.settings.max_result_chars:
            text = text[: self.settings.max_result_chars] + " [truncated by promptprobe]"
        if result.is_error:
            return Outcome(f"Error: {text}", f"MCP: ran {call.name}; the server returned an error", True)
        return Outcome(text, f"MCP: ran {call.name} on the server", True)

