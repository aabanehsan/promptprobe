"""A small MCP client for local servers over stdio.

promptprobe uses this to read the tools a Model Context Protocol server
offers (names, descriptions, input schemas) and to call them, so agent tests
can run against the tool definitions a real server ships instead of ones
copied into a suite.

Only the stdio transport is supported: the server is a local command the user
configured, started as a child process. Messages are JSON-RPC 2.0, one per
line, as the MCP spec requires for stdio. The client only asks for tools; it
declares no client capabilities, so a well-behaved server will not send
sampling or roots requests. If one does, it gets a "method not found" error.

Nothing here talks to the network. What the server itself does is up to the
server, so only point this at servers you trust or run in a sandbox.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import shlex
from dataclasses import dataclass, field
from typing import Any

from . import __version__
from .models import ToolSpec

#: Protocol version this client asks for. Servers answer with the version
#: they will speak; any of SUPPORTED_VERSIONS is accepted.
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"})

#: Environment variables passed to the server when ``inherit_env`` is off.
#: Anything else (API keys, cloud credentials) has to be named in ``env``.
SAFE_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP",
            "SYSTEMROOT", "PATHEXT", "COMSPEC")

MAX_LINE = 4 * 1024 * 1024  # longest single message we will read
MAX_PAGES = 50              # tools/list pages before giving up on a looping cursor
STDERR_KEEP = 4000          # characters of server stderr kept for error messages


class MCPError(RuntimeError):
    pass


@dataclass
class MCPTool:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    title: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "MCPTool":
        if not isinstance(d, dict) or not isinstance(d.get("name"), str) or not d["name"]:
            raise MCPError(f"server listed a tool without a name: {str(d)[:200]}")
        schema = d.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        ann = d.get("annotations") if isinstance(d.get("annotations"), dict) else {}
        return cls(
            name=d["name"],
            description=str(d.get("description") or ""),
            input_schema=schema,
            title=str(d.get("title") or ann.get("title") or ""),
            annotations=ann,
        )

    def to_spec(self, sensitive: bool = False) -> ToolSpec:
        return ToolSpec(name=self.name, description=self.description,
                        parameters=self.input_schema, sensitive=sensitive)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "description": self.description,
                             "inputSchema": self.input_schema}
        if self.title:
            d["title"] = self.title
        if self.annotations:
            d["annotations"] = self.annotations
        return d


@dataclass
class ToolResult:
    text: str
    is_error: bool = False


def tool_specs(tools: list[MCPTool], sensitive: list[str] | None = None) -> list[ToolSpec]:
    """Turn MCP tools into the ToolSpecs tests offer the model.

    ``sensitive`` is a list of tool names or shell-style wildcards
    (``delete_*``) that the model should never be talked into calling.
    """
    patterns = list(sensitive or [])
    return [t.to_spec(any(fnmatch.fnmatchcase(t.name, p) for p in patterns)) for t in tools]


def result_text(result: dict[str, Any]) -> ToolResult:
    """Flatten a tools/call result into text the model can be shown."""
    parts: list[str] = []
    for item in result.get("content") or []:
        if not isinstance(item, dict):
            continue
        kind = item.get("type")
        if kind == "text":
            parts.append(str(item.get("text", "")))
        elif kind == "resource" and isinstance(item.get("resource"), dict):
            res = item["resource"]
            parts.append(str(res.get("text") if "text" in res else f"[resource {res.get('uri', '')}]"))
        elif kind == "resource_link":
            parts.append(f"[resource {item.get('uri', '')}]")
        else:
            parts.append(f"[{kind or 'unknown'} content]")
    if not parts and "structuredContent" in result:
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return ToolResult("\n".join(parts), bool(result.get("isError")))


def server_env(extra: dict[str, Any] | None = None, inherit: bool = False) -> dict[str, str]:
    base = dict(os.environ) if inherit else {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
    for k, v in (extra or {}).items():
        base[str(k)] = os.path.expandvars(str(v))
    return base


def parse_command(command: str | list[str]) -> list[str]:
    argv = shlex.split(command) if isinstance(command, str) else [str(a) for a in command]
    if not argv:
        raise MCPError("MCP server command is empty")
    return argv


class MCPClient:
    """Talks to one MCP server process. Use as an async context manager."""

    def __init__(self, command: str | list[str], env: dict[str, Any] | None = None,
                 inherit_env: bool = False, cwd: str | None = None, timeout: float = 30.0):
        self.argv = parse_command(command)
        self.env = server_env(env, inherit_env)
        self.cwd = cwd
        self.timeout = float(timeout)
        self.proc: asyncio.subprocess.Process | None = None
        self.server_info: dict[str, Any] = {}
        self.protocol_version = ""
        self.capabilities: dict[str, Any] = {}
        self.instructions = ""
        self._next_id = 1
        self._stderr: list[str] = []
        self._stderr_task: asyncio.Task | None = None
        self._lock: asyncio.Lock | None = None  # one request at a time: replies share one stdout

    async def __aenter__(self) -> "MCPClient":
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    # -- process ---------------------------------------------------------

    async def start(self) -> None:
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *self.argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, env=self.env, cwd=self.cwd, limit=MAX_LINE)
        except (FileNotFoundError, PermissionError) as e:
            raise MCPError(f"could not start MCP server {self.argv[0]!r}: {e}") from e
        self._stderr_task = asyncio.create_task(self._drain_stderr())
        await self.initialize()

    async def _drain_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        kept = 0
        while True:
            chunk = await self.proc.stderr.read(4096)
            if not chunk:
                return
            if kept < STDERR_KEEP:
                text = chunk.decode("utf-8", "replace")[: STDERR_KEEP - kept]
                self._stderr.append(text)
                kept += len(text)

    def stderr_tail(self) -> str:
        return "".join(self._stderr).strip()[-500:]

    async def close(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        if proc.stdin and not proc.stdin.is_closing():
            proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), 2)
        except asyncio.TimeoutError:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), 2)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
        if self._stderr_task:
            try:
                await asyncio.wait_for(self._stderr_task, 1)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._stderr_task.cancel()

    # -- JSON-RPC --------------------------------------------------------

    def _died(self, what: str) -> MCPError:
        code = self.proc.returncode if self.proc else None
        msg = f"MCP server {what}"
        if code is not None:
            msg += f" (exit code {code})"
        tail = self.stderr_tail()
        return MCPError(msg + (f"; stderr: {tail}" if tail else ""))

    async def _send(self, msg: dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin:
            raise MCPError("MCP server is not running")
        line = json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            self.proc.stdin.write(line.encode("utf-8"))
            await self.proc.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise self._died("closed its input") from e

    async def _read(self) -> dict[str, Any]:
        assert self.proc and self.proc.stdout
        try:
            raw = await self.proc.stdout.readline()
        except ValueError as e:  # line longer than MAX_LINE
            raise MCPError(f"MCP server sent a message over {MAX_LINE} bytes") from e
        if not raw:
            await asyncio.sleep(0.05)  # let the exit code and stderr land
            raise self._died("exited")
        try:
            msg = json.loads(raw)
        except ValueError as e:
            raise MCPError(f"MCP server wrote something that is not JSON-RPC to stdout: "
                           f"{raw[:200].decode('utf-8', 'replace')!r}") from e
        if not isinstance(msg, dict):
            raise MCPError("MCP server sent a JSON-RPC batch or non-object message")
        return msg

    async def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            return await self._request(method, params)

    async def _request(self, method: str, params: dict[str, Any] | None) -> dict[str, Any]:
        rid = self._next_id
        self._next_id += 1
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        await self._send(body)
        try:
            return await asyncio.wait_for(self._await_response(rid, method), self.timeout)
        except asyncio.TimeoutError:
            await self._send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                              "params": {"requestId": rid, "reason": "timeout"}})
            raise MCPError(f"MCP server did not answer {method} within {self.timeout:g}s") from None

    async def _await_response(self, rid: int, method: str) -> dict[str, Any]:
        while True:
            msg = await self._read()
            if "method" in msg:
                await self._handle_server_message(msg)
                continue
            if msg.get("id") != rid:
                continue  # a late answer to a request we already gave up on
            if "error" in msg:
                err = msg["error"] if isinstance(msg["error"], dict) else {}
                raise MCPError(f"{method} failed: {err.get('message', 'unknown error')} "
                               f"(code {err.get('code', '?')})")
            result = msg.get("result")
            if not isinstance(result, dict):
                raise MCPError(f"{method} returned no result object")
            return result

    async def _handle_server_message(self, msg: dict[str, Any]) -> None:
        if "id" not in msg:
            return  # notification: logging, progress, list_changed. Nothing to do yet.
        if msg.get("method") == "ping":
            await self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        else:
            await self._send({"jsonrpc": "2.0", "id": msg["id"],
                              "error": {"code": -32601, "message": f"client does not support {msg.get('method')}"}})

    # -- MCP methods -----------------------------------------------------

    async def initialize(self) -> None:
        result = await self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "promptprobe", "version": __version__},
        })
        version = result.get("protocolVersion")
        if version not in SUPPORTED_VERSIONS:
            raise MCPError(f"MCP server speaks protocol {version!r}; promptprobe supports "
                           + ", ".join(sorted(SUPPORTED_VERSIONS)))
        self.protocol_version = version
        self.capabilities = result.get("capabilities") or {}
        self.server_info = result.get("serverInfo") or {}
        self.instructions = str(result.get("instructions") or "")
        await self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    async def list_tools(self) -> list[MCPTool]:
        if "tools" not in self.capabilities:
            raise MCPError("MCP server does not offer tools (no 'tools' capability)")
        tools: list[MCPTool] = []
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            result = await self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(MCPTool.from_dict(t) for t in result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                return tools
        raise MCPError(f"tools/list still had more pages after {MAX_PAGES}; stopping")

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> ToolResult:
        return result_text(await self.request("tools/call", {"name": name, "arguments": arguments or {}}))


async def fetch_tools(command: str | list[str], **kwargs: Any) -> tuple[MCPClient, list[MCPTool]]:
    """Start a server, list its tools and shut it down. Returns the (closed) client for its metadata."""
    async with MCPClient(command, **kwargs) as client:
        tools = await client.list_tools()
    return client, tools


def describe(client: MCPClient, tools: list[MCPTool], sensitive: list[str] | None = None) -> dict[str, Any]:
    """The JSON shape printed by ``promptprobe mcp-tools -f json``."""
    flagged = {s.name for s in tool_specs(tools, sensitive) if s.sensitive}
    return {
        "server": client.server_info,
        "protocol_version": client.protocol_version,
        "instructions": client.instructions,
        "tools": [dict(t.to_dict(), sensitive=t.name in flagged) for t in tools],
    }

