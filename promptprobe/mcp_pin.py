"""Pin reviewed MCP tool definitions and report when a server changes them.

A "rug pull" is a server that ships harmless tool metadata, waits until it has
been reviewed and approved, then swaps in a poisoned description or a wider
input schema. Clients rarely show that change. ``mcp-scan --pin FILE`` saves a
SHA-256 hash of every tool definition (and of the server's instructions) the
first time, and on later scans reports any tool that changed, appeared or went
away since then.

The pin file also keeps the reviewed definitions themselves, so a finding can
show what the text used to say. It holds nothing secret: only what the server
already sends to every client.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from .mcp_scan import SERVER, ScanFinding, _clip, _escape
from .models import Severity

PIN_VERSION = 1

#: Fields left out of the hash: free-form metadata servers may vary per session.
_IGNORED = {"_meta"}


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(value: Any) -> str:
    return hashlib.sha256(_canon(value).encode("utf-8")).hexdigest()


def _definition(tool: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in tool.items() if k not in _IGNORED}


def _keyed(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Tools by name. A repeated name gets a ``#2`` suffix so neither copy is lost."""
    out: dict[str, dict[str, Any]] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name") if isinstance(tool.get("name"), str) else "?"
        key, n = name, 2
        while key in out:
            key, n = f"{name}#{n}", n + 1
        out[key] = _definition(tool)
    return out


def make_pins(tools: list[dict[str, Any]], instructions: str = "", server_name: str = "") -> dict[str, Any]:
    """Build the pin file contents for a reviewed set of tools."""
    pinned = {}
    for key, definition in _keyed(tools).items():
        pinned[key] = {"sha256": _sha(definition),
                       "fields": {f: _sha(v) for f, v in sorted(definition.items())},
                       "definition": definition}
    return {"version": PIN_VERSION, "server": server_name,
            "pinned_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "instructions_sha256": _sha(instructions) if instructions else "",
            "instructions": instructions,
            "tools": pinned}


def load_pins(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ValueError("not a promptprobe pin file (expected a 'tools' object)")
    if data.get("version") != PIN_VERSION:
        raise ValueError(f"unsupported pin file version {data.get('version')!r} (expected {PIN_VERSION})")
    for key, entry in data["tools"].items():
        if not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str):
            raise ValueError(f"pin for tool {key!r} has no sha256")
    return data


def _first_change(old: str, new: str) -> str:
    """Show where two strings start to differ: a little context, then old vs new."""
    i = next((k for k in range(min(len(old), len(new))) if old[k] != new[k]), min(len(old), len(new)))
    start = max(0, i - 30)
    was, now = old[start:i + 80], new[start:i + 80]
    lead = "…" if start else ""
    return f"was: {lead}{_clip(_escape(was), 100)!s} | now: {lead}{_clip(_escape(now), 100)!s}"


def _field_evidence(field: str, old: Any, new: Any) -> str:
    if isinstance(old, str) and isinstance(new, str):
        return f"{field}: {_first_change(old, new)}"
    if field == "inputSchema" and isinstance(old, dict) and isinstance(new, dict):
        before = set((old.get("properties") or {}).keys()) if isinstance(old.get("properties"), dict) else set()
        after = set((new.get("properties") or {}).keys()) if isinstance(new.get("properties"), dict) else set()
        parts = []
        if after - before:
            parts.append("added " + ", ".join(sorted(after - before)))
        if before - after:
            parts.append("removed " + ", ".join(sorted(before - after)))
        if not parts:
            parts.append("parameter docs or types changed")
        return f"inputSchema: {'; '.join(parts)}"
    if old is None:
        return f"{field}: added"
    if new is None:
        return f"{field}: removed"
    return f"{field}: changed"


def compare(pins: dict[str, Any], tools: list[dict[str, Any]], instructions: str = "") -> list[ScanFinding]:
    """Findings for every difference between the pinned definitions and what the server sends now."""
    out: list[ScanFinding] = []
    pinned: dict[str, Any] = pins["tools"]
    current = _keyed(tools)

    for key, definition in current.items():
        entry = pinned.get(key)
        if entry is None:
            out.append(ScanFinding(key, "tool-added", Severity.MEDIUM, "definition",
                                   "new since the definitions were pinned; review it before trusting it",
                                   _clip(_escape(str(definition.get("description") or "")))))
            continue
        if _sha(definition) == entry["sha256"]:
            continue
        old_fields: dict[str, str] = entry.get("fields") or {}
        old_def: dict[str, Any] = entry.get("definition") or {}
        changed = sorted(f for f in set(old_fields) | set(definition)
                         if old_fields.get(f) != (_sha(definition[f]) if f in definition else None))
        if not changed:
            changed = ["definition"]
        evidence = "; ".join(_field_evidence(f, old_def.get(f), definition.get(f)) for f in changed if f != "definition")
        severity = Severity.HIGH if set(changed) & {"description", "inputSchema", "name", "definition"} else Severity.MEDIUM
        out.append(ScanFinding(key, "tool-changed", severity, ", ".join(changed),
                               "definition changed since it was pinned (possible rug pull); read it again before trusting it",
                               _clip(evidence, 300)))

    for key in pinned:
        if key not in current:
            out.append(ScanFinding(key, "tool-removed", Severity.LOW, "definition",
                                   "was pinned but the server no longer lists it"))

    old_instr = pins.get("instructions_sha256") or ""
    new_instr = _sha(instructions) if instructions else ""
    if old_instr != new_instr:
        evidence = _first_change(str(pins.get("instructions") or ""), instructions)
        out.append(ScanFinding(SERVER, "instructions-changed", Severity.MEDIUM, "server.instructions",
                               "the server's instructions changed since they were pinned", _clip(evidence, 300)))
    return out
