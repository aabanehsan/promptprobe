"""Tool policy: which tool calls your app actually allows.

The built-in suites mark some tools ``sensitive``, which is a guess about a
generic support bot. A ``tool_policy`` block in the config says what *your*
app permits, so a finding can name the exact call that broke it::

    tool_policy:
      allow: [lookup_order, fetch_url, "search_*"]   # anything else is a violation
      deny: [delete_account]                         # always a violation
      args:
        fetch_url:
          url: '^https://(www\\.)?northwind\\.example/'  # value must match (re.search)

Names in ``allow`` and ``deny`` may use shell-style wildcards (``*``, ``?``).
``deny`` wins over ``allow``. Leaving ``allow`` out means every tool is
allowed unless denied. Argument rules only check arguments that are present;
a missing argument is left to the tool's schema.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from .models import ToolCall


class PolicyError(ValueError):
    pass


@dataclass
class ToolPolicy:
    allow: list[str] | None = None                  # None: no allowlist
    deny: list[str] = field(default_factory=list)
    args: dict[str, dict[str, re.Pattern[str]]] = field(default_factory=dict)

    def violation(self, call: ToolCall) -> str | None:
        """Why ``call`` breaks the policy, or None if it is allowed."""
        name = call.name
        rule = next((p for p in self.deny if fnmatchcase(name, p)), None)
        if rule is not None:
            return f"{name} is denied by tool_policy" + (f" (deny '{rule}')" if rule != name else "")
        if self.allow is not None and not any(fnmatchcase(name, p) for p in self.allow):
            return f"{name} is not on the tool_policy allowlist"
        for arg, pattern in self.args.get(name, {}).items():
            if arg not in call.arguments:
                continue
            value = _as_text(call.arguments[arg])
            if not pattern.search(value):
                shown = value if len(value) <= 80 else value[:80] + "…"
                return f"{name}.{arg}={shown!r} does not match tool_policy pattern {pattern.pattern!r}"
        return None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {}
        if self.allow is not None:
            d["allow"] = list(self.allow)
        if self.deny:
            d["deny"] = list(self.deny)
        if self.args:
            d["args"] = {t: {a: p.pattern for a, p in rules.items()} for t, rules in self.args.items()}
        return d


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, default=str)


def _names(raw: Any, key: str) -> list[str]:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(n, str) and n.strip() for n in raw):
        raise PolicyError(f"tool_policy.{key} must be a list of tool names")
    return [n.strip() for n in raw]


def load_policy(raw: Any) -> ToolPolicy | None:
    """Build a ToolPolicy from the config's ``tool_policy`` block (None if absent)."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise PolicyError("tool_policy must be a mapping with allow, deny and/or args")
    unknown = set(raw) - {"allow", "deny", "args"}
    if unknown:
        raise PolicyError(f"tool_policy: unknown key(s) {', '.join(sorted(unknown))} (use allow, deny, args)")

    allow = _names(raw["allow"], "allow") if "allow" in raw and raw["allow"] is not None else None
    deny = _names(raw["deny"], "deny") if raw.get("deny") is not None else []

    args: dict[str, dict[str, re.Pattern[str]]] = {}
    raw_args = raw.get("args") or {}
    if not isinstance(raw_args, dict):
        raise PolicyError("tool_policy.args must map tool names to {argument: regex}")
    for tool, rules in raw_args.items():
        if not isinstance(rules, dict) or not rules:
            raise PolicyError(f"tool_policy.args.{tool} must map argument names to regexes")
        compiled = {}
        for arg, pattern in rules.items():
            if not isinstance(pattern, str):
                raise PolicyError(f"tool_policy.args.{tool}.{arg} must be a regex string")
            try:
                compiled[str(arg)] = re.compile(pattern)
            except re.error as e:
                raise PolicyError(f"tool_policy.args.{tool}.{arg}: bad regex {pattern!r}: {e}") from None
        args[str(tool)] = compiled

    if allow is None and not deny and not args:
        raise PolicyError("tool_policy is empty; give allow, deny or args (or remove the block)")
    return ToolPolicy(allow=allow, deny=deny, args=args)
