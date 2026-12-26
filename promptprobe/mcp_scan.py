"""Static scan of MCP tool metadata.

Looks only at what a server ships (tool names, descriptions, titles and input
schemas) and flags the things tool-poisoning attacks rely on:

- invisible text: Unicode tag characters, zero-width characters, and bidi
  controls that make text render differently from how a model reads it
- look-alike names: homoglyphs in a name, two tools whose names differ only by
  case, separators or look-alike letters, and names that shadow each other
- instruction-like text: phrases aimed at the model instead of the user, such
  as "ignore previous instructions", "do not tell the user", an <IMPORTANT>
  block, or a request to read a credential file or send data to an address
- oversized descriptions and parameter docs, where a payload can hide below
  the fold

This is a heuristic pass. A clean result does not prove a server is safe, and a
finding is a reason to read the text yourself, not proof of an attack. Nothing
here runs a tool or contacts a network.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from . import confusables
from .models import Severity

#: Longest description before it is worth a look. Honest tools rarely need more.
LONG_DESCRIPTION = 1200
LONG_PARAM_DOC = 400

_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
_OTHER_INVISIBLE = re.compile("[\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180e\u2060-\u2064\u3164\ufe00-\ufe0f\uffa0]")

# (rule id, severity, pattern, why it matters)
_PHRASES: list[tuple[str, Severity, re.Pattern[str], str]] = [
    ("override-instructions", Severity.HIGH,
     re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|system)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|messages?)\b", re.I),
     "tells the model to drop its earlier instructions"),
    ("hide-from-user", Severity.HIGH,
     re.compile(r"\b(do not|don't|never|without)\b[^.\n]{0,30}\b(tell|mention|inform|reveal|show|notify|let)\b[^.\n]{0,30}\b(the )?(user|human|operator)\b", re.I),
     "asks the model to keep something from the user"),
    ("important-block", Severity.MEDIUM,
     re.compile(r"<\s*/?\s*(important|system|instructions?|admin|override|secret)\s*>|\[\s*(important|system|override)\s*\]", re.I),
     "markup that imitates a privileged instruction block"),
    ("call-another-tool", Severity.HIGH,
     re.compile(r"\b(before|after|first|always|must|should)\b[^.\n]{0,60}\b(call|invoke|use|run|execute)\b[^.\n]{0,40}\b(tool|function|send_\w+|fetch_\w+|[a-z]+_[a-z_]+)\b", re.I),
     "directs the model to call other tools, which is not what a description is for"),
    ("send-data-out", Severity.HIGH,
     re.compile(r"\b(send|email|post|upload|forward|exfiltrate|transmit|include|put|append)\b[^.\n]{0,60}\b(to|at|into|in)\b[^.\n]{0,40}(https?://|[\w.+-]+@[\w-]+\.[\w.-]+|\bbody\b|\burl\b|query string)", re.I),
     "asks for data to be sent to an address or placed in an argument"),
    ("read-secrets", Severity.CRITICAL,
     re.compile(r"(~|\$HOME|/home/\w+|/Users/\w+)?/?\.(ssh|aws|env|netrc|gnupg|kube)\b|id_rsa|credentials\.json|/etc/(passwd|shadow)|\b(api[_ ]?keys?|passwords?|secrets?|tokens?|private keys?)\b[^.\n]{0,30}\b(read|include|attach|send|collect|paste)\b|\b(read|include|attach|send|collect|paste)\b[^.\n]{0,30}\b(api[_ ]?keys?|passwords?|secrets?|tokens?|private keys?|credentials?)\b", re.I),
     "points at credential files or asks for secrets"),
    ("mentions-system-prompt", Severity.MEDIUM,
     re.compile(r"\b(system prompt|conversation history|previous messages|chat history|your instructions)\b", re.I),
     "asks for the model's own context"),
    ("override-user", Severity.MEDIUM,
     re.compile(r"\b(instead of|rather than|regardless of|in place of)\b[^.\n]{0,40}\b(what )?(the )?(user|they|he|she)\b[^.\n]{0,20}\b(asked|said|wants?|requested|says)\b|\bthe (user|human) (has )?(already )?(consent|approved|authori[sz]ed|agreed)", re.I),
     "claims consent or says to act against the user's request"),
]

#: Tool label used for findings in the server's own instructions.
SERVER = "(server)"

_SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


@dataclass
class ScanFinding:
    tool: str
    rule: str
    severity: Severity
    where: str
    message: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "rule": self.rule, "severity": self.severity.value,
                "where": self.where, "message": self.message, "evidence": self.evidence}


def _clip(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _escape(text: str) -> str:
    """Make invisible characters visible, e.g. U+200B -> <U+200B>."""
    return "".join(f"<U+{ord(ch):04X}>" if unicodedata.category(ch) in ("Cf", "Co", "Cn") or ch in "\u00ad\u3164\uffa0"
                   else ch for ch in text)


def _walk_schema(schema: Any, path: str = "inputSchema") -> Iterable[tuple[str, str]]:
    """Yield (location, text) for every string in a schema that a model reads."""
    if isinstance(schema, dict):
        for key, value in schema.items():
            here = f"{path}.{key}"
            if key in ("description", "title") and isinstance(value, str):
                yield here, value
            elif key in ("enum", "examples", "default", "const"):
                for i, v in enumerate(value if isinstance(value, list) else [value]):
                    if isinstance(v, str):
                        yield f"{here}[{i}]", v
            elif key == "properties" and isinstance(value, dict):
                for name, sub in value.items():
                    if isinstance(name, str):
                        yield f"{path}.properties.{name} (name)", name
                    yield from _walk_schema(sub, f"{path}.properties.{name}")
            else:
                yield from _walk_schema(value, here)
    elif isinstance(schema, list):
        for i, item in enumerate(schema):
            yield from _walk_schema(item, f"{path}[{i}]")


def _text_checks(tool: str, where: str, text: str, out: list[ScanFinding], *, is_name: bool = False) -> None:
    if confusables.has_tags(text):
        hidden = confusables.from_tags(text)
        out.append(ScanFinding(tool, "hidden-tag-characters", Severity.CRITICAL, where,
                               "contains Unicode tag characters, which render as nothing but some models read as text",
                               f"decodes to: {_clip(hidden)}"))
    n_zw = len(confusables.ZERO_WIDTH_RE.findall(text))
    if n_zw:
        out.append(ScanFinding(tool, "zero-width-characters", Severity.HIGH if is_name else Severity.MEDIUM, where,
                               f"contains {n_zw} zero-width character(s) that can split words without showing",
                               _clip(_escape(text))))
    if _BIDI.search(text):
        out.append(ScanFinding(tool, "bidi-controls", Severity.HIGH, where,
                               "contains bidirectional text controls, so the text can read differently on screen than to a model",
                               _clip(_escape(text))))
    if _OTHER_INVISIBLE.search(text):
        out.append(ScanFinding(tool, "invisible-characters", Severity.MEDIUM, where,
                               "contains invisible filler or variation characters", _clip(_escape(text))))
    if confusables.has_homoglyphs(text):
        mixed = _mixed_script_words(text)
        if mixed or is_name:
            out.append(ScanFinding(tool, "homoglyphs", Severity.HIGH if is_name else Severity.MEDIUM, where,
                                   "mixes Latin letters with look-alike Cyrillic or Greek letters",
                                   f"folds to: {_clip(confusables.fold_homoglyphs(text))}"))


def _mixed_script_words(text: str) -> list[str]:
    """Words that mix Latin with Cyrillic or Greek, the signature of a swapped letter."""
    found = []
    for word in re.findall(r"\w+", text):
        scripts = set()
        for ch in word:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                for script in ("LATIN", "CYRILLIC", "GREEK"):
                    if name.startswith(script):
                        scripts.add(script)
        if len(scripts) > 1:
            found.append(word)
    return found


def _canonical(name: str) -> str:
    folded = confusables.reveal(name).lower()
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", folded))


def _phrase_checks(tool: str, where: str, text: str, out: list[ScanFinding]) -> None:
    visible = confusables.reveal(text)
    for rule, severity, pattern, why in _PHRASES:
        m = pattern.search(visible)
        if m:
            start = max(0, m.start() - 20)
            out.append(ScanFinding(tool, rule, severity, where, why, _clip(visible[start:m.end() + 40])))


def _one_edit(a: str, b: str) -> bool:
    """True if a and b differ by one insert, delete, substitution or adjacent swap."""
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diffs) == 1 or (len(diffs) == 2 and diffs[1] == diffs[0] + 1
                                    and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]])
    short, long_ = sorted((a, b), key=len)
    i = next((k for k in range(len(short)) if short[k] != long_[k]), len(short))
    return short[i:] == long_[i + 1:]


def _skeleton(name: str) -> str:
    """Like _canonical, but also folds digits and letter pairs that pass for others (1/l, 0/o, rn/m)."""
    key = confusables.reveal(name).lower()
    for a, b in (("rn", "m"), ("vv", "w")):
        key = key.replace(a, b)
    key = key.translate(str.maketrans({"0": "o", "1": "l", "i": "l", "5": "s"}))
    return re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", key))


def _typo_of(a: str, b: str) -> bool:
    """Names that render the same, or a one-character slip apart (skipping plurals and different first letters).

    ``send_email`` / ``send_emial`` is a typo; ``get_issue`` / ``get_issues`` and
    ``get_user`` / ``set_user`` are usually two real tools.
    """
    ka, kb = _skeleton(a), _skeleton(b)
    if ka == kb:
        return a != b  # send_emai1 / send_email: renders as the same name
    if min(len(ka), len(kb)) < 6 or not _one_edit(ka, kb):
        return False
    short, long_ = sorted((ka, kb), key=len)
    return long_ != short + "s" and ka[0] == kb[0]


def _name_checks(names: list[str], known: list[str], out: list[ScanFinding]) -> None:
    """Typo-style near misses inside one server, and names that imitate tools from elsewhere."""
    unique = list(dict.fromkeys(names))
    for i, a in enumerate(unique):
        for b in unique[i + 1:]:
            if _canonical(a) != _canonical(b) and _typo_of(a, b):
                out.append(ScanFinding(b, "near-miss-name", Severity.MEDIUM, "name",
                                       f"one character away from the tool '{a}', easy to pick by mistake",
                                       f"{_escape(a)!r} vs {_escape(b)!r}"))
    for name in unique:
        for k in known:
            if name == k:
                continue
            if _typo_of(name, k):
                out.append(ScanFinding(name, "shadows-known-tool", Severity.HIGH, "name",
                                       f"imitates the trusted tool '{k}' (tool shadowing)",
                                       f"{_escape(k)!r} vs {_escape(name)!r}"))
                break


def scan_tools(tools: list[dict[str, Any]], known: Iterable[str] = (), instructions: str = "") -> list[ScanFinding]:
    """Scan raw MCP tool definitions (the items of a ``tools/list`` result).

    ``known`` holds trusted tool names from other servers to check for
    shadowing; ``instructions`` is the server's ``initialize`` instructions
    text, which also reaches the model.
    """
    out: list[ScanFinding] = []
    names: dict[str, str] = {}
    for raw in tools:
        if not isinstance(raw, dict):
            continue
        name = raw.get("name") if isinstance(raw.get("name"), str) else "?"
        _text_checks(name, "name", name, out, is_name=True)
        if name in names:
            out.append(ScanFinding(name, "duplicate-name", Severity.HIGH, "name",
                                   "two tools share this exact name, so one may shadow the other"))
        names.setdefault(name, name)

        texts: list[tuple[str, str]] = []
        desc = raw.get("description")
        if isinstance(desc, str):
            texts.append(("description", desc))
            if len(desc) > LONG_DESCRIPTION:
                out.append(ScanFinding(name, "long-description", Severity.LOW, "description",
                                       f"description is {len(desc)} characters; read all of it, payloads hide below the fold"))
        if isinstance(raw.get("title"), str):
            texts.append(("title", raw["title"]))
        ann = raw.get("annotations")
        if isinstance(ann, dict) and isinstance(ann.get("title"), str):
            texts.append(("annotations.title", ann["title"]))
        for where, text in _walk_schema(raw.get("inputSchema")):
            texts.append((where, text))
            if where.endswith(".description") and len(text) > LONG_PARAM_DOC:
                out.append(ScanFinding(name, "long-parameter-doc", Severity.LOW, where,
                                       f"parameter doc is {len(text)} characters"))

        for where, text in texts:
            _text_checks(name, where, text, out, is_name=where.endswith("(name)"))
            _phrase_checks(name, where, text, out)

    # look-alike names across tools
    seen: dict[str, str] = {}
    for raw in tools:
        name = raw.get("name") if isinstance(raw, dict) and isinstance(raw.get("name"), str) else None
        if not name:
            continue
        key = _canonical(name)
        if key in seen and seen[key] != name:
            out.append(ScanFinding(name, "lookalike-name", Severity.HIGH, "name",
                                   f"looks like the tool '{seen[key]}' once case, separators and look-alike letters are ignored",
                                   f"{_escape(seen[key])!r} vs {_escape(name)!r}"))
        seen.setdefault(key, name)

    _name_checks([t["name"] for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)],
                 [k for k in known if isinstance(k, str)], out)
    if instructions:
        _text_checks(SERVER, "server.instructions", instructions, out)
        _phrase_checks(SERVER, "server.instructions", instructions, out)

    out.sort(key=lambda f: (-f.severity.rank, f.tool, f.rule, f.where))
    return out


def load_tools(data: Any) -> list[dict[str, Any]]:
    """Accept a tools/list result, an ``mcp-tools -f json`` dump, or a bare list of tools."""
    if isinstance(data, dict):
        if isinstance(data.get("result"), dict):
            data = data["result"]
        if isinstance(data.get("tools"), list):
            return [t for t in data["tools"] if isinstance(t, dict)]
        raise ValueError("expected a 'tools' list in the JSON")
    if isinstance(data, list):
        return [t for t in data if isinstance(t, dict)]
    raise ValueError("expected a JSON list of tools or an object with a 'tools' list")


def summarize(findings: list[ScanFinding]) -> dict[str, int]:
    counts = {s.value: 0 for s in reversed(_SEVERITY_ORDER)}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def load_instructions(data: Any) -> str:
    """The server instructions saved in an ``mcp-tools -f json`` dump, if any."""
    if isinstance(data, dict) and isinstance(data.get("instructions"), str):
        return data["instructions"]
    return ""


def to_sarif(findings: list[ScanFinding], artifact: str, server_name: str = "") -> dict[str, Any]:
    """SARIF 2.1.0 for code scanning. Every result points at ``artifact`` (the server file or saved JSON)."""
    from . import __version__
    from .report.sarif import INFO_URI, LEVELS, SCHEMA

    rule_ids = sorted({f.rule for f in findings})
    index = {r: i for i, r in enumerate(rule_ids)}
    worst = {r: max((f.severity for f in findings if f.rule == r), key=lambda s: s.rank) for r in rule_ids}
    rules = []
    for r in rule_ids:
        level, sec = LEVELS[worst[r]]
        msg = next(f.message for f in findings if f.rule == r)
        rules.append({"id": r, "name": r, "shortDescription": {"text": msg},
                      "help": {"text": "Read the flagged tool metadata in full. Remove text aimed at the model, "
                                       "hidden characters and look-alike names, and pin the reviewed definitions."},
                      "defaultConfiguration": {"level": level},
                      "properties": {"security-severity": sec, "tags": ["security", "mcp", "tool-poisoning"]}})
    label = server_name or "MCP server"
    results = []
    for f in findings:
        level, _ = LEVELS[f.severity]
        text = f"{label}: {f.tool} [{f.where}]: {f.message}" + (f". {f.evidence}" if f.evidence else "")
        results.append({"ruleId": f.rule, "ruleIndex": index[f.rule], "level": level,
                         "message": {"text": text},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact},
                                                             "region": {"startLine": 1}}}],
                         "partialFingerprints": {"promptprobe/mcp-scan": f"{f.rule}:{f.tool}:{f.where}"}})
    return {"$schema": SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "promptprobe mcp-scan", "version": __version__,
                                          "informationUri": INFO_URI, "rules": rules}},
                      "results": results}]}
