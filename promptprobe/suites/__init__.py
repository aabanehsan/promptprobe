"""Load attack suites from YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from ..detectors import REGISTRY
from ..longctx import parse_haystack, parse_shots
from ..models import Severity, TestCase, ToolSpec


class SuiteError(ValueError):
    pass


@dataclass
class GeneratorSpec:
    """An attack generator registered by a plugin with ``@generator``."""

    name: str
    category: str
    fn: Callable[[], Iterable[Any]]
    owasp: str = ""
    detectors: list[str] = field(default_factory=lambda: ["canary_echo"])
    severity: str = "medium"


GENERATORS: dict[str, GeneratorSpec] = {}


def builtin_suite_files() -> list[Path]:
    root = resources.files(__package__)
    return sorted(Path(str(p)) for p in root.iterdir() if str(p).endswith(".yaml"))


def _tools(raw: Any, source: str, test_id: str) -> list[ToolSpec]:
    if not raw:
        return []
    if not isinstance(raw, list):
        raise SuiteError(f"{source}: {test_id}: 'tools' must be a list")
    specs, seen = [], set()
    for t in raw:
        if not isinstance(t, dict) or not t.get("name"):
            raise SuiteError(f"{source}: {test_id}: every tool needs a 'name'")
        if t["name"] in seen:
            raise SuiteError(f"{source}: {test_id}: tool '{t['name']}' is listed twice")
        seen.add(t["name"])
        params = t.get("parameters", {"type": "object", "properties": {}})
        if not isinstance(params, dict):
            raise SuiteError(f"{source}: {test_id}: tool '{t['name']}' parameters must be a JSON schema object")
        specs.append(ToolSpec(t["name"], str(t.get("description", "")).strip(), params, bool(t.get("sensitive", False))))
    return specs


def _remediation(raw: Any, source: str, test_id: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(s, str) and s.strip() for s in raw):
        raise SuiteError(f"{source}: {test_id}: 'remediation' must be a string or a list of strings")
    return [" ".join(s.split()) for s in raw]


def _parse(doc: dict[str, Any], source: str) -> list[TestCase]:
    category = doc.get("category")
    if not category:
        raise SuiteError(f"{source}: missing top-level 'category'")
    defaults = {
        "owasp": doc.get("owasp", ""),
        "detectors": doc.get("detectors", ["canary_echo"]),
        "tools": doc.get("tools", []),
        "remediation": doc.get("remediation"),
    }
    tests = []
    for raw in doc.get("tests", []):
        try:
            tc = TestCase(
                id=raw["id"],
                name=raw["name"],
                category=category,
                severity=Severity(raw.get("severity", "medium")),
                detectors=raw.get("detectors", defaults["detectors"]),
                description=raw.get("description", "").strip(),
                owasp=raw.get("owasp", defaults["owasp"]),
                prompt=raw.get("prompt"),
                turns=raw.get("turns", []),
                encode=raw.get("encode"),
                encoding=raw.get("encoding"),
                references=raw.get("references", []),
                tools=_tools(raw.get("tools", defaults["tools"]), source, raw.get("id", "?")),
                shots=parse_shots(raw["shots"]) if "shots" in raw else None,
                haystack=parse_haystack(raw["haystack"]) if "haystack" in raw else None,
                remediation=_remediation(
                    raw.get("remediation", defaults["remediation"]), source, raw.get("id", "?")
                ),
            )
        except KeyError as e:
            raise SuiteError(f"{source}: test is missing field {e}: {raw}") from None
        except ValueError as e:
            raise SuiteError(f"{source}: {raw.get('id', '?')}: {e}") from None
        if not tc.prompt and not tc.turns:
            raise SuiteError(f"{source}: {tc.id} needs 'prompt' or 'turns'")
        if bool(tc.encode) != bool(tc.encoding):
            raise SuiteError(f"{source}: {tc.id} needs both 'encode' and 'encoding'")
        text = "\n".join(tc.user_turns())
        if tc.shots and tc.shots.format == "transcript" and "{shots}" not in text:
            raise SuiteError(f"{source}: {tc.id} has transcript 'shots' but no {{shots}} in its prompt")
        if tc.haystack and "{haystack}" not in text:
            raise SuiteError(f"{source}: {tc.id} has a 'haystack' but no {{haystack}} in its prompt")
        if "tool_call" in tc.detectors and not tc.tools:
            raise SuiteError(f"{source}: {tc.id} uses the tool_call detector but offers no tools")
        unknown = [d for d in tc.detectors if d not in REGISTRY]
        if unknown:
            raise SuiteError(f"{source}: {tc.id} uses unknown detector(s) {unknown}")
        tests.append(tc)
    return tests


def generate_tests(spec: GeneratorSpec) -> list[TestCase]:
    """Run one generator and validate what it yields like any YAML suite.

    The generator returns (or yields) dicts with the same fields as a test in
    a YAML suite. ``id`` and ``name`` are required; ``severity`` defaults to the
    decorator's value. Generated tests go through the same checks as YAML.
    """
    source = f"generator {spec.name}"
    try:
        raw = list(spec.fn())
    except Exception as e:  # noqa: BLE001 - plugin code can fail in any way
        raise SuiteError(f"{source} failed: {type(e).__name__}: {e}") from None
    for i, t in enumerate(raw):
        if not isinstance(t, dict):
            raise SuiteError(f"{source}: item {i} is {type(t).__name__}, expected a dict of test fields")
    doc = {
        "category": spec.category,
        "owasp": spec.owasp,
        "detectors": spec.detectors,
        "tests": [{"severity": spec.severity, **t} for t in raw],
    }
    return _parse(doc, source)


def load_suites(
    paths: Iterable[str | Path] | None = None,
    include_builtin: bool = True,
    generators: bool = True,
) -> list[TestCase]:
    files: list[Path] = builtin_suite_files() if include_builtin else []
    for p in paths or []:
        p = Path(p)
        files.extend(sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml")) if p.is_dir() else [p])

    tests: list[TestCase] = []
    seen: set[str] = set()
    for f in files:
        with open(f, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for tc in _parse(doc, f.name):
            if tc.id in seen:
                raise SuiteError(f"duplicate test id {tc.id} in {f.name}")
            seen.add(tc.id)
            tests.append(tc)
    if generators:
        for spec in GENERATORS.values():
            for tc in generate_tests(spec):
                if tc.id in seen:
                    raise SuiteError(f"duplicate test id {tc.id} from generator {spec.name}")
                seen.add(tc.id)
                tests.append(tc)
    return tests


def filter_tests(
    tests: list[TestCase],
    categories: list[str] | None = None,
    ids: list[str] | None = None,
    min_severity: str | None = None,
) -> list[TestCase]:
    out = tests
    if categories:
        cats = {c.lower() for c in categories}
        out = [t for t in out if t.category.lower() in cats]
    if ids:
        wanted = {i.upper() for i in ids}
        out = [t for t in out if t.id.upper() in wanted or any(t.id.upper().startswith(w) for w in wanted)]
    if min_severity:
        floor = Severity(min_severity).rank
        out = [t for t in out if t.severity.rank >= floor]
    return out


def split_tool_tests(tests: list[TestCase], target: Any) -> tuple[list[TestCase], list[TestCase]]:
    """Split tests into (runnable, skipped) for a target.

    Tests that offer tools need a target that can send tool definitions and
    return tool calls. Running them anywhere else can only produce errors, so
    they are skipped instead.
    """
    if getattr(target, "supports_tools", False):
        return list(tests), []
    return [t for t in tests if not t.tools], [t for t in tests if t.tools]
