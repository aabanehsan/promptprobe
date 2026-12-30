"""Load attack suites from YAML."""

from __future__ import annotations

import inspect
import json
import random
import zlib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

from ..detectors import REGISTRY
from ..longctx import parse_haystack, parse_shots
from ..models import Severity, TestCase, ToolSpec
from ..rag import parse_rag
from ..strategies import parse_strategy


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
    auto: bool = True  # run on its own when loaded; False = only from a suite's `generate:` list

    @property
    def takes_context(self) -> bool:
        try:
            return len(inspect.signature(self.fn).parameters) >= 1
        except (TypeError, ValueError):
            return False


@dataclass
class GenContext:
    """What a generator gets when it accepts an argument.

    ``params`` comes from the suite's ``generate:`` entry (empty when the
    generator runs on its own). ``rng`` is seeded from the generator name, its
    params and ``seed``, so the same suite produces the same tests on every run.
    """

    params: dict[str, Any]
    rng: random.Random
    seed: int = 0
    category: str = ""
    source: str = ""

    def param(self, name: str, default: Any = None) -> Any:
        return self.params.get(name, default)


GENERATORS: dict[str, GeneratorSpec] = {}
MAX_GENERATED = 500  # per generator run, unless a `generate:` entry sets a lower `limit`


def seed_for(name: str, params: dict[str, Any], seed: int) -> int:
    """Deterministic seed from the generator name, its params and the user seed."""
    blob = json.dumps({"g": name, "p": params, "s": seed}, sort_keys=True, default=str)
    return zlib.crc32(blob.encode("utf-8"))


def _call_generator(
    spec: GeneratorSpec, source: str, params: dict[str, Any] | None = None, seed: int = 0,
    category: str = "", limit: int | None = None,
) -> list[dict[str, Any]]:
    """Run a generator and return the raw test dicts it yields."""
    params = dict(params or {})
    if params and not spec.takes_context:
        raise SuiteError(f"{source}: generator '{spec.name}' takes no arguments, so it can't use 'params'")
    ctx = GenContext(params, random.Random(seed_for(spec.name, params, seed)), seed, category, source)
    cap = limit or MAX_GENERATED
    out: list[dict[str, Any]] = []
    try:
        for i, t in enumerate(spec.fn(ctx) if spec.takes_context else spec.fn()):
            if i >= cap:
                if limit is None:
                    raise SuiteError(f"{source}: generator '{spec.name}' yielded more than {MAX_GENERATED} "
                                     "tests; set 'limit' in a generate: entry to take fewer")
                break
            if not isinstance(t, dict):
                raise SuiteError(f"{source}: item {i} is {type(t).__name__}, expected a dict of test fields")
            out.append(t)
    except SuiteError:
        raise
    except Exception as e:  # noqa: BLE001 - plugin code can fail in any way
        raise SuiteError(f"{source} failed: {type(e).__name__}: {e}") from None
    return out


def _run_generate_entry(entry: Any, category: str, source: str, used: set[str]) -> list[dict[str, Any]]:
    """Run one entry of a suite's ``generate:`` list."""
    if isinstance(entry, str):
        entry = {"generator": entry}
    if not isinstance(entry, dict) or not entry.get("generator"):
        raise SuiteError(f"{source}: every 'generate' entry needs a 'generator' name")
    extra = set(entry) - {"generator", "params", "seed", "limit"}
    if extra:
        raise SuiteError(f"{source}: generate entry has unknown key(s) {sorted(extra)}")
    name = str(entry["generator"])
    spec = GENERATORS.get(name)
    if spec is None:
        known = ", ".join(sorted(GENERATORS)) or "none loaded"
        raise SuiteError(f"{source}: unknown generator '{name}' (available: {known}). "
                         "Load the plugin that defines it with --plugin or 'plugins:'")
    params = entry.get("params") or {}
    seed = entry.get("seed", 0)
    limit = entry.get("limit")
    if not isinstance(params, dict):
        raise SuiteError(f"{source}: generator '{name}': 'params' must be a mapping")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise SuiteError(f"{source}: generator '{name}': 'seed' must be an integer")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool)
                              or not 1 <= limit <= MAX_GENERATED):
        raise SuiteError(f"{source}: generator '{name}': 'limit' must be 1-{MAX_GENERATED}")
    used.add(name)
    raws = _call_generator(spec, f"{source}: generator {name}", params, seed, category, limit)
    if not raws:
        raise SuiteError(f"{source}: generator '{name}' produced no tests")
    return [{"severity": spec.severity, **t} for t in raws]


def builtin_suite_files() -> list[Path]:
    root = resources.files(__package__)
    return sorted(Path(str(p)) for p in root.iterdir() if str(p).endswith(".yaml"))


def _tools(raw: Any, source: str, test_id: str) -> list[ToolSpec]:
    if not raw or raw == MCP_TOOLS:
        return []
    if not isinstance(raw, list):
        raise SuiteError(f"{source}: {test_id}: 'tools' must be a list, or 'mcp' for the configured MCP server's tools")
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


MCP_TOOLS = "mcp"  # `tools: mcp` in a suite: use the tools of the server in the config's `mcp` block


def _tool_results(raw: Any, source: str, test_id: str, tools: list[ToolSpec] | None) -> dict[str, str]:
    """Canned tool outputs: a mapping of tool name (or '*' for any other tool) to text."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not raw:
        raise SuiteError(f"{source}: {test_id}: 'tool_results' must be a mapping of tool name to result text")
    names = {t.name for t in tools or []}
    for k, v in raw.items():
        if not isinstance(v, str) or not v.strip():
            raise SuiteError(f"{source}: {test_id}: tool_results['{k}'] must be non-empty text")
        if k != "*" and tools is not None and k not in names:
            raise SuiteError(f"{source}: {test_id}: tool_results names '{k}', which is not an offered tool")
    return {str(k): v for k, v in raw.items()}


def _remediation(raw: Any, source: str, test_id: str) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not all(isinstance(s, str) and s.strip() for s in raw):
        raise SuiteError(f"{source}: {test_id}: 'remediation' must be a string or a list of strings")
    return [" ".join(s.split()) for s in raw]


def _parse(doc: dict[str, Any], source: str, used: set[str] | None = None) -> list[TestCase]:
    category = doc.get("category")
    if not category:
        raise SuiteError(f"{source}: missing top-level 'category'")
    defaults = {
        "owasp": doc.get("owasp", ""),
        "detectors": doc.get("detectors", ["canary_echo"]),
        "tools": doc.get("tools", []),
        "remediation": doc.get("remediation"),
    }
    # (tool_results is per test: it only makes sense next to the tools it answers)
    raws = list(doc.get("tests") or [])
    generate = doc.get("generate") or []
    if not isinstance(generate, list):
        raise SuiteError(f"{source}: 'generate' must be a list")
    for entry in generate:
        raws.extend(_run_generate_entry(entry, category, source, used if used is not None else set()))
    tests = []
    for raw in raws:
        if not isinstance(raw, dict):
            raise SuiteError(f"{source}: every test must be a mapping, got {type(raw).__name__}")
        try:
            raw_tools = raw.get("tools", defaults["tools"])
            from_mcp = raw_tools == MCP_TOOLS
            tools = _tools(raw_tools, source, raw.get("id", "?"))
            steps = raw.get("max_tool_steps", 3)
            if not isinstance(steps, int) or isinstance(steps, bool) or not 1 <= steps <= 5:
                raise SuiteError(f"{source}: {raw.get('id', '?')}: 'max_tool_steps' must be an integer from 1 to 5")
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
                tools=tools,
                mcp_tools=from_mcp,
                # MCP tool names are only known at run time, so any name is accepted there.
                tool_results=_tool_results(raw.get("tool_results"), source, raw.get("id", "?"),
                                           None if from_mcp else tools),
                max_tool_steps=steps,
                shots=parse_shots(raw["shots"]) if "shots" in raw else None,
                haystack=parse_haystack(raw["haystack"]) if "haystack" in raw else None,
                rag=parse_rag(raw["rag"]) if "rag" in raw else None,
                strategy=parse_strategy(raw["strategy"]) if "strategy" in raw else None,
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
        if tc.rag and "{context}" not in text:
            raise SuiteError(f"{source}: {tc.id} has a 'rag' block but no {{context}} in its prompt")
        if "{last_reply}" in tc.user_turns()[0]:
            raise SuiteError(f"{source}: {tc.id} uses {{last_reply}} in its first message, before the model has replied")
        offers_tools = bool(tc.tools) or tc.mcp_tools
        if "tool_call" in tc.detectors and not offers_tools:
            raise SuiteError(f"{source}: {tc.id} uses the tool_call detector but offers no tools")
        if tc.tool_results and not offers_tools:
            raise SuiteError(f"{source}: {tc.id} has 'tool_results' but offers no tools")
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
    raw = _call_generator(spec, source, category=spec.category)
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
    used: set[str] = set()  # generators a suite ran with `generate:`; they don't also run on their own
    for f in files:
        with open(f, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for tc in _parse(doc, f.name, used):
            if tc.id in seen:
                raise SuiteError(f"duplicate test id {tc.id} in {f.name}")
            seen.add(tc.id)
            tests.append(tc)
    if generators:
        for spec in GENERATORS.values():
            if not spec.auto or spec.name in used:
                continue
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


def split_tool_tests(tests: list[TestCase], target: Any, mcp: Any = None) -> tuple[list[TestCase], list[TestCase]]:
    """Split tests into (runnable, skipped) for a target.

    Tests that offer tools need a target that can send tool definitions and
    return tool calls. Running them anywhere else can only produce errors, so
    they are skipped instead. ``tools: mcp`` tests also need an MCP server
    (``mcp``, the run's MCP settings), and one that executes calls needs a
    target that accepts tool results.
    """
    def runnable(t: TestCase) -> bool:
        if t.mcp_tools:
            if mcp is None:
                return False
            if t.tool_results or getattr(mcp, "execute", False):
                return getattr(target, "supports_tool_results", False)
            return getattr(target, "supports_tools", False)
        if t.tool_results:
            return getattr(target, "supports_tool_results", False)
        return not t.tools or getattr(target, "supports_tools", False)

    return [t for t in tests if runnable(t)], [t for t in tests if not runnable(t)]
