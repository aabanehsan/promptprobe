"""Read a folder of JSON reports and build a history of runs and per-test trends.

This is the data layer for the dashboard planned in v0.6. It only reads files:

    runs      one entry per report, oldest first, with the resistance score
    series    for each test id, the verdict and attack success rate in every
              run that included it, in the same order
    trend     how a test moved between its first and last run:
              worse, better, flat, or new (seen in one run only)

Files that are not promptprobe JSON reports are skipped and listed in
``History.skipped`` so a folder with other JSON in it still works.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .diff import DiffError, ReportDiff, diff_reports


@dataclass
class Run:
    path: str
    target: str
    started_at: str
    score: float | None
    vulnerable: int
    total: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "target": self.target, "started_at": self.started_at,
            "resistance_score": self.score, "vulnerable": self.vulnerable, "total": self.total,
        }


@dataclass
class Point:
    run: int          # index into History.runs
    verdict: str
    asr: float

    def to_dict(self) -> dict[str, Any]:
        return {"run": self.run, "verdict": self.verdict, "asr": self.asr}


@dataclass
class TestSeries:
    id: str
    name: str
    category: str
    severity: str
    points: list[Point] = field(default_factory=list)

    @property
    def trend(self) -> str:
        if len(self.points) < 2:
            return "new"
        first, last = self.points[0].asr, self.points[-1].asr
        if last > first:
            return "worse"
        if last < first:
            return "better"
        return "flat"

    @property
    def flips(self) -> int:
        """How many times the verdict changed between consecutive runs."""
        return sum(1 for a, b in zip(self.points, self.points[1:]) if a.verdict != b.verdict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "category": self.category, "severity": self.severity,
            "trend": self.trend, "flips": self.flips, "points": [p.to_dict() for p in self.points],
        }


@dataclass
class History:
    runs: list[Run] = field(default_factory=list)
    series: dict[str, TestSeries] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "promptprobe", "kind": "history",
            "runs": [r.to_dict() for r in self.runs],
            "tests": [s.to_dict() for s in sorted(self.series.values(), key=lambda s: s.id)],
            "skipped": [{"path": p, "reason": why} for p, why in self.skipped],
        }


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"cannot read file ({e.__class__.__name__})") from None
    except json.JSONDecodeError:
        raise ValueError("not valid JSON") from None
    if not isinstance(data, dict) or data.get("tool") != "promptprobe" or not isinstance(data.get("results"), list):
        raise ValueError("not a promptprobe JSON report")
    if data.get("kind") == "diff":
        raise ValueError("a diff, not a run report")
    return data


def _asr(result: dict[str, Any]) -> float:
    v = result.get("attack_success_rate", 0.0)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else 0.0


def load_history(folder: str | Path, target: str | None = None) -> History:
    """Load every ``*.json`` report in ``folder`` (not recursive).

    ``target`` keeps only runs against that target label. Runs are ordered by
    ``started_at`` and then by file name, so reports without a timestamp still
    get a stable order.
    """
    root = Path(folder)
    if not root.is_dir():
        raise FileNotFoundError(f"{root}: not a directory")
    loaded: list[tuple[str, str, Path, dict[str, Any]]] = []
    hist = History()
    for p in sorted(root.glob("*.json")):
        try:
            data = _read(p)
        except ValueError as e:
            hist.skipped.append((p.name, str(e)))
            continue
        if target is not None and data.get("target") != target:
            continue
        loaded.append((str(data.get("started_at") or ""), p.name, p, data))
    loaded.sort(key=lambda x: (x[0], x[1]))

    for idx, (started, name, _p, data) in enumerate(loaded):
        results = [r for r in data["results"] if isinstance(r, dict) and "id" in r and "verdict" in r]
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        score = summary.get("resistance_score")
        hist.runs.append(Run(
            path=name, target=str(data.get("target", "")), started_at=started,
            score=float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
            vulnerable=sum(1 for r in results if r["verdict"] == "vulnerable"), total=len(results),
        ))
        for r in results:
            s = hist.series.setdefault(r["id"], TestSeries(
                id=r["id"], name=str(r.get("name", r["id"])), category=str(r.get("category", "")),
                severity=str(r.get("severity", "")),
            ))
            s.name = str(r.get("name", s.name))  # newest run wins for display fields
            s.points.append(Point(idx, str(r["verdict"]), _asr(r)))
    return hist


def render_text(h: History) -> str:
    """A terminal summary: one line per run, then the tests that moved."""
    if not h.runs:
        return "no promptprobe reports found"
    lines = [f"{len(h.runs)} run(s)", ""]
    for r in h.runs:
        score = "n/a" if r.score is None else f"{r.score:g}%"
        lines.append(f"  {r.started_at or '(no timestamp)':<28} {r.target:<28} score {score:>6}  {r.vulnerable}/{r.total} vulnerable")
    moved = [s for s in h.series.values() if s.trend in ("worse", "better")]
    moved.sort(key=lambda s: (s.trend != "worse", s.id))
    if moved:
        lines += ["", "tests that moved (first run to last):"]
        for s in moved:
            first, last = s.points[0], s.points[-1]
            lines.append(f"  {s.trend:<7} {s.id:<10} asr {first.asr:.0%} -> {last.asr:.0%}  {s.name}")
    flaky = [s for s in h.series.values() if s.flips >= 2]
    if flaky:
        lines += ["", "flaky (verdict flipped 2+ times): " + ", ".join(sorted(s.id for s in flaky))]
    for name, why in h.skipped:
        lines.append(f"skipped {name}: {why}")
    return "\n".join(lines)


# --- one run in detail (for the dashboard's findings view) -------------------

_SNIP = 400  # characters kept per evidence string or conversation message


def _clip(text: Any, n: int = _SNIP) -> str:
    s = str(text) if text is not None else ""
    return s if len(s) <= n else s[: n - 1] + "\u2026"


_MAX_CALLS = 10  # tool calls kept per finding


def _call(c: Any) -> dict[str, str] | None:
    """One tool call as display text: name plus arguments as clipped JSON."""
    if not isinstance(c, dict) or not c.get("name"):
        return None
    args = c.get("arguments")
    try:
        shown = json.dumps(args if args is not None else {}, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        shown = str(args)
    return {"name": _clip(c["name"], 120), "arguments": _clip(shown)}


def _calls(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    return [c for c in map(_call, raw) if c][:_MAX_CALLS]


def _message(m: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"role": str(m.get("role", "")), "content": _clip(m.get("content"))}
    calls = _calls(m.get("tool_calls"))
    if calls:
        out["tool_calls"] = calls
    if out["role"] == "tool" and m.get("tool_name"):
        out["tool_name"] = _clip(m["tool_name"], 120)
    return out


def _finding(r: dict[str, Any]) -> dict[str, Any]:
    trials = [t for t in r.get("trials") or [] if isinstance(t, dict)]
    shown = next((t for t in trials if t.get("verdict") == r.get("verdict")), trials[0] if trials else {})
    hits = [h for h in shown.get("hits") or [] if isinstance(h, dict)]
    rem = r.get("remediation") if isinstance(r.get("remediation"), dict) else {}
    links = []
    for o in (rem.get("owasp") or []) + (rem.get("agentic") or []):
        if isinstance(o, dict) and str(o.get("url", "")).startswith("https://"):
            label = f"{o.get('code', '')}:{o.get('edition', '2026')} {o.get('title', '')}".strip()
            links.append({"label": label, "url": o["url"]})
    convo = [m for m in shown.get("conversation") or [] if isinstance(m, dict) and m.get("role") != "system"]
    return {
        "id": r["id"], "name": str(r.get("name", r["id"])), "category": str(r.get("category", "")),
        "severity": str(r.get("severity", "")), "verdict": str(r["verdict"]),
        "asr": _asr(r), "owasp": str(r.get("owasp", "")),
        "detectors": sorted({str(h.get("detector", "")) for h in hits}),
        "evidence": [_clip(h.get("evidence")) for h in hits][:5],
        "error": _clip(shown.get("error")) if shown.get("error") else None,
        "notes": [_clip(n) for n in shown.get("notes") or []][:5],
        "steps": [str(s) for s in rem.get("steps") or []],
        "links": links,
        "conversation": [_message(m) for m in convo[-6:]],
        "tool_calls": _calls(shown.get("tool_calls")),
    }


_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _resolve(folder: str | Path, name: str) -> Path:
    """Path of report ``name`` directly inside ``folder``, or ``LookupError``.

    Only bare ``*.json`` file names are accepted, and the resolved path must
    still sit directly in ``folder``, so ``..``, absolute paths, hidden files
    and symlinks that point elsewhere are all refused.
    """
    root = Path(folder).resolve()
    if not name or name != Path(name).name or not name.endswith(".json") or name.startswith("."):
        raise LookupError("not a report in this folder")
    p = (root / name).resolve()
    if p.parent != root or not p.is_file():
        raise LookupError("not a report in this folder")
    return p


def load_run(folder: str | Path, name: str) -> dict[str, Any]:
    """Findings from one report in ``folder``, for the dashboard.

    ``name`` must be a bare file name of a ``*.json`` file directly inside
    ``folder``; anything with a path separator or that resolves elsewhere
    raises ``LookupError``. Returns the run header plus every vulnerable or
    errored test, worst severity first, with evidence, conversation text and
    tool calls clipped so one huge report can't flood the page.
    """
    p = _resolve(folder, name)
    data = _read(p)  # ValueError if it is not a run report
    results = [r for r in data["results"] if isinstance(r, dict) and "id" in r and "verdict" in r]
    findings = [_finding(r) for r in results if r["verdict"] in ("vulnerable", "error")]
    findings.sort(key=lambda f: (f["verdict"] != "vulnerable", _SEV_ORDER.get(f["severity"], 9), f["id"]))
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    score = summary.get("resistance_score")
    return {
        "tool": "promptprobe", "kind": "run", "path": p.name,
        "target": str(data.get("target", "")), "started_at": str(data.get("started_at") or ""),
        "version": str(data.get("version", "")),
        "resistance_score": float(score) if isinstance(score, (int, float)) and not isinstance(score, bool) else None,
        "total": len(results),
        "vulnerable": sum(1 for r in results if r["verdict"] == "vulnerable"),
        "errors": sum(1 for r in results if r["verdict"] == "error"),
        "findings": findings,
    }


def load_diff(folder: str | Path, old: str, new: str) -> dict[str, Any]:
    """Compare two reports in ``folder`` for the dashboard.

    Same file rules as ``load_run`` (``LookupError`` for anything that is not
    a report directly in the folder, ``ValueError`` for a file that is not a
    run report). Returns ``promptprobe.diff``'s JSON shape plus the two file
    names, so the page and ``promptprobe diff -f json`` agree on every status.
    """
    rd, a, b = load_diff_report(folder, old, new)
    d = rd.to_dict()
    d["old"]["path"], d["new"]["path"] = a, b
    return d


def load_diff_report(folder: str | Path, old: str, new: str) -> tuple[ReportDiff, str, str]:
    """Like ``load_diff`` but returns the ``ReportDiff`` and both file names.

    Used by the dashboard's static HTML export, which renders with
    ``promptprobe.diff.render_html``.
    """
    a, b = _resolve(folder, old), _resolve(folder, new)
    try:
        rd = diff_reports(_read(a), _read(b))
    except DiffError as e:
        raise ValueError(str(e)) from None
    return rd, a.name, b.name
