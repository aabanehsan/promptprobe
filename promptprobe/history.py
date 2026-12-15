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
