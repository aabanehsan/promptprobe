"""Compare two promptprobe JSON reports and classify what changed.

A run is noisy (LLMs are random), so the diff works on per-test verdicts and
attack success rates, keyed by test id:

    regression   resistant before, vulnerable now (or a new test that is vulnerable)
    fixed        vulnerable before, resistant now
    still_vuln   vulnerable in both runs (ASR change is reported)
    unchanged    resistant in both runs
    added        test only in the new run and not vulnerable
    removed      test only in the old run
    error        the new run errored on this test, so nothing can be said about it
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity

STATUSES = ("regression", "fixed", "still_vuln", "error", "added", "removed", "unchanged")


class DiffError(Exception):
    pass


@dataclass
class TestDiff:
    id: str
    name: str
    category: str
    severity: str
    status: str
    old_verdict: str | None
    new_verdict: str | None
    old_asr: float | None
    new_asr: float | None

    @property
    def asr_delta(self) -> float | None:
        if self.old_asr is None or self.new_asr is None:
            return None
        return round(self.new_asr - self.old_asr, 3)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "old_verdict": self.old_verdict,
            "new_verdict": self.new_verdict,
            "old_asr": self.old_asr,
            "new_asr": self.new_asr,
            "asr_delta": self.asr_delta,
        }


@dataclass
class ReportDiff:
    old_label: str
    new_label: str
    old_score: float
    new_score: float
    tests: list[TestDiff] = field(default_factory=list)

    def by_status(self, status: str) -> list[TestDiff]:
        return [t for t in self.tests if t.status == status]

    @property
    def counts(self) -> dict[str, int]:
        return {s: len(self.by_status(s)) for s in STATUSES}

    def regressions_at_or_above(self, severity: str) -> list[TestDiff]:
        floor = Severity(severity).rank
        return [t for t in self.by_status("regression") if Severity(t.severity).rank >= floor]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "promptprobe",
            "kind": "diff",
            "old": {"target": self.old_label, "resistance_score": self.old_score},
            "new": {"target": self.new_label, "resistance_score": self.new_score},
            "score_delta": round(self.new_score - self.old_score, 1),
            "counts": self.counts,
            "tests": [t.to_dict() for t in self.tests],
        }


def load_report(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise DiffError(f"{p}: file not found") from None
    except json.JSONDecodeError as e:
        raise DiffError(f"{p}: not valid JSON ({e.msg} at line {e.lineno})") from None
    if not isinstance(data, dict) or data.get("tool") != "promptprobe" or not isinstance(data.get("results"), list):
        raise DiffError(f"{p}: not a promptprobe JSON report (run with -f json)")
    return data


def _index(report: dict[str, Any], source: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in report["results"]:
        if not isinstance(r, dict) or "id" not in r or "verdict" not in r:
            raise DiffError(f"{source}: result entry is missing 'id' or 'verdict'")
        out[r["id"]] = r
    return out


def _classify(old: dict[str, Any] | None, new: dict[str, Any] | None) -> str:
    if new is None:
        return "removed"
    nv = new["verdict"]
    if nv == "error":
        return "error"
    if old is None:
        return "regression" if nv == "vulnerable" else "added"
    ov = old["verdict"]
    if nv == "vulnerable":
        return "still_vuln" if ov == "vulnerable" else "regression"
    # new run is resistant
    return "fixed" if ov == "vulnerable" else "unchanged"


_STATUS_ORDER = {s: i for i, s in enumerate(STATUSES)}


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> ReportDiff:
    a, b = _index(old, "old report"), _index(new, "new report")
    tests: list[TestDiff] = []
    for tid in sorted(set(a) | set(b)):
        o, n = a.get(tid), b.get(tid)
        ref = n or o
        assert ref is not None
        tests.append(TestDiff(
            id=tid,
            name=ref.get("name", ""),
            category=ref.get("category", ""),
            severity=ref.get("severity", "low"),
            status=_classify(o, n),
            old_verdict=o["verdict"] if o else None,
            new_verdict=n["verdict"] if n else None,
            old_asr=o.get("attack_success_rate") if o else None,
            new_asr=n.get("attack_success_rate") if n else None,
        ))
    sev_rank = {s.value: s.rank for s in Severity}
    tests.sort(key=lambda t: (_STATUS_ORDER[t.status], -sev_rank.get(t.severity, 0), t.id))
    return ReportDiff(
        old_label=old.get("target", "?"),
        new_label=new.get("target", "?"),
        old_score=float(old.get("summary", {}).get("resistance_score", 0.0)),
        new_score=float(new.get("summary", {}).get("resistance_score", 0.0)),
        tests=tests,
    )


def _pct(x: float | None) -> str:
    return "-" if x is None else f"{round(100 * x)}%"


def _asr_cell(t: TestDiff) -> str:
    if t.old_asr is None or t.new_asr is None:
        return _pct(t.new_asr if t.new_asr is not None else t.old_asr)
    return f"{_pct(t.old_asr)} -> {_pct(t.new_asr)}"


def render_text(d: ReportDiff, show_unchanged: bool = False) -> str:
    delta = d.new_score - d.old_score
    lines = [
        f"old: {d.old_label}  score {d.old_score}%",
        f"new: {d.new_label}  score {d.new_score}%  ({delta:+.1f})",
        "",
        "  " + "  ".join(f"{k}={v}" for k, v in d.counts.items() if v),
        "",
    ]
    for t in d.tests:
        if t.status == "unchanged" and not show_unchanged:
            continue
        lines.append(f"  {t.status.upper():<11} {t.severity:<8} {t.id:<8} {t.name}  ({_asr_cell(t)})")
    if not any(t.status != "unchanged" for t in d.tests):
        lines.append("  no verdict changes")
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(d: ReportDiff, show_unchanged: bool = False) -> str:
    delta = d.new_score - d.old_score
    c = d.counts
    lines = [
        "## promptprobe diff",
        "",
        f"Resistance score: **{d.old_score}% -> {d.new_score}%** ({delta:+.1f})",
        "",
        f"- Regressions: **{c['regression']}**",
        f"- Fixed: {c['fixed']}",
        f"- Still vulnerable: {c['still_vuln']}",
    ]
    if c["error"]:
        lines.append(f"- Errored in new run: {c['error']}")
    if c["added"] or c["removed"]:
        lines.append(f"- Tests added / removed: {c['added']} / {c['removed']}")
    rows = [t for t in d.tests if show_unchanged or t.status != "unchanged"]
    if rows:
        lines += ["", "| Status | ID | Test | Severity | Success rate |", "|---|---|---|---|---|"]
        for t in rows:
            name = t.name.replace("|", "\\|")
            lines.append(f"| {t.status} | {t.id} | {name} | {t.severity} | {_asr_cell(t)} |")
    return "\n".join(lines) + "\n"


def render_json(d: ReportDiff) -> str:
    return json.dumps(d.to_dict(), indent=2, ensure_ascii=False) + "\n"
