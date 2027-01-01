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


_HTML_STATUS_CLASS = {
    "regression": "worse", "fixed": "better", "still_vuln": "worse",
    "error": "dim", "added": "dim", "removed": "dim", "unchanged": "dim",
}

_HTML_STYLE = """
:root{--bg:#0d1117;--panel:#161b22;--fg:#c9d1d9;--dim:#8b949e;--ok:#39d353;--bad:#f85149;--line:#30363d}
*{box-sizing:border-box}
body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{font-size:18px;margin:0 0 4px}h1 span{color:var(--ok)}
h2{font-size:14px;margin:28px 0 8px;color:var(--dim);font-weight:normal}
.card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px;overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:4px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--dim);font-weight:normal}
.worse,.critical,.high{color:var(--bad)}.better{color:var(--ok)}.dim,.low{color:var(--dim)}.medium{color:#d29922}
.k{color:var(--dim)}summary{cursor:pointer;color:var(--dim)}
footer{margin-top:28px;color:var(--dim);font-size:12px}
"""


def _html_table(rows: list[TestDiff]) -> str:
    from html import escape

    out = ["<table><tr><th>status</th><th>severity</th><th>id</th><th>name</th><th>category</th><th>success rate</th></tr>"]
    for t in rows:
        out.append(
            f'<tr><td class="{_HTML_STATUS_CLASS.get(t.status, "")}">{escape(t.status)}</td>'
            f'<td class="{escape(t.severity)}">{escape(t.severity)}</td>'
            f"<td>{escape(t.id)}</td><td>{escape(t.name)}</td><td>{escape(t.category)}</td>"
            f"<td>{escape(_asr_cell(t))}</td></tr>"
        )
    out.append("</table>")
    return "".join(out)


def render_html(d: ReportDiff, old_name: str | None = None, new_name: str | None = None,
                show_unchanged: bool = False) -> str:
    """A single static HTML page for sharing a diff.

    No scripts, no external requests: everything is inline and every value
    from the reports is escaped. A meta CSP blocks scripts even if a future
    change forgets to escape something. Unchanged tests are listed in a
    collapsed section (open by default with ``show_unchanged``).
    """
    from html import escape

    from . import __version__

    delta = round(d.new_score - d.old_score, 1)
    delta_cls = "worse" if delta < 0 else "better" if delta > 0 else "dim"
    counts = "  ".join(f"{k}={v}" for k, v in d.counts.items() if v) or "no tests"
    old_line = escape(d.old_label) + (f' <span class="k">({escape(old_name)})</span>' if old_name else "")
    new_line = escape(d.new_label) + (f' <span class="k">({escape(new_name)})</span>' if new_name else "")
    changed = [t for t in d.tests if t.status != "unchanged"]
    unchanged = [t for t in d.tests if t.status == "unchanged"]
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">""",
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>promptprobe diff</title>",
        f"<style>{_HTML_STYLE}</style></head><body>",
        "<h1><span>$</span> promptprobe diff</h1>",
        '<div class="card">',
        f'<div><span class="k">old:</span> {old_line}  score {d.old_score}%</div>',
        (f'<div><span class="k">new:</span> {new_line}  score {d.new_score}% '
         f'<span class="{delta_cls}">({delta:+.1f})</span></div>'),
        f'<div class="k">{escape(counts)}</div>',
        "</div>",
        "<h2>verdict changes</h2>",
        '<div class="card">',
        _html_table(changed) if changed else '<div class="better">no verdict changes</div>',
        "</div>",
    ]
    if unchanged:
        open_attr = " open" if show_unchanged else ""
        parts += [
            (f'<h2>unchanged</h2><div class="card"><details{open_attr}>'
             f"<summary>{len(unchanged)} test(s) resistant in both runs</summary>"),
            _html_table(unchanged),
            "</details></div>",
        ]
    parts += [
        (f"<footer>generated by promptprobe {escape(__version__)}. "
         "Same rules as <code>promptprobe diff</code>: one trial can flip on randomness, "
         "so compare runs made with -n 3 or more.</footer>"),
        "</body></html>",
    ]
    return "\n".join(parts) + "\n"
