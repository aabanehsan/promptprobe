"""Inline SVG charts for the HTML report.

The charts are plain SVG strings with no JavaScript and no external assets,
so the report stays a single self-contained file that opens offline and is
safe to attach to a ticket. Every bar carries a ``<title>`` tooltip and each
chart has an ``aria-label`` that states the numbers in words.
"""

from __future__ import annotations

import html
from dataclasses import dataclass

from ..models import Severity, TestResult, Verdict

COLORS = {
    "vulnerable": "#f85149",
    "resistant": "#3fb950",
    "error": "#8b949e",
    "track": "#2a313c",
    "text": "#e6edf3",
    "muted": "#8b949e",
}
SEVERITY_COLORS = {
    "critical": "#f85149",
    "high": "#ff7b72",
    "medium": "#d29922",
    "low": "#58a6ff",
}

ROW_H = 26
BAR_H = 14
LABEL_W = 130
BAR_W = 280
COUNT_W = 80
WIDTH = LABEL_W + BAR_W + COUNT_W


@dataclass
class Tally:
    vulnerable: int = 0
    resistant: int = 0
    error: int = 0

    @property
    def total(self) -> int:
        return self.vulnerable + self.resistant + self.error

    def add(self, verdict: Verdict) -> None:
        setattr(self, verdict.value, getattr(self, verdict.value) + 1)


def tally_by_category(results: list[TestResult]) -> dict[str, Tally]:
    """Count verdicts per category, worst category (most vulnerable) first."""
    out: dict[str, Tally] = {}
    for r in results:
        out.setdefault(r.test.category, Tally()).add(r.verdict)
    return dict(sorted(out.items(), key=lambda kv: (-kv[1].vulnerable, -kv[1].total, kv[0])))


def tally_by_severity(results: list[TestResult]) -> dict[str, Tally]:
    """Count verdicts per severity, critical first. Severities with no tests are left out."""
    out: dict[str, Tally] = {}
    for sev in sorted(Severity, key=lambda s: -s.rank):
        rows = [r for r in results if r.test.severity == sev]
        if rows:
            t = Tally()
            for r in rows:
                t.add(r.verdict)
            out[sev.value] = t
    return out


def _svg(rows: int, label: str, body: str) -> str:
    height = rows * ROW_H + 8
    return (
        f'<svg class="chart" role="img" aria-label="{html.escape(label)}" '
        f'viewBox="0 0 {WIDTH} {height}" width="100%" preserveAspectRatio="xMinYMin meet" '
        f'xmlns="http://www.w3.org/2000/svg" font-family="ui-sans-serif,system-ui,sans-serif" font-size="12">'
        f"{body}</svg>"
    )


def _segment(x: float, y: float, w: float, color: str, tip: str) -> str:
    if w <= 0:
        return ""
    return (
        f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{BAR_H}" fill="{color}">'
        f"<title>{html.escape(tip)}</title></rect>"
    )


def _row(i: int, name: str, label_color: str, tally: Tally, scale: int) -> str:
    y = 4 + i * ROW_H
    bar_y = y + (ROW_H - BAR_H) // 2 - 2
    text_y = bar_y + BAR_H - 3
    parts = [
        f'<text x="0" y="{text_y}" fill="{label_color}">{html.escape(name)}</text>',
        f'<rect x="{LABEL_W}" y="{bar_y}" width="{BAR_W}" height="{BAR_H}" rx="3" fill="{COLORS["track"]}"/>',
    ]
    x = float(LABEL_W)
    for key in ("vulnerable", "resistant", "error"):
        n = getattr(tally, key)
        w = BAR_W * n / scale if scale else 0
        parts.append(_segment(x, bar_y, w, COLORS[key], f"{name}: {n} {key}"))
        x += w
    parts.append(
        f'<text x="{LABEL_W + BAR_W + 10}" y="{text_y}" fill="{COLORS["muted"]}">'
        f"{tally.vulnerable}/{tally.total} vuln</text>"
    )
    return "".join(parts)


def _describe(kind: str, tallies: dict[str, Tally]) -> str:
    bits = [f"{k}: {t.vulnerable} of {t.total} vulnerable" for k, t in tallies.items()]
    return f"Tests by {kind}. " + "; ".join(bits) + "." if bits else f"No tests by {kind}."


def category_chart(results: list[TestResult]) -> str:
    """Stacked bar per category: vulnerable, resistant, error. Bars share one scale."""
    tallies = tally_by_category(results)
    if not tallies:
        return ""
    scale = max(t.total for t in tallies.values())
    body = "".join(_row(i, cat, COLORS["text"], t, scale) for i, (cat, t) in enumerate(tallies.items()))
    return _svg(len(tallies), _describe("category", tallies), body)


def severity_chart(results: list[TestResult]) -> str:
    """Stacked bar per severity, critical first, with the label in the severity color."""
    tallies = tally_by_severity(results)
    if not tallies:
        return ""
    scale = max(t.total for t in tallies.values())
    body = "".join(
        _row(i, sev, SEVERITY_COLORS[sev], t, scale) for i, (sev, t) in enumerate(tallies.items())
    )
    return _svg(len(tallies), _describe("severity", tallies), body)


def legend() -> str:
    return "".join(
        f'<span class="key"><i style="background:{COLORS[k]}"></i>{k}</span>'
        for k in ("vulnerable", "resistant", "error")
    )
