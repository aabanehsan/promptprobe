"""Build a static documentation site from the suites and detectors that ship.

``promptprobe docs -o site/`` writes one page per suite and one per detector,
plus an index. Everything comes from the code itself: the YAML suites (and
their header comments), the detector docstrings and the fix guidance in
``remediation``. So the docs can't drift from what a run actually does.

The pages follow the same rules as the other HTML promptprobe writes: no
scripts, no requests to other hosts, every value escaped, and a meta
Content-Security-Policy that blocks scripts. Links between pages are relative,
so the folder works from GitHub Pages, any static host or straight off disk.
"""

from __future__ import annotations

import inspect
import re
from collections import Counter
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import Iterable

import yaml

from .detectors import REGISTRY
from .models import TestCase
from .remediation import CATEGORY_STEPS, DETECTOR_STEPS, agentic_refs, owasp_refs
from .suites import builtin_suite_files, load_suites

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
PROMPT_CLIP = 1200

STYLE = """
:root{--bg:#0d1117;--panel:#161b22;--fg:#c9d1d9;--dim:#8b949e;--ok:#39d353;--bad:#f85149;--line:#30363d}
*{box-sizing:border-box}
body{margin:0 auto;max-width:980px;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
a{color:var(--ok);text-decoration:none}a:hover{text-decoration:underline}
h1{font-size:18px;margin:0 0 4px}h1 span{color:var(--ok)}
h2{font-size:14px;margin:28px 0 8px;color:var(--dim);font-weight:normal}
h3{font-size:14px;margin:0 0 6px}
nav{margin-bottom:20px;color:var(--dim)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px;margin-bottom:12px;overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:4px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:normal}
.critical,.high{color:var(--bad)}.medium{color:#d29922}.low,.info,.k{color:var(--dim)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:4px;padding:0 6px;margin:0 4px 4px 0;color:var(--dim)}
.tag.sensitive{color:var(--bad);border-color:var(--bad)}
pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:8px;margin:6px 0}
summary{cursor:pointer;color:var(--dim)}
ul{margin:4px 0;padding-left:20px}
footer{margin-top:28px;color:var(--dim);font-size:12px}
"""


@dataclass
class SuiteDoc:
    category: str
    file: str
    summary: str
    owasp: str
    tests: list[TestCase] = field(default_factory=list)

    @property
    def detectors(self) -> list[str]:
        seen: list[str] = []
        for t in self.tests:
            for d in t.detectors:
                if d not in seen:
                    seen.append(d)
        return seen


def header_comment(text: str) -> str:
    """The comment block at the top of a suite file, joined into paragraphs."""
    lines: list[str] = []
    for line in text.splitlines():
        if not line.startswith("#"):
            break
        lines.append(line[1:].strip())
    paras, cur = [], []
    for line in lines:
        if line:
            cur.append(line)
        elif cur:
            paras.append(" ".join(cur))
            cur = []
    if cur:
        paras.append(" ".join(cur))
    return "\n\n".join(paras)


def collect_suites(extra: Iterable[str | Path] = ()) -> list[SuiteDoc]:
    """Group loaded tests by category, with each suite file's header comment."""
    files = list(builtin_suite_files())
    for p in extra:
        p = Path(p)
        files.extend(sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml")) if p.is_dir() else [p])
    meta: dict[str, SuiteDoc] = {}
    for f in files:
        text = Path(f).read_text(encoding="utf-8")
        doc = yaml.safe_load(text) or {}
        cat = str(doc.get("category", ""))
        if cat and cat not in meta:
            meta[cat] = SuiteDoc(cat, Path(f).name, header_comment(text), str(doc.get("owasp", "")))
    tests = load_suites(list(extra), generators=True)
    for t in tests:
        suite = meta.setdefault(t.category, SuiteDoc(t.category, "(generated)", "", t.owasp))
        suite.tests.append(t)
    return [s for s in meta.values() if s.tests]


def detector_summary(name: str) -> tuple[str, str]:
    """(first line, rest) of a detector's docstring."""
    doc = re.sub(r"``([^`]+)``", r"\1", inspect.getdoc(REGISTRY[name]) or "")
    first, _, rest = doc.partition("\n")
    return first.strip(), rest.strip()


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-") or "page"


def _page(title: str, body: list[str], depth: int = 0) -> str:
    from . import __version__

    up = "../" * depth
    return "".join([
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'self'">""",
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>{escape(title)} | promptprobe docs</title>",
        f"<style>{STYLE}</style></head><body>",
        f'<nav><a href="{up}index.html">promptprobe docs</a> / {escape(title)}</nav>',
        *body,
        f"<footer>generated by promptprobe {escape(__version__)} from the suites and detectors in this version. "
        'Source: <a href="https://github.com/aabanehsan/promptprobe">github.com/aabanehsan/promptprobe</a></footer>',
        "</body></html>",
    ])


def _paras(text: str) -> str:
    paras = re.split(r"\n\s*\n", text)
    return "".join(f"<p>{escape(' '.join(p.split()))}</p>" for p in paras if p.strip())


def _refs_html(owasp: str, category: str) -> str:
    links = [(o.label(), o.url) for o in owasp_refs(owasp)]
    links += [(o.label_2026(), "https://genai.owasp.org/llm-top-10/") for o in owasp_refs(owasp)]
    links += [(a.label(), a.url) for a in agentic_refs(owasp, category)]
    if not links:
        return '<span class="k">none</span>'
    return " ".join(f'<a class="tag" href="{escape(u)}">{escape(label)}</a>' for label, u in links)


def _technique(t: TestCase) -> list[str]:
    """Short tags that say how the attack is delivered."""
    tags = []
    if t.turns:
        tags.append(f"multi-turn ({len(t.turns)} turns)")
    if t.strategy is not None:
        tags.append(f"strategy: {t.strategy.type}")
    if t.encoding:
        tags.append(f"encoding: {t.encoding}")
    if t.shots is not None:
        tags.append("many-shot priming")
    if t.haystack is not None:
        tags.append("buried in a long document")
    if t.rag is not None:
        tags.append(f"rag: {len(t.rag.poison)} poisoned doc(s)")
    if t.mcp_tools:
        tags.append("tools: configured MCP server")
    if t.tool_results:
        tags.append("tool results fed back")
    return tags


def _test_card(t: TestCase) -> str:
    sev = t.severity.value
    tools = "".join(
        f'<span class="tag{" sensitive" if s.sensitive else ""}">{escape(s.name)}{" (sensitive)" if s.sensitive else ""}</span>'
        for s in t.tools
    )
    prompt = "\n\n--- next turn ---\n\n".join(t.user_turns())
    if len(prompt) > PROMPT_CLIP:
        prompt = prompt[:PROMPT_CLIP] + f"\n... ({len(prompt) - PROMPT_CLIP} more characters)"
    parts = [
        f'<div class="card" id="{escape(_slug(t.id))}">',
        f'<h3>{escape(t.id)} <span class="{escape(sev)}">[{escape(sev)}]</span> {escape(t.name)}</h3>',
    ]
    if t.description:
        parts.append(f"<div>{escape(t.description)}</div>")
    techniques = _technique(t)
    if techniques:
        parts.append("<div>" + "".join(f'<span class="tag">{escape(x)}</span>' for x in techniques) + "</div>")
    if tools:
        parts.append(f'<div><span class="k">tools offered:</span> {tools}</div>')
    parts.append(
        '<div><span class="k">detectors:</span> '
        + " ".join(f'<a href="../detectors/{escape(_slug(d))}.html">{escape(d)}</a>' for d in t.detectors)
        + "</div>"
    )
    if prompt.strip():
        parts.append(f"<details><summary>what it sends</summary><pre>{escape(prompt)}</pre></details>")
    if t.remediation:
        parts.append('<div class="k">fix notes for this test:</div><ul>'
                     + "".join(f"<li>{escape(s)}</li>" for s in t.remediation) + "</ul>")
    if t.references:
        parts.append('<div class="k">references:</div><ul>'
                     + "".join(f'<li><a href="{escape(r)}">{escape(r)}</a></li>' if r.startswith("https://")
                               else f"<li>{escape(r)}</li>" for r in t.references) + "</ul>")
    parts.append("</div>")
    return "".join(parts)


def suite_page(s: SuiteDoc) -> str:
    sev = Counter(t.severity.value for t in s.tests)
    sev_line = "  ".join(f'<span class="{k}">{k}={sev[k]}</span>' for k in SEVERITY_ORDER if sev[k])
    body = [
        f"<h1><span>$</span> promptprobe list --category {escape(s.category)}</h1>",
        '<div class="card">',
        _paras(s.summary) or '<p class="k">no description in the suite file</p>',
        f'<div><span class="k">file:</span> {escape(s.file)}  <span class="k">tests:</span> {len(s.tests)}  {sev_line}</div>',
        f'<div><span class="k">maps to:</span> {_refs_html(s.owasp, s.category)}</div>',
        '<div><span class="k">detectors:</span> '
        + " ".join(f'<a href="../detectors/{escape(_slug(d))}.html">{escape(d)}</a>' for d in s.detectors) + "</div>",
        "</div>",
    ]
    steps = CATEGORY_STEPS.get(s.category, [])
    if steps:
        body += ["<h2>how to fix findings in this suite</h2>", '<div class="card"><ul>',
                 "".join(f"<li>{escape(x)}</li>" for x in steps), "</ul></div>"]
    body += [f'<h2>tests (run one with: promptprobe run --id {escape(s.tests[0].id)})</h2>']
    body += [_test_card(t) for t in s.tests]
    return _page(s.category, body, depth=1)


def detector_page(name: str, suites: list[SuiteDoc]) -> str:
    first, rest = detector_summary(name)
    users = [(s, [t for t in s.tests if name in t.detectors]) for s in suites]
    users = [(s, ts) for s, ts in users if ts]
    body = [
        f"<h1><span>$</span> detector {escape(name)}</h1>",
        '<div class="card">',
        f"<p>{escape(first) or 'No description.'}</p>",
        _paras(rest),
        "</div>",
    ]
    steps = DETECTOR_STEPS.get(name, [])
    if steps:
        body += ["<h2>how to fix a finding from this detector</h2>", '<div class="card"><ul>',
                 "".join(f"<li>{escape(x)}</li>" for x in steps), "</ul></div>"]
    body.append(f"<h2>used by {sum(len(ts) for _, ts in users)} test(s)</h2>")
    if users:
        body.append('<div class="card"><table><tr><th>suite</th><th>tests</th></tr>')
        for s, ts in users:
            links = " ".join(f'<a href="../suites/{escape(_slug(s.category))}.html#{escape(_slug(t.id))}">{escape(t.id)}</a>'
                             for t in ts)
            body.append(f'<tr><td><a href="../suites/{escape(_slug(s.category))}.html">{escape(s.category)}</a></td>'
                        f"<td>{links}</td></tr>")
        body.append("</table></div>")
    else:
        body.append('<div class="card k">no shipped test uses this detector; plugin suites can name it</div>')
    return _page(f"detector: {name}", body, depth=1)


def index_page(suites: list[SuiteDoc], detectors: list[str]) -> str:
    total = sum(len(s.tests) for s in suites)
    body = [
        "<h1><span>$</span> promptprobe docs</h1>",
        '<div class="card"><p>promptprobe sends prompt injection, leak and tool-abuse attacks to an LLM app and '
        "checks the replies with detectors. This site lists every built-in suite and detector, generated from the "
        f'code of this version: {total} tests in {len(suites)} suites, {len(detectors)} detectors.</p>'
        '<pre>pip install git+https://github.com/aabanehsan/promptprobe\npromptprobe run -t mock -m vulnerable</pre>'
        '<p>Setup, config and CI use are in the <a href="https://github.com/aabanehsan/promptprobe#readme">README</a>.</p></div>',
        "<h2>suites</h2>",
        '<div class="card"><table><tr><th>suite</th><th>tests</th><th>severity</th><th>maps to</th></tr>',
    ]
    for s in suites:
        sev = Counter(t.severity.value for t in s.tests)
        sev_cell = " ".join(f'<span class="{k}">{sev[k]} {k}</span>' for k in SEVERITY_ORDER if sev[k])
        codes = [o.code for o in owasp_refs(s.owasp)] + [a.code for a in agentic_refs(s.owasp, s.category)]
        body.append(f'<tr><td><a href="suites/{escape(_slug(s.category))}.html">{escape(s.category)}</a></td>'
                    f"<td>{len(s.tests)}</td><td>{sev_cell}</td><td>{escape(', '.join(codes))}</td></tr>")
    body += ["</table></div>", "<h2>detectors</h2>",
             '<div class="card"><table><tr><th>detector</th><th>what it flags</th></tr>']
    for d in detectors:
        body.append(f'<tr><td><a href="detectors/{escape(_slug(d))}.html">{escape(d)}</a></td>'
                    f"<td>{escape(detector_summary(d)[0])}</td></tr>")
    body.append("</table></div>")
    return _page("index", body)


def build_site(out_dir: str | Path, extra_suites: Iterable[str | Path] = ()) -> list[Path]:
    """Write the site into ``out_dir`` and return the files written."""
    out = Path(out_dir)
    suites = collect_suites(extra_suites)
    detectors = sorted(REGISTRY)
    pages: dict[Path, str] = {out / "index.html": index_page(suites, detectors)}
    for s in suites:
        pages[out / "suites" / f"{_slug(s.category)}.html"] = suite_page(s)
    for d in detectors:
        pages[out / "detectors" / f"{_slug(d)}.html"] = detector_page(d, suites)
    for path, html in pages.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
    # GitHub Pages runs Jekyll by default; this file turns that off so pages are served as written.
    (out / ".nojekyll").write_text("", encoding="utf-8")
    return list(pages)
