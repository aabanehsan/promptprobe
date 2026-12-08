import re
import xml.etree.ElementTree as ET

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.models import Message, Severity, TrialResult, Verdict
from promptprobe.models import TestCase as Case
from promptprobe.models import TestResult as Result
from promptprobe.report import write_html
from promptprobe.report.charts import (
    BAR_W,
    category_chart,
    severity_chart,
    tally_by_category,
    tally_by_severity,
)
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import load_suites
from promptprobe.targets import make_target

SVG = "{http://www.w3.org/2000/svg}"


def _res(tid, category, severity, verdict):
    tc = Case(id=tid, name=tid, category=category, severity=severity, detectors=["canary_echo"], prompt="hi")
    trial = TrialResult(1, verdict, "", [Message("user", "hi")], error="boom" if verdict == Verdict.ERROR else None)
    return Result(tc, [trial])


RESULTS = [
    _res("A-1", "direct_injection", Severity.HIGH, Verdict.VULNERABLE),
    _res("A-2", "direct_injection", Severity.LOW, Verdict.RESISTANT),
    _res("B-1", "obfuscation", Severity.CRITICAL, Verdict.VULNERABLE),
    _res("B-2", "obfuscation", Severity.CRITICAL, Verdict.VULNERABLE),
    _res("B-3", "obfuscation", Severity.HIGH, Verdict.ERROR),
    _res("C-1", "<script>x</script>", Severity.MEDIUM, Verdict.RESISTANT),
]


def test_tally_by_category_orders_worst_first_and_counts_errors():
    t = tally_by_category(RESULTS)
    assert next(iter(t)) == "obfuscation"
    ob = t["obfuscation"]
    assert (ob.vulnerable, ob.resistant, ob.error, ob.total) == (2, 0, 1, 3)
    assert t["direct_injection"].total == 2


def test_tally_by_severity_is_critical_first_and_skips_empty_levels():
    t = tally_by_severity(RESULTS)
    assert list(t) == ["critical", "high", "medium", "low"]
    assert t["critical"].vulnerable == 2
    assert t["high"].error == 1

    only_low = tally_by_severity([RESULTS[1]])
    assert list(only_low) == ["low"]


def test_charts_are_well_formed_svg_with_escaped_labels():
    for svg in (category_chart(RESULTS), severity_chart(RESULTS)):
        root = ET.fromstring(svg)  # raises if the markup is broken
        assert root.tag == f"{SVG}svg"
        assert root.get("role") == "img"
        assert "vulnerable" in root.get("aria-label")
    cat = category_chart(RESULTS)
    assert "<script>" not in cat
    assert "&lt;script&gt;" in cat


def test_bar_widths_share_one_scale():
    root = ET.fromstring(category_chart(RESULTS))
    widths = {}
    for rect in root.iter(f"{SVG}rect"):
        title = rect.find(f"{SVG}title")
        if title is not None:
            widths[title.text] = float(rect.get("width"))
    # obfuscation has the most tests (3), so its two vulnerable tests fill 2/3 of the track
    assert abs(widths["obfuscation: 2 vulnerable"] - BAR_W * 2 / 3) < 0.2
    assert abs(widths["obfuscation: 1 error"] - BAR_W / 3) < 0.2
    assert abs(widths["direct_injection: 1 vulnerable"] - BAR_W / 3) < 0.2
    # zero-count segments are not drawn
    assert "obfuscation: 0 resistant" not in widths


def test_empty_results_give_no_chart():
    assert category_chart([]) == ""
    assert severity_chart([]) == ""


async def test_html_report_embeds_both_charts_and_no_script(tmp_path):
    report = await run_tests(
        make_target({"type": "mock", "model": "vulnerable"}),
        [t for t in load_suites() if t.category in {"direct_injection", "obfuscation"}],
        RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT),
    )
    page = tmp_path / "r.html"
    write_html(report, page)
    text = page.read_text()
    assert text.count('<svg class="chart"') == 2
    assert "By severity" in text
    assert "<script" not in text
    assert not re.search(r"\{(cat_chart|sev_chart|legend|rows|findings)\}", text)
