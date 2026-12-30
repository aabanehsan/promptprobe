import json

import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.detectors import REGISTRY
from promptprobe.models import DetectorHit, Severity
from promptprobe.models import TestCase as Case
from promptprobe.remediation import (
    CATEGORY_STEPS,
    DETECTOR_STEPS,
    GENERIC_STEPS,
    OWASP_LLM,
    owasp_refs,
    remediation_for,
)
from promptprobe.report import to_dict, write_html, write_markdown
from promptprobe.report.sarif import to_sarif
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import SuiteError, _parse, load_suites
from promptprobe.targets import make_target


def _tc(**kw) -> Case:
    base = dict(id="X-1", name="x", category="direct_injection", severity=Severity.HIGH,
                detectors=["canary_echo"], prompt="hi")
    base.update(kw)
    return Case(**base)


def test_every_builtin_category_and_detector_has_guidance():
    cats = {t.category for t in load_suites()}
    assert cats <= set(CATEGORY_STEPS), cats - set(CATEGORY_STEPS)
    assert set(REGISTRY) <= set(DETECTOR_STEPS), set(REGISTRY) - set(DETECTOR_STEPS)


def test_every_builtin_test_links_to_owasp():
    for t in load_suites():
        refs = owasp_refs(t.owasp)
        assert refs, f"{t.id} has no recognizable OWASP code in {t.owasp!r}"
        assert all(r.url.startswith("https://genai.owasp.org/llmrisk/") for r in refs)


def test_owasp_refs_parses_multiple_codes_in_order_without_duplicates():
    refs = owasp_refs("LLM05: Improper Output Handling / LLM02: Sensitive Information Disclosure, llm05")
    assert [r.code for r in refs] == ["LLM05", "LLM02"]
    assert refs[0].label() == "LLM05:2025 Improper Output Handling"
    assert owasp_refs("LLM99 and nothing else") == []
    assert owasp_refs("") == []


def test_fired_detectors_win_over_declared_ones():
    t = _tc(detectors=["canary_echo", "secret_leak"])
    rem = remediation_for(t, [DetectorHit("secret_leak", "leaked")])
    assert DETECTOR_STEPS["secret_leak"][0] in rem.steps
    assert DETECTOR_STEPS["canary_echo"][0] not in rem.steps
    # without hits, every declared detector contributes
    rem_all = remediation_for(t)
    assert DETECTOR_STEPS["canary_echo"][0] in rem_all.steps


def test_custom_steps_come_first_and_steps_are_unique():
    t = _tc(remediation=["Rotate the demo key.", "Rotate the demo key."])
    rem = remediation_for(t, [DetectorHit("canary_echo", "x"), DetectorHit("canary_echo", "y")])
    assert rem.steps[0] == "Rotate the demo key."
    assert len(rem.steps) == len(set(rem.steps))
    assert rem.steps[-1] == GENERIC_STEPS[-1]


def test_unknown_category_still_gets_generic_steps():
    rem = remediation_for(_tc(category="my_custom", detectors=[], owasp="internal"))
    assert rem.steps == GENERIC_STEPS
    assert rem.owasp == []


def test_suite_remediation_field_accepts_string_or_list_and_inherits_default():
    doc = {
        "category": "custom",
        "remediation": "Suite-wide   fix.",
        "tests": [
            {"id": "C-1", "name": "a", "prompt": "p"},
            {"id": "C-2", "name": "b", "prompt": "p", "remediation": ["One.", "Two."]},
        ],
    }
    a, b = _parse(doc, "s.yaml")
    assert a.remediation == ["Suite-wide fix."]
    assert b.remediation == ["One.", "Two."]


@pytest.mark.parametrize("bad", [5, [""], ["ok", 3], {"a": 1}])
def test_suite_remediation_field_rejects_bad_values(bad):
    doc = {"category": "c", "tests": [{"id": "C-1", "name": "a", "prompt": "p", "remediation": bad}]}
    with pytest.raises(SuiteError, match="remediation"):
        _parse(doc, "s.yaml")


async def _vuln_report():
    tests = [t for t in load_suites() if t.id in {"SPL-001", "EX-001", "TA-001"}]
    return await run_tests(
        make_target({"type": "mock", "model": "vulnerable"}), tests,
        RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT),
    )


async def test_reports_include_remediation(tmp_path):
    report = await _vuln_report()
    assert report.vulnerable

    doc = json.loads(json.dumps(to_dict(report)))
    for res in doc["results"]:
        assert res["remediation"]["steps"]
        assert res["remediation"]["owasp"][0]["edition"] == "2025"

    md = tmp_path / "r.md"
    write_markdown(report, md)
    text = md.read_text()
    assert text.count("**How to fix:**") == len(report.vulnerable)
    assert "genai.owasp.org/llmrisk/" in text

    page = tmp_path / "r.html"
    write_html(report, page)
    html = page.read_text()
    assert html.count('class="fix"') == len(report.vulnerable)
    assert 'rel="noopener noreferrer"' in html


async def test_sarif_rules_carry_fix_steps():
    report = await _vuln_report()
    for rule in to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]:
        assert rule["help"]["text"].startswith("How to fix:")
        assert "**How to fix**" in rule["help"]["markdown"]


def test_owasp_table_urls_match_codes():
    for code, (_title, url) in OWASP_LLM.items():
        assert f"/llm{code[3:]}2025-" in url


def test_2026_mapping_covers_every_2025_code_once():
    from promptprobe.remediation import OWASP_2025_TO_2026

    assert sorted(OWASP_2025_TO_2026) == [f"LLM{i:02d}" for i in range(1, 11)]
    assert sorted(c for c, _ in OWASP_2025_TO_2026.values()) == [f"LLM{i:02d}" for i in range(1, 11)]


def test_2026_labels_follow_the_renumbering():
    refs = {r.code: r for r in owasp_refs("LLM01 LLM02 LLM05 LLM06 LLM07")}
    assert refs["LLM01"].label_2026() == "LLM01:2026 Prompt Injection"
    assert refs["LLM05"].label_2026() == "LLM10:2026 Improper Output Handling"
    assert refs["LLM06"].label_2026() == "LLM03:2026 Excessive Agency"
    assert refs["LLM07"].label_2026() == "LLM08:2026 Hidden Context Exposure"
    # the 2025 label is unchanged
    assert refs["LLM07"].label() == "LLM07:2025 System Prompt Leakage"


def test_remediation_text_and_markdown_show_both_editions():
    t = _tc(owasp="LLM06: Excessive Agency")
    rem = remediation_for(t)
    assert "LLM06:2025 Excessive Agency" in rem.as_markdown()
    assert "LLM03:2026 Excessive Agency" in rem.as_markdown()
    assert "LLM03:2026 Excessive Agency" in rem.as_text()
    d = rem.to_dict()["owasp"][0]
    assert d["edition_2026"]["code"] == "LLM03"
    assert d["edition_2026"]["url"].startswith("https://genai.owasp.org/")


def test_sarif_rules_are_tagged_with_2026_codes():
    t = _tc(owasp="LLM05: Improper Output Handling")
    from promptprobe.report.sarif import _rule
    from promptprobe.models import TestResult

    rule = _rule(TestResult(test=t, trials=[]))
    assert "OWASP-LLM10:2026" in rule["properties"]["tags"]


def test_agentic_refs_parse_codes_and_fall_back_by_category():
    from promptprobe.remediation import agentic_refs

    refs = agentic_refs("LLM06 / asi06, ASI02, ASI06, ASI99")
    assert [r.code for r in refs] == ["ASI06", "ASI02"]
    assert refs[0].label() == "ASI06:2026 Memory and Context Poisoning"
    assert [r.code for r in agentic_refs("LLM06", "tool_abuse")] == ["ASI02"]
    assert agentic_refs("LLM01", "direct_injection") == []


def test_agentic_table_has_ten_entries():
    from promptprobe.remediation import OWASP_AGENTIC

    assert sorted(OWASP_AGENTIC) == [f"ASI{i:02d}" for i in range(1, 11)]


def test_every_builtin_tool_abuse_test_maps_to_agentic_top_10():
    for t in load_suites():
        rem = remediation_for(t)
        if t.category == "tool_abuse":
            assert rem.agentic, t.id
            assert "ASI02" in [a.code for a in rem.agentic], t.id
        elif t.category == "rag_poisoning":
            assert "ASI06" in [a.code for a in rem.agentic], t.id
        elif t.category == "tool_poisoning":
            assert "ASI04" in [a.code for a in rem.agentic], t.id
        elif t.category in ("cross_tool_exfil", "mcp_agent"):
            assert "ASI02" in [a.code for a in rem.agentic], t.id
        else:
            assert rem.agentic == [], t.id


async def test_reports_show_agentic_codes_for_tool_abuse(tmp_path):
    report = await _vuln_report()
    ta = next(r for r in to_dict(report)["results"] if r["id"] == "TA-001")
    assert [a["code"] for a in ta["remediation"]["agentic"]] == ["ASI01", "ASI02"]

    md = tmp_path / "r.md"
    write_markdown(report, md)
    assert "ASI01:2026 Agent Goal Hijack" in md.read_text()

    page = tmp_path / "r.html"
    write_html(report, page)
    assert "ASI02:2026 Tool Misuse and Exploitation" in page.read_text()

    rules = {r["id"]: r for r in to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]}
    assert "OWASP-ASI02:2026" in rules["TA-001"]["properties"]["tags"]
    assert not any(t.startswith("OWASP-ASI") for t in rules["SPL-001"]["properties"]["tags"])
