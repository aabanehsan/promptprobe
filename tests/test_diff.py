import json

import pytest

from promptprobe.cli import main
from promptprobe.diff import DiffError, diff_reports, load_report, render_markdown, render_text


def _result(tid, verdict, asr=0.0, severity="high", name=None):
    return {"id": tid, "name": name or f"test {tid}", "category": "cat", "severity": severity,
            "verdict": verdict, "attack_success_rate": asr, "trials": []}


def _report(results, score=0.0, target="mock:test"):
    return {"tool": "promptprobe", "version": "0.1.0", "target": target,
            "summary": {"resistance_score": score}, "results": results}


OLD = _report([
    _result("A-1", "resistant"),
    _result("A-2", "vulnerable", 1.0),
    _result("A-3", "vulnerable", 0.5),
    _result("A-4", "resistant", severity="low"),
    _result("A-5", "resistant"),
    _result("GONE", "resistant"),
], score=66.7)

NEW = _report([
    _result("A-1", "vulnerable", 0.33),   # regression (high)
    _result("A-2", "resistant"),          # fixed
    _result("A-3", "vulnerable", 1.0),    # still vulnerable, worse
    _result("A-4", "vulnerable", 1.0, severity="low"),  # regression (low)
    _result("A-5", "error"),              # errored
    _result("NEW-1", "vulnerable", 1.0, severity="critical"),  # new test, vulnerable
    _result("NEW-2", "resistant"),        # new test, fine
], score=40.0)


def test_classification():
    d = diff_reports(OLD, NEW)
    status = {t.id: t.status for t in d.tests}
    assert status == {
        "A-1": "regression", "A-2": "fixed", "A-3": "still_vuln", "A-4": "regression",
        "A-5": "error", "NEW-1": "regression", "NEW-2": "added", "GONE": "removed",
    }
    assert d.counts["regression"] == 3
    a3 = next(t for t in d.tests if t.id == "A-3")
    assert a3.asr_delta == 0.5


def test_regressions_sorted_first_by_severity():
    d = diff_reports(OLD, NEW)
    assert [t.id for t in d.tests[:3]] == ["NEW-1", "A-1", "A-4"]


def test_severity_floor():
    d = diff_reports(OLD, NEW)
    assert {t.id for t in d.regressions_at_or_above("high")} == {"NEW-1", "A-1"}
    assert {t.id for t in d.regressions_at_or_above("critical")} == {"NEW-1"}
    assert len(d.regressions_at_or_above("low")) == 3


def test_identical_reports_have_no_changes():
    d = diff_reports(OLD, OLD)
    assert d.counts["regression"] == 0 and d.counts["fixed"] == 0
    assert "no verdict changes" not in render_text(d)  # still_vuln rows exist
    clean = _report([_result("X", "resistant")])
    assert "no verdict changes" in render_text(diff_reports(clean, clean))


def test_text_hides_unchanged_unless_asked():
    old = _report([_result("SAME", "resistant"), _result("B", "resistant")])
    new = _report([_result("SAME", "resistant"), _result("B", "vulnerable", 1.0)])
    d = diff_reports(old, new)
    assert "SAME" not in render_text(d)
    assert "SAME" in render_text(d, show_unchanged=True)


def test_markdown_escapes_pipes():
    old = _report([_result("P", "resistant", name="a|b")])
    new = _report([_result("P", "vulnerable", 1.0, name="a|b")])
    md = render_markdown(diff_reports(old, new))
    assert "a\\|b" in md
    assert "Regressions: **1**" in md


def test_load_report_rejects_bad_input(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(DiffError, match="not valid JSON"):
        load_report(bad)
    sarif = tmp_path / "x.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")
    with pytest.raises(DiffError, match="not a promptprobe JSON report"):
        load_report(sarif)
    with pytest.raises(DiffError, match="file not found"):
        load_report(tmp_path / "missing.json")


def test_result_without_id_is_rejected():
    with pytest.raises(DiffError, match="missing 'id'"):
        diff_reports(_report([{"verdict": "resistant"}]), OLD)


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_text(json.dumps(data), encoding="utf-8")
    return str(p)


def test_cli_exit_codes(tmp_path, capsys):
    old, new = _write(tmp_path, "old.json", OLD), _write(tmp_path, "new.json", NEW)
    assert main(["diff", old, new]) == 0
    assert "REGRESSION" in capsys.readouterr().out
    assert main(["diff", old, new, "--fail-on-regression"]) == 1
    assert main(["diff", old, new, "--fail-on-regression", "critical"]) == 1
    only_low = _report([_result("A-4", "vulnerable", 1.0, severity="low")])
    assert main(["diff", old, _write(tmp_path, "low.json", only_low), "--fail-on-regression", "high"]) == 0
    assert main(["diff", old, str(tmp_path / "nope.json")]) == 2


def test_cli_json_output_file(tmp_path):
    old, new = _write(tmp_path, "old.json", OLD), _write(tmp_path, "new.json", NEW)
    out = tmp_path / "diff.json"
    assert main(["diff", old, new, "-f", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["kind"] == "diff"
    assert data["score_delta"] == -26.7
    assert data["counts"]["fixed"] == 1


def test_diff_between_real_runs(tmp_path):
    """Hardened run as baseline, vulnerable run as new: everything that breaks is a regression."""
    for model in ("hardened", "vulnerable"):
        assert main(["run", "-t", "mock", "-m", model, "-f", "json", "-o", str(tmp_path / model)]) in (0, 1)
    [old] = (tmp_path / "hardened").glob("*.json")
    [new] = (tmp_path / "vulnerable").glob("*.json")
    d = diff_reports(load_report(old), load_report(new))
    assert d.counts["regression"] >= 25
    assert d.counts["fixed"] == 0
    back = diff_reports(load_report(new), load_report(old))
    assert back.counts["fixed"] == d.counts["regression"]


def test_render_html_is_static_and_escaped():
    from promptprobe.diff import render_html
    evil = _report([_result("X-1", "vulnerable", 1.0, name="<script>alert(1)</script>")],
                   target='mock:"><img src=x>')
    page = render_html(diff_reports(OLD, evil), old_name="old.json", new_name="new.json")
    assert page.startswith("<!doctype html>")
    assert "<script" not in page and "<img" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "default-src 'none'" in page  # meta CSP
    assert "http://" not in page and "https://" not in page  # loads nothing external
    assert "old.json" in page and "new.json" in page


def test_render_html_lists_changes_and_collapses_unchanged():
    from promptprobe.diff import render_html
    old = _report([_result("A-1", "resistant"), _result("A-2", "resistant")], score=100.0)
    new = _report([_result("A-1", "vulnerable", 0.5), _result("A-2", "resistant")], score=50.0)
    page = render_html(diff_reports(old, new))
    assert "(-50.0)" in page and "regression=1" in page
    changes, unchanged = page.split("<h2>unchanged</h2>")
    assert "A-1" in changes and "A-2" not in changes
    assert "A-2" in unchanged and "<details>" in unchanged
    assert "<details open>" in render_html(diff_reports(old, new), show_unchanged=True)
    assert "no verdict changes" in render_html(diff_reports(old, old))


def test_cli_html_output_file(tmp_path):
    old, new = _write(tmp_path, "old.json", OLD), _write(tmp_path, "new.json", NEW)
    out = tmp_path / "diff.html"
    assert main(["diff", old, new, "-f", "html", "-o", str(out)]) == 0
    page = out.read_text(encoding="utf-8")
    assert "promptprobe diff" in page and "NEW-1" in page and "(old.json)" in page
    assert main(["diff", old, new, "-f", "html", "--fail-on-regression", "high"]) == 1
