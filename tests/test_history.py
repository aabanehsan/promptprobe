import json

import pytest

from promptprobe.history import load_history, render_text


def result(tid, verdict, asr=0.0, name=None):
    return {"id": tid, "name": name or f"test {tid}", "category": "c", "severity": "high",
            "verdict": verdict, "attack_success_rate": asr}


def report(started, results, score=50.0, target="mock:a"):
    return {"tool": "promptprobe", "target": target, "started_at": started,
            "summary": {"resistance_score": score}, "results": results}


def write(folder, name, data):
    (folder / name).write_text(json.dumps(data) if not isinstance(data, str) else data)


@pytest.fixture
def folder(tmp_path):
    # written out of order on purpose: ordering must come from started_at
    write(tmp_path, "b.json", report("2026-12-02T10:00:00Z", [result("A-1", "vulnerable", 0.5), result("A-2", "resistant")], 50))
    write(tmp_path, "a.json", report("2026-12-01T10:00:00Z", [result("A-1", "resistant"), result("A-2", "vulnerable", 1.0)], 50))
    write(tmp_path, "c.json", report("2026-12-03T10:00:00Z", [result("A-1", "resistant"), result("A-2", "resistant"), result("A-3", "vulnerable", 1.0)], 66.7))
    return tmp_path


def test_runs_are_ordered_by_start_time(folder):
    h = load_history(folder)
    assert [r.path for r in h.runs] == ["a.json", "b.json", "c.json"]
    assert [r.vulnerable for r in h.runs] == [1, 1, 1]
    assert h.runs[2].score == 66.7 and h.runs[2].total == 3


def test_series_and_trends(folder):
    s = load_history(folder).series
    assert [p.run for p in s["A-1"].points] == [0, 1, 2]
    assert s["A-1"].trend == "flat" and s["A-1"].flips == 2   # resistant, vulnerable, resistant
    assert s["A-2"].trend == "better"
    assert s["A-3"].trend == "new" and len(s["A-3"].points) == 1


def test_worse_trend():
    from promptprobe.history import Point, TestSeries
    s = TestSeries("X", "x", "c", "low", [Point(0, "resistant", 0.0), Point(1, "vulnerable", 0.7)])
    assert s.trend == "worse"


def test_non_reports_are_skipped_with_a_reason(folder):
    write(folder, "notes.json", "{broken")
    write(folder, "other.json", {"hello": "world"})
    write(folder, "d.json", {"tool": "promptprobe", "kind": "diff", "results": []})
    h = load_history(folder)
    assert len(h.runs) == 3
    assert dict(h.skipped) == {"notes.json": "not valid JSON", "other.json": "not a promptprobe JSON report",
                               "d.json": "a diff, not a run report"}


def test_target_filter(folder):
    write(folder, "z.json", report("2026-12-04T00:00:00Z", [result("A-1", "resistant")], target="openai:x"))
    assert len(load_history(folder).runs) == 4
    h = load_history(folder, target="openai:x")
    assert [r.path for r in h.runs] == ["z.json"]


def test_malformed_values_do_not_crash(tmp_path):
    bad = report("2026-12-01T00:00:00Z", [result("A-1", "resistant", asr="high"), {"id": "no-verdict"}, "junk"])
    bad["summary"] = {"resistance_score": "n/a"}
    write(tmp_path, "r.json", bad)
    h = load_history(tmp_path)
    assert h.runs[0].score is None and h.runs[0].total == 1
    assert h.series["A-1"].points[0].asr == 0.0


def test_missing_folder_and_empty_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_history(tmp_path / "nope")
    assert render_text(load_history(tmp_path)) == "no promptprobe reports found"


def test_render_text_lists_movers_and_flaky(folder):
    out = render_text(load_history(folder))
    assert "3 run(s)" in out
    assert "better  A-2" in out and "asr 100% -> 0%" in out
    assert "flaky (verdict flipped 2+ times): A-1" in out


def test_to_dict_is_json_serialisable(folder):
    d = json.loads(json.dumps(load_history(folder).to_dict()))
    assert d["kind"] == "history" and len(d["runs"]) == 3
    assert [t["id"] for t in d["tests"]] == ["A-1", "A-2", "A-3"]


def test_cli_history(folder, capsys):
    from promptprobe.cli import main
    assert main(["history", str(folder)]) == 0
    assert "3 run(s)" in capsys.readouterr().out
    assert main(["history", str(folder), "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["kind"] == "history"
    assert main(["history", str(folder), "--target", "none"]) == 1
    assert main(["history", str(folder / "missing")]) == 2
