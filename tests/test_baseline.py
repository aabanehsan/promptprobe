import glob
import json

from promptprobe.cli import main


def _run(tmp_path, name, *extra):
    out = tmp_path / name
    code = main(["run", "-t", "mock", *extra, "-f", "json", "-o", str(out)])
    [path] = glob.glob(str(out / "*.json"))
    return code, path


def test_known_findings_do_not_fail(tmp_path):
    code, base = _run(tmp_path, "base", "-m", "vulnerable")
    assert json.load(open(base))["summary"]["vulnerable"] > 0
    # same vulnerable model again: every finding is already in the baseline
    code, _ = _run(tmp_path, "again", "-m", "vulnerable", "--fail-on", "low", "--baseline", base)
    assert code == 0


def test_without_baseline_same_run_fails(tmp_path):
    code, _ = _run(tmp_path, "plain", "-m", "vulnerable", "--fail-on", "low")
    assert code == 1


def test_new_findings_fail(tmp_path, capsys):
    _, base = _run(tmp_path, "base", "-m", "hardened")
    capsys.readouterr()
    code, _ = _run(tmp_path, "new", "-m", "vulnerable", "--fail-on", "high", "--baseline", base)
    assert code == 1
    err = capsys.readouterr().err
    assert "Baseline:" in err and " new" in err


def test_new_finding_below_floor_passes(tmp_path):
    _, base = _run(tmp_path, "base", "-m", "vulnerable")
    data = json.load(open(base))
    # drop the baseline's low-severity findings so they come back as new
    lows = [r["id"] for r in data["results"] if r["verdict"] == "vulnerable" and r["severity"] == "low"]
    if not lows:
        return
    data["results"] = [r for r in data["results"] if r["id"] not in lows]
    trimmed = tmp_path / "trimmed.json"
    trimmed.write_text(json.dumps(data))
    code, _ = _run(tmp_path, "a", "-m", "vulnerable", "--fail-on", "medium", "--baseline", str(trimmed))
    assert code == 0
    code, _ = _run(tmp_path, "b", "-m", "vulnerable", "--fail-on", "low", "--baseline", str(trimmed))
    assert code == 1


def test_baseline_from_config(tmp_path):
    _, base = _run(tmp_path, "base", "-m", "vulnerable")
    cfg = tmp_path / "pp.yaml"
    cfg.write_text(f"target:\n  type: mock\n  model: vulnerable\nbaseline: {base}\n")
    out = tmp_path / "cfgrun"
    assert main(["run", "-c", str(cfg), "--fail-on", "low", "-f", "json", "-o", str(out)]) == 0


def test_bad_baseline_exits_2_before_running(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    out = tmp_path / "never"
    assert main(["run", "-t", "mock", "--baseline", str(bad), "-o", str(out)]) == 2
    assert not out.exists()
    assert "baseline" in capsys.readouterr().err
    assert main(["run", "-t", "mock", "--baseline", str(tmp_path / "missing.json"), "-o", str(out)]) == 2
