"""Tests for the GitHub Action helper and the action.yml contract."""

import json
from pathlib import Path

import pytest
import yaml

from promptprobe import gha
from promptprobe.cli import main as cli_main

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def vuln_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("vuln")
    rc = cli_main(["run", "-t", "mock", "-m", "vulnerable", "-f", "json", "-o", str(out), "--fail-on", "high"])
    assert rc == 1
    return out


@pytest.fixture(scope="module")
def clean_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("clean")
    assert cli_main(["run", "-t", "mock", "-m", "hardened", "-f", "json", "-o", str(out)]) == 0
    return out


def test_latest_report_picks_newest(tmp_path):
    for name in ["promptprobe-20261101T000000.json", "promptprobe-20261128T120000.json", "other.json"]:
        (tmp_path / name).write_text("{}")
    assert gha.latest_report(tmp_path).name == "promptprobe-20261128T120000.json"


def test_latest_report_missing(tmp_path):
    with pytest.raises(gha.ReportNotFound):
        gha.latest_report(tmp_path)


def test_outputs_and_summary_for_vulnerable_run(vuln_dir):
    path = gha.latest_report(vuln_dir)
    report = json.loads(path.read_text())
    out = gha.outputs(report, path, 1)
    s = report["summary"]
    assert out["vulnerable"] == str(s["vulnerable"]) and int(out["vulnerable"]) > 0
    assert out["critical"] == str(s["vulnerable_by_severity"].get("critical", 0))
    assert out["exit-code"] == "1"

    md = gha.step_summary(report, 1)
    assert "failed the severity gate" in md
    assert "### Findings" in md
    # capped table, critical findings listed first
    rows = [line for line in md.splitlines() if line.startswith("| ") and "%" in line and "**" not in line]
    assert len(rows) == min(gha.MAX_FINDINGS, s["vulnerable"])
    assert "| critical |" in rows[0]
    if s["vulnerable"] > gha.MAX_FINDINGS:
        assert f"{s['vulnerable'] - gha.MAX_FINDINGS} more" in md


def test_summary_for_clean_run(clean_dir):
    report = json.loads(gha.latest_report(clean_dir).read_text())
    md = gha.step_summary(report, 0)
    assert "Run passed" in md and "No successful attacks." in md
    assert "**100.0%**" in md


def test_summary_escapes_pipes():
    report = {
        "target": "http:a|b",
        "summary": {"total_tests": 1, "vulnerable": 1, "resistant": 0, "errors": 0, "resistance_score": 0.0},
        "results": [{"id": "X-1", "name": "pipe | name", "severity": "high", "verdict": "vulnerable",
                     "attack_success_rate": 1.0, "owasp": "LLM01"}],
    }
    md = gha.step_summary(report, 1)
    assert "pipe \\| name" in md and "http:a\\|b" in md


def test_main_writes_github_files(vuln_dir, tmp_path, monkeypatch):
    out_file, summary_file = tmp_path / "out", tmp_path / "summary"
    diff = tmp_path / "diff.md"
    diff.write_text("Regressions: **3**\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    assert gha.main(["--report-dir", str(vuln_dir), "--exit-code", "1", "--diff", str(diff)]) == 0
    kv = dict(line.split("=", 1) for line in out_file.read_text().splitlines())
    assert kv["exit-code"] == "1" and float(kv["resistance-score"]) < 100
    assert kv["report-json"].endswith(".json") and kv["diff"] == str(diff)
    text = summary_file.read_text()
    assert "Compared with baseline" in text and "Regressions: **3**" in text


def test_main_without_report(tmp_path, monkeypatch, capsys):
    out_file = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    assert gha.main(["--report-dir", str(tmp_path), "--exit-code", "2"]) == 2
    assert out_file.read_text() == "exit-code=2\n"
    assert "no promptprobe-*.json" in capsys.readouterr().err


def test_main_prints_locally(clean_dir, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert gha.main(["--report-dir", str(clean_dir)]) == 0
    out = capsys.readouterr().out
    assert "resistance-score=100.0" in out and "## promptprobe" in out


def test_action_yml_contract():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    steps = action["runs"]["steps"]
    # every input used by a shell step goes through env, never straight into the script
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"], f"step {step.get('name')} interpolates into its script"
    step_ids = {s.get("id") for s in steps}
    for name, spec in action["outputs"].items():
        ref = spec["value"]
        if "steps." in ref:
            assert ref.split("steps.")[1].split(".")[0] in step_ids, name
    assert steps[-1]["name"] == "Apply gates"
