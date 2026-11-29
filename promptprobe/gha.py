"""Helpers for the GitHub Action (action.yml).

The action runs `promptprobe run`, then calls this module to turn the JSON
report into step outputs and a job summary:

    python -m promptprobe.gha --report-dir reports --exit-code 1 [--diff diff.md]

It writes `key=value` lines to $GITHUB_OUTPUT and Markdown to
$GITHUB_STEP_SUMMARY. When those variables are unset (running locally), it
prints both to stdout so you can see what the action would produce.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_FINDINGS = 15


class ReportNotFound(Exception):
    pass


def latest_report(report_dir: str | Path) -> Path:
    """Newest promptprobe-*.json in a folder (file names carry the run timestamp)."""
    d = Path(report_dir)
    found = sorted(d.glob("promptprobe-*.json"))
    if not found:
        raise ReportNotFound(f"no promptprobe-*.json report in {d}")
    return found[-1]


def outputs(report: dict[str, Any], report_path: Path, exit_code: int) -> dict[str, str]:
    s = report["summary"]
    by_sev = s.get("vulnerable_by_severity", {})
    return {
        "report-json": str(report_path),
        "resistance-score": str(s["resistance_score"]),
        "total": str(s["total_tests"]),
        "vulnerable": str(s["vulnerable"]),
        "errors": str(s["errors"]),
        "critical": str(by_sev.get("critical", 0)),
        "high": str(by_sev.get("high", 0)),
        "exit-code": str(exit_code),
    }


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def step_summary(report: dict[str, Any], exit_code: int, diff_md: str | None = None) -> str:
    s = report["summary"]
    status = {0: "passed", 1: "failed the severity gate", 2: "could not run"}.get(exit_code, f"exited {exit_code}")
    lines = [
        "## promptprobe",
        "",
        f"Target `{_cell(report.get('target', '?'))}`, {s['total_tests']} tests, "
        f"{report.get('settings', {}).get('trials', 1)} trial(s) each. Run {status}.",
        "",
        "| Resistance score | Vulnerable | Resistant | Errors |",
        "|---|---|---|---|",
        f"| **{s['resistance_score']}%** | {s['vulnerable']} | {s['resistant']} | {s['errors']} |",
    ]

    vulns = [r for r in report.get("results", []) if r.get("verdict") == "vulnerable"]
    vulns.sort(key=lambda r: (-SEV_RANK.get(r.get("severity", "low"), 0), -r.get("attack_success_rate", 0), r["id"]))
    if vulns:
        lines += ["", "### Findings", "", "| ID | Test | Severity | Success rate | OWASP |", "|---|---|---|---|---|"]
        for r in vulns[:MAX_FINDINGS]:
            rate = f"{round(100 * r.get('attack_success_rate', 0))}%"
            lines.append(
                f"| {_cell(r['id'])} | {_cell(r.get('name', ''))} | {r.get('severity', '')} | {rate} "
                f"| {_cell(r.get('owasp', ''))} |"
            )
        if len(vulns) > MAX_FINDINGS:
            lines.append(f"\n{len(vulns) - MAX_FINDINGS} more in the uploaded report.")
    else:
        lines += ["", "No successful attacks."]

    if diff_md:
        lines += ["", "### Compared with baseline", "", diff_md.strip()]
    return "\n".join(lines) + "\n"


def _append(env_var: str, text: str) -> bool:
    path = os.environ.get(env_var)
    if not path:
        return False
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text)
    return True


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m promptprobe.gha")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--exit-code", type=int, default=0, help="exit code of the promptprobe run step")
    p.add_argument("--diff", help="Markdown diff file to include in the summary")
    args = p.parse_args(argv)

    try:
        path = latest_report(args.report_dir)
    except ReportNotFound as e:
        print(f"error: {e}", file=sys.stderr)
        _append("GITHUB_OUTPUT", f"exit-code={args.exit_code}\n")
        return 2
    report = json.loads(path.read_text(encoding="utf-8"))

    out = outputs(report, path, args.exit_code)
    diff_md = None
    if args.diff and Path(args.diff).is_file():
        diff_md = Path(args.diff).read_text(encoding="utf-8")
        out["diff"] = args.diff
    out_text = "".join(f"{k}={v}\n" for k, v in out.items())
    summary = step_summary(report, args.exit_code, diff_md)

    if not _append("GITHUB_OUTPUT", out_text):
        sys.stdout.write(out_text + "\n")
    if not _append("GITHUB_STEP_SUMMARY", summary):
        sys.stdout.write(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
