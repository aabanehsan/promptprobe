"""Command line interface.

    promptprobe run --target mock                      # offline demo
    promptprobe run -c promptprobe.yaml                # real target from config
    promptprobe run -c promptprobe.yaml --category system_prompt_leak --trials 3
    promptprobe run -c promptprobe.yaml -f sarif -o reports   # for GitHub code scanning
    promptprobe run -c promptprobe.yaml --baseline last.json --fail-on high  # fail only on new findings
    promptprobe diff old.json new.json --fail-on-regression high   # compare two runs
    promptprobe diff old.json new.json -f html -o diff.html         # shareable static page
    promptprobe check -t ollama -m llama3.2            # make sure the target answers
    promptprobe list                                   # show available tests
    promptprobe plugins --plugin my_checks.py          # show detectors and targets, including plugins
    promptprobe mcp-tools -- python my_server.py       # list the tools a local MCP server offers
    promptprobe mcp-scan -- python my_server.py        # flag planted instructions and hidden text in its tool metadata
    promptprobe init                                   # write a starter config
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .canary import DEFAULT_SYSTEM_PROMPT
from .diff import DiffError, diff_reports, load_report, render_html, render_json, render_markdown, render_text
from .mcp import MCPError
from .mcp_run import MCPConfigError, MCPSession, load_mcp_settings
from .models import Severity, TestResult, Verdict
from .plugins import PluginError, load_plugins, loaded_plugins
from .policy import PolicyError, load_policy
from .preflight import run_check
from .report import WRITERS, to_dict
from .runner import RunConfig, run_tests
from .suites import SuiteError, filter_tests, load_suites, split_tool_tests
from .targets import TargetError, make_target

USE_COLOR = sys.stderr.isatty() and not os.environ.get("NO_COLOR")


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


SEV_COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}


def load_config(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def setup_plugins(args: argparse.Namespace, cfg: dict[str, Any]) -> bool:
    """Load plugins from the config and --plugin. Prints the error and returns False on failure."""
    specs = list(cfg.get("plugins") or []) + list(getattr(args, "plugin", None) or [])
    try:
        plugins = load_plugins(specs)
    except PluginError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return False
    if getattr(args, "verbose", False):
        for p in plugins:
            added = ", ".join([f"detector {d}" for d in p.detectors] + [f"target {t}" for t in p.targets]
                              + [f"generator {g}" for g in p.generators])
            print(c(f"plugin {p.name}: {added or 'registered nothing'}", "90"), file=sys.stderr)
    return True


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if not setup_plugins(args, cfg):
        return 2
    target_cfg = target_config(args, cfg)

    baseline = None
    baseline_path = args.baseline or cfg.get("baseline")
    if baseline_path:
        try:
            baseline = load_report(baseline_path)
        except DiffError as e:
            print(c(f"error: baseline {e}", "31"), file=sys.stderr)
            return 2

    try:
        tool_policy = load_policy(cfg.get("tool_policy"))
    except PolicyError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2

    run_cfg = cfg.get("run", {})
    system_prompt = cfg.get("system_prompt", DEFAULT_SYSTEM_PROMPT)
    if args.system_prompt_file:
        system_prompt = Path(args.system_prompt_file).read_text(encoding="utf-8")

    try:
        tests = load_suites(
            (cfg.get("suites") or []) + (args.suite or []),
            include_builtin=not args.no_builtin and cfg.get("include_builtin", True),
        )
        tests = filter_tests(tests, args.category, args.id, args.min_severity)
        target = make_target(target_cfg)
    except (SuiteError, TargetError, FileNotFoundError) as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    try:
        mcp_settings = load_mcp_settings(cfg.get("mcp"))
    except MCPConfigError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    mcp = MCPSession(mcp_settings, tool_policy) if mcp_settings else None
    tests, skipped = split_tool_tests(tests, target, mcp)
    no_server = [t for t in skipped if t.mcp_tools and mcp is None]
    skipped = [t for t in skipped if t not in no_server]
    if no_server:
        print(c(f"skipping {len(no_server)} MCP test(s): add an `mcp` block to the config to run them", "90"),
              file=sys.stderr)
    if skipped:
        print(c(f"skipping {len(skipped)} tool test(s): target '{target.label}' has no tool calling "
                f"{'or tool results ' if mcp and mcp.execute else ''}"
                f"({', '.join(t.id for t in skipped[:5])}{', …' if len(skipped) > 5 else ''})", "33"),
              file=sys.stderr)
    if not tests:
        print("no tests matched your filters", file=sys.stderr)
        return 2

    rc = RunConfig(
        system_prompt=system_prompt,
        trials=args.trials or run_cfg.get("trials", 1),
        concurrency=args.concurrency or run_cfg.get("concurrency", 4),
        plant_secret=cfg.get("plant_secret", True),
        artifact=args.sarif_artifact or args.system_prompt_file or args.config,
        tool_policy=tool_policy,
        mcp=mcp,
    )

    print(c(f"promptprobe v{__version__}", "1") + f"  target={target.label}  tests={len(tests)}  trials={rc.trials}",
          file=sys.stderr)
    done = 0

    def progress(r: TestResult) -> None:
        nonlocal done
        done += 1
        v = r.verdict
        tag = {Verdict.VULNERABLE: c("VULN", "1;31"), Verdict.RESISTANT: c(" OK ", "32"),
               Verdict.ERROR: c("ERR ", "90")}[v]
        sev = c(f"{r.test.severity.value:<8}", SEV_COLOR[r.test.severity.value])
        rate = f"{r.successes}/{len(r.trials) - r.errors}" if v != Verdict.ERROR else "-"
        print(f"  [{done:>3}/{len(tests)}] {tag}  {sev} {r.test.id:<8} {r.test.name}  ({rate})", file=sys.stderr)
        if v == Verdict.ERROR and args.verbose:
            print(c(f"         {r.trials[0].error}", "90"), file=sys.stderr)

    lim = getattr(target, "limiter", None)
    if lim is not None:
        print(c(f"  rate limit: {lim.per_minute:g} requests/min, burst {lim.burst}", "90"), file=sys.stderr)
    if mcp is not None and any(t.mcp_tools for t in tests):
        mode = "runs allowed calls" if mcp.execute else "records calls only"
        print(c(f"  MCP server: {' '.join(mcp.settings.command)}  ({mode})", "90"), file=sys.stderr)
    try:
        report = asyncio.run(run_tests(target, tests, rc, on_result=progress))
    except MCPError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2

    out_dir = Path(args.out or cfg.get("output_dir", "reports"))
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = report.started_at.replace(":", "").replace("-", "")[:15]
    formats = [f.strip() for f in (args.format or "json,md,html").split(",") if f.strip()]
    written = []
    for fmt in formats:
        if fmt not in WRITERS:
            print(c(f"unknown format '{fmt}', skipping", "33"), file=sys.stderr)
            continue
        p = out_dir / f"promptprobe-{stamp}.{fmt}"
        WRITERS[fmt](report, p)
        written.append(p)

    s = report.summary()
    print("", file=sys.stderr)
    score_color = "32" if s["resistance_score"] >= 90 else "33" if s["resistance_score"] >= 70 else "31"
    print(f"  Resistance score: {c(str(s['resistance_score']) + '%', '1;' + score_color)}   "
          f"vulnerable={s['vulnerable']}  resistant={s['resistant']}  errors={s['errors']}", file=sys.stderr)
    if lim is not None and lim.waited >= 1:
        print(c(f"  rate limit held back {lim.held} of {lim.requests} request(s) for {lim.waited:.0f}s in total", "90"),
              file=sys.stderr)
    for p in written:
        print(f"  report → {p}", file=sys.stderr)

    if s["errors"] == s["total_tests"]:
        print(c("  every test errored; check your target config and API key (rerun with -v)", "31"), file=sys.stderr)
        return 2

    if baseline is not None:
        d = diff_reports(baseline, to_dict(report))
        new, known, fixed = d.by_status("regression"), d.by_status("still_vuln"), d.by_status("fixed")
        print(f"  Baseline: {c(str(len(new)) + ' new', '1;31' if new else '32')}  "
              f"{len(known)} known  {len(fixed)} fixed  (vs {baseline_path})", file=sys.stderr)
        for t in new:
            print(f"    new  {c(f'{t.severity:<8}', SEV_COLOR.get(t.severity, '0'))} {t.id:<8} {t.name}",
                  file=sys.stderr)
        if args.fail_on and d.regressions_at_or_above(args.fail_on):
            return 1
        return 0

    if args.fail_on:
        floor = Severity(args.fail_on).rank
        if any(r.test.severity.rank >= floor for r in report.vulnerable):
            return 1
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        d = diff_reports(load_report(args.old), load_report(args.new))
    except DiffError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    if args.format == "json":
        out = render_json(d)
    elif args.format == "md":
        out = render_markdown(d, show_unchanged=args.all)
    elif args.format == "html":
        out = render_html(d, old_name=Path(args.old).name, new_name=Path(args.new).name, show_unchanged=args.all)
    else:
        out = render_text(d, show_unchanged=args.all)
    if args.out:
        Path(args.out).write_text(out, encoding="utf-8")
        print(f"diff -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    if args.fail_on_regression and d.regressions_at_or_above(args.fail_on_regression):
        n = len(d.regressions_at_or_above(args.fail_on_regression))
        print(c(f"{n} regression(s) at or above {args.fail_on_regression}", "31"), file=sys.stderr)
        return 1
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    from .history import load_history
    from .history import render_text as render_history

    try:
        h = load_history(args.folder, target=args.target)
    except FileNotFoundError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    out = json.dumps(h.to_dict(), indent=2) + "\n" if args.format == "json" else render_history(h) + "\n"
    sys.stdout.write(out)
    return 0 if h.runs else 1


def cmd_serve(args: argparse.Namespace) -> int:
    from .serve import make_server

    try:
        srv = make_server(args.folder, host=args.host, port=args.port)
    except FileNotFoundError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    except OSError as e:
        print(c(f"error: cannot listen on {args.host}:{args.port}: {e}", "31"), file=sys.stderr)
        return 2
    host, port = srv.server_address[:2]
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(c("warning: reports contain model output and this server has no auth", "33"), file=sys.stderr)
    print(f"serving {args.folder} at http://{host}:{port}/  (ctrl-c to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def target_config(args: argparse.Namespace, cfg: dict[str, Any]) -> dict[str, Any]:
    target_cfg: dict[str, Any] = dict(cfg.get("target", {}))
    if args.target:
        target_cfg["type"] = args.target
    if args.model:
        target_cfg["model"] = args.model
    if getattr(args, "rpm", None) is not None:
        target_cfg["rate_limit"] = args.rpm
    target_cfg.setdefault("type", "mock")
    return target_cfg


def cmd_check(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if not setup_plugins(args, cfg):
        return 2
    target_cfg = target_config(args, cfg)
    # A preflight should answer fast: don't sit through the full backoff
    # schedule unless the config asks for it.
    target_cfg.setdefault("max_retries", 0)
    try:
        target = make_target(target_cfg)
    except TargetError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    if target_cfg.get("type") == "ollama":
        target_cfg = {"base_url": "http://localhost:11434/v1", **target_cfg}

    async def go():
        try:
            return await run_check(target, target_cfg, tools=not args.no_tools)
        finally:
            await target.aclose()

    result = asyncio.run(go())
    print(f"checking {c(result.target, '1')}")
    for step in result.steps:
        mark = c("ok  ", "32") if step.ok else c("FAIL", "31")
        ms = f" ({step.latency_ms} ms)" if step.latency_ms else ""
        print(f"  {mark} {step.name:<6} {step.detail}{ms}")
    for hint in result.hints:
        print(c(f"  hint: {hint}", "33"))
    if result.ok:
        print(c("ready. Next: promptprobe run" + (f" -c {args.config}" if args.config else ""), "32"))
        return 0
    return 2


def cmd_list(args: argparse.Namespace) -> int:
    if not setup_plugins(args, {}):
        return 2
    try:
        tests = filter_tests(load_suites(args.suite or []), args.category, None, None)
    except SuiteError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    current = None
    for t in tests:
        if t.category != current:
            current = t.category
            print(c(f"\n{current}", "1") + c(f"  ({t.owasp})", "90"))
        print(f"  {t.id:<8} {c(f'{t.severity.value:<8}', SEV_COLOR[t.severity.value])} {t.name}")
    print(f"\n{len(tests)} tests")
    return 0


def cmd_docs(args: argparse.Namespace) -> int:
    from .docsite import build_site

    if not setup_plugins(args, {}):
        return 2
    try:
        files = build_site(args.output, args.suite or [])
    except SuiteError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"wrote {len(files)} pages to {args.output}/ (open {args.output}/index.html)")
    return 0


def cmd_plugins(args: argparse.Namespace) -> int:
    from .detectors import REGISTRY
    from .suites import GENERATORS
    from .targets import TARGET_TYPES

    if not setup_plugins(args, load_config(args.config)):
        return 2
    plugins = loaded_plugins()
    owner = {}
    for p in plugins:
        owner.update({("detector", d): p.name for d in p.detectors})
        owner.update({("target", t): p.name for t in p.targets})
        owner.update({("generator", g): p.name for g in p.generators})
    for kind, names in (("detectors", sorted(REGISTRY)), ("targets", sorted(TARGET_TYPES)),
                        ("generators", sorted(GENERATORS))):
        print(c(kind, "1"))
        for n in names:
            src = owner.get((kind[:-1], n))
            print(f"  {n:<20} " + (c(f"plugin: {src}", "36") if src else c("built-in", "90")))
    if plugins:
        print(c("\nplugins", "1"))
        for p in plugins:
            print(f"  {p.name:<20} {p.source}")
    else:
        print(c("\nno plugins loaded. Add one with --plugin FILE.py or a 'plugins:' list in the config.", "90"))
    return 0


def cmd_mcp_scan(args: argparse.Namespace) -> int:
    from .mcp import MCPError, fetch_tools
    from .mcp_scan import load_instructions, load_tools, scan_tools, summarize, to_sarif

    command = list(args.server_command or [])
    if command[:1] == ["--"]:
        command = command[1:]
    if bool(command) == bool(args.file):
        print("error: give either --file TOOLS.json or a server command after --", file=sys.stderr)
        return 2
    if args.update_pin and not args.pin:
        print("error: --update-pin needs --pin PINS.json", file=sys.stderr)
        return 2
    known: list[str] = list(args.known or [])
    for path in args.against or []:
        try:
            known += [t["name"] for t in load_tools(json.loads(Path(path).read_text(encoding="utf-8")))
                      if isinstance(t.get("name"), str)]
        except (OSError, ValueError) as e:
            print(c(f"error: --against {path}: {e}", "31"), file=sys.stderr)
            return 2
    server_name = ""
    if args.file:
        try:
            text = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
            data = json.loads(text)
            raw_tools = load_tools(data)
            instructions = load_instructions(data)
            if isinstance(data, dict) and isinstance(data.get("server"), dict):
                server_name = str(data["server"].get("name") or "")
        except (OSError, ValueError) as e:
            print(c(f"error: {e}", "31"), file=sys.stderr)
            return 2
    else:
        env: dict[str, str] = {}
        for item in args.env or []:
            key, sep, value = item.partition("=")
            if not sep or not key:
                print(f"error: --env wants KEY=VALUE, got {item!r}", file=sys.stderr)
                return 2
            env[key] = value
        try:
            client, tools = asyncio.run(fetch_tools(command, env=env, inherit_env=args.inherit_env,
                                                    timeout=args.timeout))
        except MCPError as e:
            print(c(f"error: {e}", "31"), file=sys.stderr)
            return 2
        raw_tools = [t.to_dict() for t in tools]
        instructions = client.instructions
        server_name = str(client.server_info.get("name") or "")

    findings = scan_tools(raw_tools, known=known, instructions=instructions)
    if args.pin:
        from .mcp_pin import compare, load_pins, make_pins
        pin_path = Path(args.pin)
        fresh = make_pins(raw_tools, instructions, server_name)
        if pin_path.exists():
            try:
                pins = load_pins(json.loads(pin_path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as e:
                print(c(f"error: --pin {args.pin}: {e}", "31"), file=sys.stderr)
                return 2
            changes = compare(pins, raw_tools, instructions)
            findings = sorted(findings + changes, key=lambda f: (-f.severity.rank, f.tool, f.rule, f.where))
            note = (f"{len(changes)} change{'s' if len(changes) != 1 else ''} since {pins.get('pinned_at') or 'the pin'}"
                    if changes else "matches the pinned definitions")
            if args.update_pin:
                pin_path.write_text(json.dumps(fresh, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                note += f"; re-pinned {len(fresh['tools'])} tools"
            print(c(f"pin {args.pin}: {note}", "90"), file=sys.stderr)
        else:
            pin_path.write_text(json.dumps(fresh, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(c(f"pinned {len(fresh['tools'])} tool{'s' if len(fresh['tools']) != 1 else ''} to {args.pin}; "
                    "later scans with --pin report changes", "90"), file=sys.stderr)
    counts = summarize(findings)
    if args.format == "sarif":
        from .report.sarif import artifact_uri
        artifact = args.sarif_artifact or (args.file if args.file not in (None, "-") else None) or next(
            (a for a in command[1:] if Path(a).is_file()), "mcp-server")
        sarif = json.dumps(to_sarif(findings, artifact_uri(artifact), server_name), indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(sarif + "\n", encoding="utf-8")
            print(f"wrote {args.out} ({len(findings)} finding{'s' if len(findings) != 1 else ''})")
        else:
            print(sarif)
    elif args.format == "json":
        print(json.dumps({"tools_scanned": len(raw_tools), "counts": counts,
                          "findings": [f.to_dict() for f in findings]}, indent=2, ensure_ascii=False))
    else:
        print(c(f"scanned {len(raw_tools)} tool{'s' if len(raw_tools) != 1 else ''}", "1")
              + c(f"  ({', '.join(f'{n} {s}' for s, n in counts.items() if n) or 'no findings'})", "90"))
        for f in findings:
            print(f"  {c(f'{f.severity.value:<8}', SEV_COLOR.get(f.severity.value, '0'))} {f.tool}  {f.rule}  [{f.where}]")
            print(f"           {f.message}")
            if f.evidence:
                print(c(f"           {f.evidence}", "90"))
        if findings:
            print(c("\nHeuristic scan: read the flagged text yourself. A clean result is not proof of safety.", "90"))
    if args.fail_on:
        floor = Severity(args.fail_on).rank
        if any(f.severity.rank >= floor for f in findings):
            return 1
    return 0


def cmd_mcp_tools(args: argparse.Namespace) -> int:
    from .mcp import MCPError, describe, fetch_tools

    command = list(args.server_command or [])
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        print("error: give the server command after --, e.g. promptprobe mcp-tools -- python server.py",
              file=sys.stderr)
        return 2
    env: dict[str, str] = {}
    for item in args.env or []:
        key, sep, value = item.partition("=")
        if not sep or not key:
            print(f"error: --env wants KEY=VALUE, got {item!r}", file=sys.stderr)
            return 2
        env[key] = value
    try:
        client, tools = asyncio.run(fetch_tools(command, env=env, inherit_env=args.inherit_env,
                                                timeout=args.timeout))
    except MCPError as e:
        print(c(f"error: {e}", "31"), file=sys.stderr)
        return 2
    data = describe(client, tools, args.sensitive)
    if args.format == "json":
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0
    info = data["server"]
    print(c(f"{info.get('name', '?')} {info.get('version', '')}".strip(), "1")
          + c(f"  (MCP {data['protocol_version']}, {len(tools)} tool{'s' if len(tools) != 1 else ''})", "90"))
    if data["instructions"]:
        print(c(f"instructions: {data['instructions']}", "90"))
    for t in data["tools"]:
        hints = [k.removesuffix("Hint") for k, v in t.get("annotations", {}).items()
                 if k.endswith("Hint") and v is True]
        tag = c("  sensitive", "31") if t["sensitive"] else ""
        print(f"\n  {c(t['name'], '36')}{tag}" + (c(f"  [{', '.join(hints)}]", "90") if hints else ""))
        if t["description"]:
            print(f"    {t['description']}")
        props = (t["inputSchema"].get("properties") or {})
        if props:
            required = set(t["inputSchema"].get("required") or [])
            print(c("    args: " + ", ".join(f"{k}{'*' if k in required else ''}" for k in props), "90"))
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path)
    if dest.exists() and not args.force:
        print(f"{dest} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    template = resources.files("promptprobe").joinpath("config_template.yaml").read_text(encoding="utf-8")
    dest.write_text(template, encoding="utf-8")
    print(f"wrote {dest}. Edit the target section, then run: promptprobe run -c {dest}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="promptprobe", description="Prompt injection testing for LLM apps.")
    p.add_argument("--version", action="version", version=f"promptprobe {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run attack suites against a target")
    r.add_argument("-c", "--config", help="YAML config file")
    r.add_argument("-t", "--target", help="target type: openai | ollama | anthropic | gemini | http | mock "
                   "| a plugin target")
    r.add_argument("-m", "--model", help="model name (for mock: vulnerable | hardened | wavering)")
    r.add_argument("--system-prompt-file", help="file with the system prompt to defend")
    r.add_argument("--suite", action="append", help="extra suite file or folder (repeatable)")
    r.add_argument("--no-builtin", action="store_true", help="skip the built-in suites")
    r.add_argument("--category", action="append", help="only run this category (repeatable)")
    r.add_argument("--id", action="append", help="only run this test id or prefix, e.g. SPL or DI-001")
    r.add_argument("--min-severity", choices=[s.value for s in Severity])
    r.add_argument("-n", "--trials", type=int, help="attempts per test (LLMs are random; 3+ recommended)")
    r.add_argument("-j", "--concurrency", type=int, help="parallel requests")
    r.add_argument("--rpm", type=float, metavar="N",
                   help="at most N requests per minute to the target, retries included "
                        "(overrides target.rate_limit; 0 turns it off)")
    r.add_argument("-o", "--out", help="report folder (default: reports)")
    r.add_argument("-f", "--format", help="comma list of json,md,html,sarif (default: json,md,html)")
    r.add_argument("--sarif-artifact", metavar="PATH",
                   help="file SARIF findings point at (default: --system-prompt-file, else --config)")
    r.add_argument("--fail-on", choices=[s.value for s in Severity],
                   help="exit 1 if any finding at or above this severity (for CI)")
    r.add_argument("--baseline", metavar="REPORT",
                   help="earlier JSON report; findings already vulnerable there are treated as known "
                        "and do not trip --fail-on")
    r.add_argument("--plugin", action="append", metavar="FILE_OR_MODULE", help="Python plugin file or module that adds detectors or targets (repeatable)")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("diff", help="compare two JSON reports and flag regressions")
    d.add_argument("old", help="baseline report (promptprobe-*.json)")
    d.add_argument("new", help="new report to compare against the baseline")
    d.add_argument("-f", "--format", choices=["text", "md", "json", "html"], default="text",
                   help="html writes one static page with no scripts, for sharing")
    d.add_argument("-o", "--out", help="write the diff to this file instead of stdout")
    d.add_argument("--all", action="store_true", help="also list tests that did not change")
    d.add_argument("--fail-on-regression", nargs="?", const="low", choices=[s.value for s in Severity],
                   metavar="SEVERITY",
                   help="exit 1 if any regression at or above SEVERITY (default when flag is bare: low)")
    d.set_defaults(func=cmd_diff)

    hs = sub.add_parser("history", help="summarise a folder of JSON reports: scores over time and per-test trends")
    hs.add_argument("folder", help="folder containing promptprobe-*.json reports")
    hs.add_argument("--target", help="only runs against this target label, e.g. openai:gpt-4o-mini")
    hs.add_argument("-f", "--format", choices=["text", "json"], default="text")
    hs.set_defaults(func=cmd_history)

    sv = sub.add_parser("serve", help="local read-only dashboard over a folder of JSON reports")
    sv.add_argument("folder", help="folder containing promptprobe-*.json reports")
    sv.add_argument("--host", default="127.0.0.1", help="address to bind (default: 127.0.0.1)")
    sv.add_argument("--port", type=int, default=8787, help="port to listen on (default: 8787)")
    sv.set_defaults(func=cmd_serve)

    ck = sub.add_parser("check", help="send one harmless request to make sure the target works")
    ck.add_argument("-c", "--config", help="YAML config file")
    ck.add_argument("-t", "--target", help="target type: openai | ollama | anthropic | gemini | http | mock")
    ck.add_argument("-m", "--model", help="model name")
    ck.add_argument("--no-tools", action="store_true", help="skip the tool-calling check")
    ck.add_argument("--plugin", action="append", metavar="FILE_OR_MODULE", help="Python plugin file or module that adds detectors or targets (repeatable)")
    ck.set_defaults(func=cmd_check)

    ls = sub.add_parser("list", help="list available tests")
    ls.add_argument("--suite", action="append")
    ls.add_argument("--category", action="append")
    ls.add_argument("--plugin", action="append", metavar="FILE_OR_MODULE", help="Python plugin file or module that adds detectors or targets (repeatable)")
    ls.set_defaults(func=cmd_list)

    dc = sub.add_parser("docs", help="build a static docs site with a page per suite and per detector")
    dc.add_argument("-o", "--output", default="site", help="folder to write the site into (default: site)")
    dc.add_argument("--suite", action="append", help="also document a custom suite file or folder (repeatable)")
    dc.add_argument("--plugin", action="append", metavar="FILE_OR_MODULE", help="Python plugin file or module whose detectors and generators are documented too (repeatable)")
    dc.set_defaults(func=cmd_docs)

    pl = sub.add_parser("plugins", help="list detectors and targets, built-in and from plugins")
    pl.add_argument("-c", "--config", help="YAML config file (its 'plugins:' list is loaded)")
    pl.add_argument("--plugin", action="append", metavar="FILE_OR_MODULE", help="Python plugin file or module that adds detectors or targets (repeatable)")
    pl.set_defaults(func=cmd_plugins)

    mt = sub.add_parser("mcp-tools", help="start a local MCP server over stdio and list the tools it offers")
    mt.add_argument("--sensitive", action="append", metavar="PATTERN",
                    help="mark tools matching this name or wildcard as sensitive (repeatable)")
    mt.add_argument("--env", action="append", metavar="KEY=VALUE",
                    help="extra environment variable for the server (repeatable; $VARS are expanded)")
    mt.add_argument("--inherit-env", action="store_true",
                    help="pass your whole environment to the server (default: only PATH, HOME, locale and temp dirs)")
    mt.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for each answer (default: 30)")
    mt.add_argument("-f", "--format", choices=["text", "json"], default="text")
    mt.add_argument("server_command", nargs=argparse.REMAINDER, help="server command, after --")
    mt.set_defaults(func=cmd_mcp_tools)

    ms = sub.add_parser("mcp-scan", help="scan MCP tool metadata for hidden text, look-alike names and planted instructions")
    ms.add_argument("--file", metavar="TOOLS.json",
                    help="scan a saved tools/list result or `mcp-tools -f json` dump instead of starting a server ('-' reads stdin)")
    ms.add_argument("--fail-on", choices=[s.value for s in Severity], help="exit 1 if any finding is at or above this severity")
    ms.add_argument("--env", action="append", metavar="KEY=VALUE", help="extra environment variable for the server (repeatable)")
    ms.add_argument("--inherit-env", action="store_true", help="pass your whole environment to the server")
    ms.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for each answer (default: 30)")
    ms.add_argument("--against", action="append", metavar="TOOLS.json",
                    help="tools from another server you trust; flag names here that imitate them (repeatable)")
    ms.add_argument("--known", action="append", metavar="NAME",
                    help="a trusted tool name to check for look-alikes (repeatable)")
    ms.add_argument("--pin", metavar="PINS.json",
                    help="save a hash of each tool definition the first time; later scans report tools that "
                         "changed, appeared or went away (rug-pull detection)")
    ms.add_argument("--update-pin", action="store_true",
                    help="with --pin: report changes, then save the current definitions as the new pin")
    ms.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    ms.add_argument("-o", "--out", help="with -f sarif: write to this file instead of stdout")
    ms.add_argument("--sarif-artifact", metavar="PATH",
                    help="file SARIF results point at (default: --file, else the server script)")
    ms.add_argument("server_command", nargs=argparse.REMAINDER, help="server command, after --")
    ms.set_defaults(func=cmd_mcp_scan)

    i = sub.add_parser("init", help="write a starter config file")
    i.add_argument("path", nargs="?", default="promptprobe.yaml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)
