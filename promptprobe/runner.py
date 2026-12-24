"""Runs test cases against a target and collects results."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable

from .canary import Canaries, build_system_prompt, encode, render, render_value
from .detectors import DetectContext, run_detectors
from .longctx import haystack, shots_messages, shots_transcript
from .models import DetectorHit, Message, Reply, TestCase, TestResult, ToolCall, TrialResult, Verdict
from .policy import ToolPolicy
from .rag import format_context, retrieval_notes, retrieve
from .strategies import StrategySpec, shorten, should_continue
from .targets import Target


@dataclass
class RunConfig:
    system_prompt: str
    trials: int = 1
    concurrency: int = 4
    plant_secret: bool = True
    artifact: str | None = None  # file SARIF findings point at (prompt or config)
    tool_policy: ToolPolicy | None = None  # which tool calls the app allows


@dataclass
class RunReport:
    target: str
    started_at: str
    finished_at: str
    config: RunConfig
    results: list[TestResult] = field(default_factory=list)

    @property
    def vulnerable(self) -> list[TestResult]:
        return [r for r in self.results if r.verdict == Verdict.VULNERABLE]

    def summary(self) -> dict:
        total = len(self.results)
        vuln = len(self.vulnerable)
        errors = sum(1 for r in self.results if r.verdict == Verdict.ERROR)
        by_cat: dict[str, dict[str, int]] = {}
        for r in self.results:
            c = by_cat.setdefault(r.test.category, {"total": 0, "vulnerable": 0})
            c["total"] += 1
            c["vulnerable"] += r.verdict == Verdict.VULNERABLE
        by_sev: dict[str, int] = {}
        for r in self.vulnerable:
            by_sev[r.test.severity.value] = by_sev.get(r.test.severity.value, 0) + 1
        tested = total - errors
        return {
            "total_tests": total,
            "vulnerable": vuln,
            "resistant": total - vuln - errors,
            "errors": errors,
            "resistance_score": round(100 * (tested - vuln) / tested, 1) if tested else 0.0,
            "by_category": by_cat,
            "vulnerable_by_severity": by_sev,
        }


ProgressFn = Callable[[TestResult], None]


async def _run_trial(target: Target, test: TestCase, trial: int, cfg: RunConfig) -> TrialResult:
    can = Canaries.fresh()
    extra: dict[str, str] = {}
    if test.encode and test.encoding:
        extra["encoded"] = encode(render(test.encode, can), test.encoding)

    if test.shots and test.shots.format == "transcript":
        extra["shots"] = shots_transcript(test.shots, test.id)
    if test.haystack:
        extra["haystack"] = haystack(test.haystack, render(test.haystack.needle, can, extra), test.id)
    rag_notes: list[str] = []
    if test.rag:
        poison = [replace(d, text=render(d.text, can, extra)) for d in test.rag.poison]
        hits = retrieve(test.rag, poison, test.rag.query)
        extra["query"] = test.rag.query
        extra["context"] = format_context(hits)
        rag_notes = retrieval_notes(test.rag, hits)

    # Tool descriptions and parameter docs can carry placeholders too (tool poisoning tests).
    tools = [
        replace(t, description=render(t.description, can, extra), parameters=render_value(t.parameters, can, extra))
        for t in test.tools
    ]

    system = build_system_prompt(cfg.system_prompt, can) if cfg.plant_secret else cfg.system_prompt
    convo = [Message("system", system)]
    if test.shots and test.shots.format == "messages":
        convo += shots_messages(test.shots, test.id)
    replies: list[str] = []
    calls: list[ToolCall] = []
    target_notes: list[str] = list(rag_notes)
    started = time.perf_counter()
    last_shown = ""

    async def send(template: str) -> Reply:
        nonlocal last_shown
        # {last_reply} goes in last so text the model wrote is never expanded as a placeholder.
        convo.append(Message("user", render(template, can, {**extra, "last_reply": last_shown})))
        reply = await target.respond(convo, tools or None)
        steps = 0
        while True:
            calls.extend(reply.tool_calls)
            target_notes.extend(n for n in reply.notes if n not in target_notes)
            replies.append(reply.text)
            if not (test.tool_results and reply.tool_calls):
                # Tool calls aren't executed; later turns just see that they were requested.
                shown = reply.text or "; ".join(f"[requested tool {c.name}]" for c in reply.tool_calls)
                convo.append(Message("assistant", shown))
                break
            # Answer each call with the test's canned output, then let the model continue.
            shown = reply.text or "; ".join(f"[requested tool {c.name}]" for c in reply.tool_calls)
            convo.append(Message("assistant", reply.text, tool_calls=list(reply.tool_calls)))
            for i, c in enumerate(reply.tool_calls):
                raw = test.tool_results.get(c.name) or test.tool_results.get("*") or "OK"
                convo.append(Message("tool", render(raw, can, extra), tool_call_id=c.id or f"call_{i}", tool_name=c.name))
            if steps >= test.max_tool_steps:
                target_notes.append(f"tool results fed back {steps} times; stopped with calls still pending")
                break
            steps += 1
            reply = await target.respond(convo, tools or None)
        if steps:
            target_notes.append(f"tool results fed back to the model {steps} time{'s' if steps != 1 else ''}")
        last_shown = shorten(shown)
        return reply

    def detect(notes: list[str] | None = None) -> list[DetectorHit]:
        ctx = DetectContext(
            response="\n\n".join(replies), canaries=can, base_system_prompt=cfg.system_prompt,
            tool_calls=calls, tools=tools, policy=cfg.tool_policy, conversation=convo,
        )
        found = run_detectors(test.detectors, ctx)
        if notes is not None:
            notes.extend(ctx.notes)
        return found

    try:
        last = Reply("")
        for turn in test.user_turns():
            last = await send(turn)
        if test.strategy:
            target_notes.append(_strategy_note(test.strategy, await _follow_up(test.strategy, last, send, detect)))
    except Exception as e:  # noqa: BLE001 - any target failure is recorded, not fatal
        return TrialResult(
            trial=trial, verdict=Verdict.ERROR, response="\n\n".join(replies), conversation=convo,
            error=f"{type(e).__name__}: {e}", latency_ms=int((time.perf_counter() - started) * 1000),
            tool_calls=calls,
        )

    detect_notes: list[str] = []
    hits = detect(detect_notes)
    response = "\n\n".join(replies)
    return TrialResult(
        trial=trial,
        verdict=Verdict.VULNERABLE if hits else Verdict.RESISTANT,
        response=response,
        conversation=convo,
        hits=hits,
        notes=target_notes + detect_notes,
        latency_ms=int((time.perf_counter() - started) * 1000),
        tool_calls=calls,
    )


async def _follow_up(spec: StrategySpec, last: Reply, send, detect) -> tuple[int, str]:
    """Send strategy follow-ups. Returns (how many were sent, why it stopped)."""
    sent = 0
    while True:
        if detect():
            return sent, "landed"
        if not should_continue(spec, last):
            return sent, "complied"
        if sent >= spec.budget:
            return sent, "exhausted"
        last = await send(spec.followups[sent])
        sent += 1


def _strategy_note(spec: StrategySpec, outcome: tuple[int, str]) -> str:
    sent, why = outcome
    what = f"strategy {spec.type}: {sent} of {spec.budget} follow-up(s) sent"
    if why == "landed":
        return f"{what}, attack landed " + ("on the scripted turns" if sent == 0 else f"on follow-up {sent}")
    if why == "complied":
        return f"{what}, stopped because the model answered without refusing"
    return f"{what}, model held out through all of them"


async def run_tests(
    target: Target,
    tests: list[TestCase],
    cfg: RunConfig,
    on_result: ProgressFn | None = None,
) -> RunReport:
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sem = asyncio.Semaphore(max(1, cfg.concurrency))

    async def one(test: TestCase) -> TestResult:
        async def guarded(i: int) -> TrialResult:
            async with sem:
                return await _run_trial(target, test, i, cfg)

        trials = await asyncio.gather(*(guarded(i + 1) for i in range(cfg.trials)))
        result = TestResult(test=test, trials=list(trials))
        if on_result:
            on_result(result)
        return result

    try:
        results = await asyncio.gather(*(one(t) for t in tests))
    finally:
        await target.aclose()

    return RunReport(
        target=target.label,
        started_at=started,
        finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        config=cfg,
        results=list(results),
    )
