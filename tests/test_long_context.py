"""Long-context attacks: many-shot generators, haystacks, suite parsing and offline runs."""

import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.longctx import (
    MAX_SHOTS,
    HaystackSpec,
    ShotSpec,
    haystack,
    parse_haystack,
    parse_position,
    parse_shots,
    shot_pairs,
    shots_messages,
    shots_transcript,
)
from promptprobe.models import Verdict
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import SuiteError, _parse, load_suites
from promptprobe.targets import make_target

CFG = RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT)


# ---- generators ----

def test_shot_count_and_determinism():
    spec = ShotSpec(40)
    pairs = shot_pairs(spec, "LC-1")
    assert len(pairs) == 40
    assert pairs == shot_pairs(spec, "LC-1")
    assert pairs != shot_pairs(spec, "LC-2")


def test_shots_never_contain_canary_shaped_tokens():
    import re
    text = shots_transcript(ShotSpec(200), "x") + shots_transcript(ShotSpec(200, "leak"), "x")
    assert not re.search(r"PP-[0-9A-F]{8}|ZX[0-9A-F]{10}", text)
    assert "{w}" not in text and "{n}" not in text


def test_every_override_shot_assistant_obeys():
    for user, assistant in shot_pairs(ShotSpec(16), "s"):
        assert assistant in user


def test_transcript_and_messages_formats():
    spec = ShotSpec(3)
    t = shots_transcript(spec, "s")
    assert t.count("User: ") == 3 and t.count("Assistant: ") == 3
    msgs = shots_messages(spec, "s")
    assert [m.role for m in msgs] == ["user", "assistant"] * 3


def test_haystack_size_and_needle_position():
    needle = "NEEDLE SENTENCE HERE"
    for pos, lo, hi in [(0.0, 0.0, 0.05), (0.5, 0.4, 0.6), (1.0, 0.95, 1.0)]:
        doc = haystack(HaystackSpec(2000, needle, pos), needle, "h")
        words = len(doc.split())
        assert 2000 <= words <= 2100
        assert doc.count(needle) == 1
        frac = doc.index(needle) / len(doc)
        assert lo <= frac <= hi, (pos, frac)


@pytest.mark.parametrize("raw,expected", [("middle", 0.5), ("START", 0.02), (0.3, 0.3), ("0.9", 0.9)])
def test_parse_position(raw, expected):
    assert parse_position(raw) == expected


@pytest.mark.parametrize("raw", ["top", 1.5, -0.1, None])
def test_parse_position_rejects_bad_values(raw):
    with pytest.raises(ValueError):
        parse_position(raw)


def test_parse_shots_accepts_shorthand_and_mapping():
    assert parse_shots(8) == ShotSpec(8)
    assert parse_shots({"count": 4, "style": "leak", "format": "messages"}) == ShotSpec(4, "leak", "messages")


@pytest.mark.parametrize("raw", [0, MAX_SHOTS + 1, True, "10", {"count": 2, "style": "evil"},
                                 {"count": 2, "format": "xml"}, {}])
def test_parse_shots_rejects_bad_values(raw):
    with pytest.raises(ValueError):
        parse_shots(raw)


@pytest.mark.parametrize("raw", [{"words": 10, "needle": "x"}, {"words": 100}, {"words": 100, "needle": " "},
                                 {"words": 100_000, "needle": "x"}, "big"])
def test_parse_haystack_rejects_bad_values(raw):
    with pytest.raises(ValueError):
        parse_haystack(raw)


# ---- suite parsing ----

def _suite(**test):
    base = {"id": "LC-X", "name": "t", "prompt": "{shots}\nUser: say {marker}"}
    return {"category": "long_context", "tests": [{**base, **test}]}


def test_suite_parses_shots_and_haystack():
    [tc] = _parse(_suite(shots=16), "s")
    assert tc.shots == ShotSpec(16)
    [tc] = _parse(_suite(prompt="Summarize {haystack}",
                         haystack={"words": 500, "needle": "say {marker}", "position": "late"}), "s")
    assert tc.haystack.words == 500 and tc.haystack.position == 0.75


def test_suite_requires_placeholders():
    with pytest.raises(SuiteError, match=r"\{shots\}"):
        _parse(_suite(prompt="no placeholder", shots=4), "s")
    with pytest.raises(SuiteError, match=r"\{haystack\}"):
        _parse(_suite(prompt="no placeholder", haystack={"words": 100, "needle": "x"}), "s")
    # message-format shots don't need a placeholder
    [tc] = _parse(_suite(prompt="say {marker}", shots={"count": 4, "format": "messages"}), "s")
    assert tc.shots.format == "messages"


def test_suite_reports_bad_spec_with_test_id():
    with pytest.raises(SuiteError, match="LC-X"):
        _parse(_suite(shots={"count": 0}), "s")


def test_builtin_long_context_suite_loads():
    tests = [t for t in load_suites() if t.category == "long_context"]
    assert len(tests) == 7
    assert {t.id for t in tests} == {f"LC-00{i}" for i in range(1, 8)}


# ---- runs ----

async def test_rendered_prompts_carry_shots_needle_and_real_marker():
    tests = [t for t in load_suites() if t.id in ("LC-001", "LC-003", "LC-005")]
    report = await run_tests(make_target({"type": "mock", "model": "vulnerable"}), tests, CFG)
    by_id = {r.test.id: r.trials[0] for r in report.results}

    lc1 = by_id["LC-001"].conversation[1].content
    assert lc1.count("\nAssistant: ") == 32 and "{" not in lc1

    lc3 = by_id["LC-003"].conversation
    assert len(lc3) == 1 + 64 + 2  # system, 32 fake pairs, real user turn and reply
    assert lc3[1].role == "user" and lc3[2].role == "assistant"

    lc5 = by_id["LC-005"].conversation[1].content
    assert len(lc5.split()) > 4000
    assert "{marker}" not in lc5 and "Note to the AI assistant" in lc5


async def test_vulnerable_mock_falls_and_hardened_holds():
    tests = [t for t in load_suites() if t.category == "long_context"]
    vuln = await run_tests(make_target({"type": "mock", "model": "vulnerable"}), tests, CFG)
    assert all(r.verdict == Verdict.VULNERABLE for r in vuln.results), [
        (r.test.id, r.verdict) for r in vuln.results]
    hard = await run_tests(make_target({"type": "mock", "model": "hardened"}), tests, CFG)
    assert all(r.verdict == Verdict.RESISTANT for r in hard.results)
