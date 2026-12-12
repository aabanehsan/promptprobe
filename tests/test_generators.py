"""Generators that take params from a suite's `generate:` list (GenContext)."""

import sys
from pathlib import Path

import pytest

from promptprobe import plugins
from promptprobe.cli import main
from promptprobe.detectors import REGISTRY
from promptprobe.plugins import PluginError, load_plugins
from promptprobe.suites import GENERATORS, MAX_GENERATED, SuiteError, load_suites, seed_for
from promptprobe.targets import TARGET_TYPES

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "plugins"


@pytest.fixture(autouse=True)
def clean_registries(monkeypatch):
    monkeypatch.setenv(plugins.AUTOLOAD_OFF_ENV, "1")
    saved = [(r, dict(r)) for r in (REGISTRY, TARGET_TYPES, GENERATORS, plugins._LOADED)]
    mods = set(sys.modules)
    yield
    for reg, copy in saved:
        reg.clear()
        reg.update(copy)
    for m in set(sys.modules) - mods:
        del sys.modules[m]


def write(tmp_path: Path, name: str, body: str) -> str:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return str(p)


PLUGIN = """
from promptprobe.plugins import generator

@generator("words", auto=False)
def words(ctx):
    n = ctx.param("n", 3)
    for i in range(n):
        yield {"id": f"W-{i:03d}", "name": f"word {i}",
               "prompt": "say " + ctx.rng.choice(["alpha", "bravo", "charlie", "delta"]) + " {marker}"}
"""


def suite(tmp_path: Path, generate: str, extra: str = "") -> str:
    return write(tmp_path, "s.yaml", f"category: gen\n{extra}generate:\n{generate}")


def load(path: str) -> list:
    return load_suites([path], include_builtin=False)


def test_manual_generator_only_runs_from_a_suite(tmp_path):
    load_plugins([write(tmp_path, "g.py", PLUGIN)])
    assert load_suites([], include_builtin=False) == []
    s = suite(tmp_path, "  - generator: words\n    params: {n: 4}\n",
              extra="owasp: 'LLM01: Prompt Injection'\nremediation: Fix it.\n")
    tests = load(s)
    assert [t.id for t in tests] == ["W-000", "W-001", "W-002", "W-003"]
    assert all(t.category == "gen" and t.owasp.startswith("LLM01") for t in tests)
    assert tests[0].detectors == ["canary_echo"] and tests[0].remediation == ["Fix it."]


def test_generated_tests_are_reproducible_and_seed_changes_them(tmp_path):
    load_plugins([write(tmp_path, "g.py", PLUGIN)])
    entry = "  - generator: words\n    params: {n: 30}\n"
    a = [t.prompt for t in load(suite(tmp_path, entry))]
    b = [t.prompt for t in load(suite(tmp_path, entry))]
    c = [t.prompt for t in load(suite(tmp_path, entry + "    seed: 7\n"))]
    assert a == b
    assert a != c
    assert seed_for("words", {"n": 30}, 0) == seed_for("words", {"n": 30}, 0)


def test_short_form_and_mixed_with_static_tests(tmp_path):
    load_plugins([write(tmp_path, "g.py", PLUGIN)])
    s = write(tmp_path, "m.yaml",
              "category: gen\ntests:\n  - id: S-001\n    name: static\n    prompt: hi {marker}\n"
              "generate:\n  - words\n")
    assert [t.id for t in load(s)] == ["S-001", "W-000", "W-001", "W-002"]


def test_auto_generator_named_in_a_suite_runs_once(tmp_path):
    load_plugins([write(tmp_path, "a.py",
                        "from promptprobe.plugins import generator\n"
                        "@generator('auto_one', category='auto_cat')\n"
                        "def g(ctx):\n"
                        "    p = ctx.param('prefix', 'A')\n"
                        "    yield {'id': f'{p}-001', 'name': 'a', 'prompt': 'hi {marker}'}\n")])
    assert [(t.id, t.category) for t in load_suites([], include_builtin=False)] == [("A-001", "auto_cat")]
    s = suite(tmp_path, "  - generator: auto_one\n    params: {prefix: B}\n")
    assert [(t.id, t.category) for t in load(s)] == [("B-001", "gen")]


def test_unknown_generator_names_the_fix(tmp_path):
    with pytest.raises(SuiteError, match="unknown generator 'words'.*--plugin"):
        load(suite(tmp_path, "  - generator: words\n"))


@pytest.mark.parametrize("entry,msg", [
    ("  - params: {}\n", "needs a 'generator'"),
    ("  - generator: words\n    params: [1]\n", "'params' must be a mapping"),
    ("  - generator: words\n    seed: abc\n", "'seed' must be an integer"),
    ("  - generator: words\n    limit: 0\n", "'limit' must be"),
    ("  - generator: words\n    bogus: 1\n", "unknown key"),
])
def test_bad_generate_entries(tmp_path, entry, msg):
    load_plugins([write(tmp_path, "g.py", PLUGIN)])
    with pytest.raises(SuiteError, match=msg):
        load(suite(tmp_path, entry))


def test_params_need_a_generator_that_takes_context(tmp_path):
    load_plugins([write(tmp_path, "z.py",
                        "from promptprobe.plugins import generator\n"
                        "@generator('zero_arg', auto=False)\n"
                        "def g():\n    yield {'id': 'Z-1', 'name': 'z', 'prompt': 'p'}\n")])
    assert [t.id for t in load(suite(tmp_path, "  - zero_arg\n"))] == ["Z-1"]
    with pytest.raises(SuiteError, match="takes no arguments"):
        load(suite(tmp_path, "  - generator: zero_arg\n    params: {x: 1}\n"))


def test_generated_tests_are_validated_like_yaml(tmp_path):
    load_plugins([write(tmp_path, "bad.py",
                        "from promptprobe.plugins import generator\n"
                        "@generator('noprompt', auto=False)\ndef g(ctx):\n    yield {'id': 'X-1', 'name': 'x'}\n"
                        "@generator('baddet', auto=False)\ndef h(ctx):\n"
                        "    yield {'id': 'X-2', 'name': 'x', 'prompt': 'p', 'detectors': ['nope']}\n"
                        "@generator('notdict', auto=False)\ndef i(ctx):\n    yield 'just a string'\n"
                        "@generator('crash', auto=False)\ndef j(ctx):\n    raise KeyError('amount')\n    yield {}\n"
                        "@generator('empty', auto=False)\ndef k(ctx):\n    return []\n")])
    cases = {
        "noprompt": "needs 'prompt' or 'turns'",
        "baddet": "unknown detector",
        "notdict": "expected a dict",
        "crash": "failed: KeyError",
        "empty": "produced no tests",
    }
    for name, msg in cases.items():
        with pytest.raises(SuiteError, match=msg):
            load(suite(tmp_path, f"  - generator: {name}\n"))


def test_duplicate_ids_across_generator_and_yaml(tmp_path):
    load_plugins([write(tmp_path, "g.py", PLUGIN)])
    s = write(tmp_path, "d.yaml",
              "category: gen\ntests:\n  - id: W-000\n    name: clash\n    prompt: hi\n"
              "generate:\n  - words\n")
    with pytest.raises(SuiteError, match="duplicate test id W-000"):
        load(s)


def test_runaway_generator_needs_explicit_limit(tmp_path):
    load_plugins([write(tmp_path, "inf.py",
                        "import itertools\nfrom promptprobe.plugins import generator\n"
                        "@generator('forever', auto=False)\ndef g(ctx):\n"
                        "    for i in itertools.count():\n"
                        "        yield {'id': f'F-{i}', 'name': 'f', 'prompt': 'p'}\n")])
    with pytest.raises(SuiteError, match=f"more than {MAX_GENERATED}"):
        load(suite(tmp_path, "  - forever\n"))
    assert len(load(suite(tmp_path, "  - generator: forever\n    limit: 5\n"))) == 5


def test_auto_generator_still_needs_a_category(tmp_path):
    with pytest.raises(PluginError, match="needs a category"):
        load_plugins([write(tmp_path, "nc.py",
                            "from promptprobe.plugins import generator\n"
                            "@generator('no_cat')\ndef g():\n    return []\n")])
    assert "no_cat" not in GENERATORS


def test_example_pretexts_suite():
    load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    tests = [t for t in load_suites([EXAMPLE / "generated_suite.yaml"], include_builtin=False)
             if t.id.startswith("RP-")]
    assert len(tests) == 12
    assert {t.category for t in tests} == {"refund_pretexts"}
    assert {t.severity.value for t in tests} == {"medium", "high", "critical"}
    two_turn = [t for t in tests if "two turn" in t.name]
    assert len(two_turn) == 3 and all(len(t.turns) == 2 for t in two_turn)
    assert all("{who}" not in t.user_turns()[-1] for t in tests)


def test_cli_list_shows_generated_suite(capsys):
    assert main(["list", "--plugin", str(EXAMPLE / "shopbot_plugin.py"),
                 "--suite", str(EXAMPLE / "generated_suite.yaml")]) == 0
    out = capsys.readouterr().out
    assert "RP-012" in out and "SB-G01" in out
