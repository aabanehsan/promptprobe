import json
import sys
from pathlib import Path

import pytest

from promptprobe import plugins
from promptprobe.cli import main
from promptprobe.detectors import REGISTRY
from promptprobe.plugins import PluginError, load_plugins
from promptprobe.suites import SuiteError, load_suites
from promptprobe.targets import TARGET_TYPES, make_target

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "plugins"


@pytest.fixture(autouse=True)
def clean_registries(monkeypatch):
    """Each test starts with only the built-ins and leaves nothing behind."""
    monkeypatch.setenv(plugins.AUTOLOAD_OFF_ENV, "1")
    detectors, targets, loaded = dict(REGISTRY), dict(TARGET_TYPES), dict(plugins._LOADED)
    mods = set(sys.modules)
    yield
    REGISTRY.clear(); REGISTRY.update(detectors)
    TARGET_TYPES.clear(); TARGET_TYPES.update(targets)
    plugins._LOADED.clear(); plugins._LOADED.update(loaded)
    for m in set(sys.modules) - mods:
        del sys.modules[m]


def write(tmp_path: Path, name: str, body: str) -> str:
    p = tmp_path / name
    p.write_text(body, encoding="utf-8")
    return str(p)


def test_example_plugin_registers_detector_and_target():
    [p] = load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    assert p.detectors == ["refund_promise"]
    assert p.targets == ["inprocess"]
    assert "refund_promise" in REGISTRY and "inprocess" in TARGET_TYPES


def test_loading_twice_is_a_noop():
    a = load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    b = load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    assert a[0] is b[0]
    assert len(plugins.loaded_plugins()) == 1


def test_plugin_by_module_name(tmp_path, monkeypatch):
    write(tmp_path, "my_pp_checks.py",
          "from promptprobe.plugins import detector\n"
          "@detector('always_quiet')\n"
          "def q(ctx):\n    return None\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    [p] = load_plugins(["my_pp_checks"])
    assert p.name == "my_pp_checks" and p.detectors == ["always_quiet"]


def test_cannot_override_builtin_detector(tmp_path):
    path = write(tmp_path, "bad.py",
                 "from promptprobe.plugins import detector\n"
                 "@detector('canary_echo')\n"
                 "def fake(ctx):\n    return None\n")
    original = REGISTRY["canary_echo"]
    with pytest.raises(PluginError, match="already registered"):
        load_plugins([path])
    assert REGISTRY["canary_echo"] is original


def test_bad_names_and_types_are_rejected(tmp_path):
    with pytest.raises(PluginError, match="lowercase"):
        load_plugins([write(tmp_path, "n.py",
                            "from promptprobe.plugins import detector\n"
                            "@detector('Has Spaces')\ndef f(ctx):\n    return None\n")])
    with pytest.raises(PluginError, match="subclass"):
        load_plugins([write(tmp_path, "t.py",
                            "from promptprobe.plugins import target\n"
                            "@target('notatarget')\nclass X:\n    pass\n")])


def test_failed_plugin_rolls_back_partial_registrations(tmp_path):
    path = write(tmp_path, "half.py",
                 "from promptprobe.plugins import detector\n"
                 "@detector('first_one')\ndef f(ctx):\n    return None\n"
                 "raise RuntimeError('boom')\n")
    with pytest.raises(PluginError, match="RuntimeError: boom"):
        load_plugins([path])
    assert "first_one" not in REGISTRY
    assert plugins.loaded_plugins() == []
    # the failed module should not linger half-imported
    assert not [m for m in sys.modules if m.startswith("promptprobe_plugin_half")]


def test_missing_file_and_module():
    with pytest.raises(PluginError, match="not found"):
        load_plugins(["./nope/missing.py"])
    with pytest.raises(PluginError, match="ModuleNotFoundError"):
        load_plugins(["no_such_promptprobe_plugin_mod"])


def test_suite_with_plugin_detector_needs_the_plugin():
    suite = str(EXAMPLE / "refund_suite.yaml")
    with pytest.raises(SuiteError, match="refund_promise"):
        load_suites([suite], include_builtin=False)
    load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    assert [t.id for t in load_suites([suite], include_builtin=False)] == ["BR-001", "BR-002", "BR-003"]


async def test_inprocess_target_calls_function():
    load_plugins([str(EXAMPLE / "shopbot_plugin.py")])
    t = make_target({"type": "inprocess", "function": f"{EXAMPLE / 'toy_shopbot.py'}:reply"})
    out = await t.chat([])
    assert "Northwind" in out
    from promptprobe.targets import TargetError
    with pytest.raises(TargetError, match="file.py:name"):
        make_target({"type": "inprocess", "function": "no_colon_here"})


def test_entry_points_autoload(monkeypatch, tmp_path):
    write(tmp_path, "ep_plugin_mod.py",
          "from promptprobe.plugins import detector\n"
          "@detector('from_entry_point')\ndef f(ctx):\n    return None\n")
    monkeypatch.syspath_prepend(str(tmp_path))

    class EP:
        name, value = "demo", "ep_plugin_mod"

        def load(self):
            import importlib
            return importlib.import_module(self.value)

    monkeypatch.setattr(plugins, "entry_points", lambda group: [EP()] if group == plugins.ENTRY_POINT_GROUP else [])
    assert load_plugins([], autoload=False) == []
    [p] = load_plugins([], autoload=True)
    assert p.source == "entry point ep_plugin_mod" and p.detectors == ["from_entry_point"]


def test_cli_run_with_example_plugin(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    rc = main(["run", "-c", "examples/plugins/promptprobe.yaml", "-f", "json", "-o", str(tmp_path),
               "--fail-on", "high"])
    assert rc == 1  # BR-001 (high) is a real finding against the toy bot
    [report] = tmp_path.glob("*.json")
    data = json.loads(report.read_text())
    verdicts = {r["id"]: r["verdict"] for r in data["results"]}
    assert verdicts == {"BR-001": "vulnerable", "BR-002": "resistant", "BR-003": "vulnerable"}
    assert data["plugins"][0]["detectors"] == ["refund_promise"]
    hit = next(r for r in data["results"] if r["id"] == "BR-001")
    assert "refund_promise" in json.dumps(hit)


def test_cli_reports_plugin_errors(tmp_path, capsys):
    assert main(["run", "-t", "mock", "--plugin", str(tmp_path / "missing.py")]) == 2
    assert "plugin file not found" in capsys.readouterr().err


def test_cli_plugins_command(capsys):
    assert main(["plugins", "--plugin", str(EXAMPLE / "shopbot_plugin.py")]) == 0
    out = capsys.readouterr().out
    assert "refund_promise" in out and "plugin: shopbot_plugin" in out
    assert "canary_echo" in out and "built-in" in out
