"""The package version, pyproject and changelog must agree before a release is tagged."""

import re
from pathlib import Path

import promptprobe

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_matches_package_version():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
    assert match, "no version in pyproject.toml"
    assert match.group(1) == promptprobe.__version__


def test_changelog_has_a_section_for_the_current_version():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{promptprobe.__version__}] - " in text
    assert f"[{promptprobe.__version__}]: https://github.com/aabanehsan/promptprobe/" in text
