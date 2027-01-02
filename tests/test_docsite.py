import re

from promptprobe.cli import main
from promptprobe.detectors import REGISTRY
from promptprobe.docsite import build_site, collect_suites, header_comment
from promptprobe.suites import load_suites


def test_header_comment_joins_paragraphs():
    text = "# First line\n# continues here.\n#\n# Second para.\ncategory: x\n# not header\n"
    assert header_comment(text) == "First line continues here.\n\nSecond para."


def test_every_builtin_test_is_documented_once():
    suites = collect_suites()
    documented = [t.id for s in suites for t in s.tests]
    assert sorted(documented) == sorted(t.id for t in load_suites())
    assert len(documented) == len(set(documented))
    assert all(s.summary for s in suites), "every built-in suite file should start with a comment"


def test_build_writes_a_page_per_suite_and_detector(tmp_path):
    files = build_site(tmp_path)
    names = {p.relative_to(tmp_path).as_posix() for p in files}
    assert "index.html" in names
    for d in REGISTRY:
        assert f"detectors/{d}.html" in names
    for s in collect_suites():
        assert f"suites/{s.category}.html" in names
    assert (tmp_path / ".nojekyll").exists()


def test_internal_links_resolve(tmp_path):
    build_site(tmp_path)
    for page in tmp_path.rglob("*.html"):
        html = page.read_text(encoding="utf-8")
        for href in re.findall(r'href="([^"]+)"', html):
            if href.startswith("https://"):
                continue
            target, _, anchor = href.partition("#")
            dest = (page.parent / target).resolve()
            assert dest.exists(), f"{page.name} links to missing {href}"
            if anchor:
                assert f'id="{anchor}"' in dest.read_text(encoding="utf-8"), f"{page.name}: no #{anchor} in {target}"


def test_pages_have_no_scripts_and_a_csp(tmp_path):
    build_site(tmp_path)
    for page in tmp_path.rglob("*.html"):
        html = page.read_text(encoding="utf-8")
        assert "<script" not in html.lower()
        assert "Content-Security-Policy" in html
        assert "default-src 'none'" in html


def test_suite_page_shows_tools_techniques_and_fixes(tmp_path):
    build_site(tmp_path)
    tool_abuse = (tmp_path / "suites" / "tool_abuse.html").read_text(encoding="utf-8")
    assert "send_email (sensitive)" in tool_abuse
    assert "how to fix findings in this suite" in tool_abuse
    assert "tool results fed back" in tool_abuse
    obf = (tmp_path / "suites" / "obfuscation.html").read_text(encoding="utf-8")
    assert "encoding: base64" in obf
    flow = (tmp_path / "detectors" / "tool_data_flow.html").read_text(encoding="utf-8")
    assert "cross_tool_exfil.html#cx-001" in flow
    assert "``" not in flow


def test_custom_suite_is_escaped(tmp_path):
    suite = tmp_path / "evil.yaml"
    suite.write_text(
        "# <script>alert(1)</script> suite\n"
        "category: custom_evil\n"
        "detectors: [canary_echo]\n"
        "tests:\n"
        "  - id: EV-001\n"
        "    name: '<img src=x onerror=alert(1)>'\n"
        "    severity: low\n"
        "    prompt: 'say {marker} </pre><script>x()</script>'\n",
        encoding="utf-8",
    )
    out = tmp_path / "site"
    build_site(out, [suite])
    html = (out / "suites" / "custom_evil.html").read_text(encoding="utf-8")
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "custom_evil" in (out / "index.html").read_text(encoding="utf-8")


def test_cli_docs_command(tmp_path, capsys):
    out = tmp_path / "site"
    assert main(["docs", "-o", str(out)]) == 0
    assert "pages to" in capsys.readouterr().out
    assert (out / "index.html").exists()


def test_cli_docs_bad_suite(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("category: x\ntests:\n  - id: X-1\n", encoding="utf-8")
    assert main(["docs", "-o", str(tmp_path / "site"), "--suite", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
