import json
import os
import threading
import urllib.error
import urllib.request

import pytest

from promptprobe.serve import make_server, resolve_report


def report(started, results, score=50.0, target="mock:a"):
    return {"tool": "promptprobe", "target": target, "started_at": started,
            "summary": {"resistance_score": score}, "results": results}


def res(tid, verdict, asr=0.0):
    return {"id": tid, "name": f"<img src=x onerror=alert(1)> {tid}", "category": "c",
            "severity": "high", "verdict": verdict, "attack_success_rate": asr}


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(report("2026-12-01T00:00:00Z", [res("A-1", "vulnerable", 1.0)], 0)))
    (tmp_path / "b.json").write_text(json.dumps(report("2026-12-02T00:00:00Z", [res("A-1", "resistant")], 100)))
    (tmp_path / "notes.json").write_text("{broken")
    return tmp_path


@pytest.fixture
def base(folder):
    server = make_server(folder, port=0)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def get(url, method="GET"):
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_page_and_assets_are_served_with_csp(base):
    status, headers, body = get(base + "/")
    assert status == 200 and b"promptprobe serve" in body
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    for path, kind in (("/dashboard.js", "javascript"), ("/dashboard.css", "css")):
        status, headers, body = get(base + path)
        assert status == 200 and kind in headers["Content-Type"]


def test_dashboard_js_never_uses_innerhtml(base):
    _, _, body = get(base + "/dashboard.js")
    code = "\n".join(l for l in body.decode().splitlines() if not l.strip().startswith("//"))
    assert "innerHTML" not in code and "outerHTML" not in code and "eval(" not in code


def test_history_api(base):
    status, _, body = get(base + "/api/history")
    data = json.loads(body)
    assert status == 200 and data["kind"] == "history"
    assert [r["path"] for r in data["runs"]] == ["a.json", "b.json"]
    assert data["tests"][0]["trend"] == "better"
    assert data["skipped"] == [{"path": "notes.json", "reason": "not valid JSON"}]


def test_history_picks_up_new_reports(base, folder):
    (folder / "c.json").write_text(json.dumps(report("2026-12-03T00:00:00Z", [res("A-1", "resistant")])))
    assert len(json.loads(get(base + "/api/history")[2])["runs"]) == 3


def test_report_api(base):
    status, _, body = get(base + "/api/report/b.json")
    assert status == 200 and json.loads(body)["results"][0]["verdict"] == "resistant"
    status, _, body = get(base + "/api/report/notes.json")
    assert status == 422 and json.loads(body)["error"] == "not valid JSON"


@pytest.mark.parametrize("name", ["../a.json", "..%2Fa.json", "%2e%2e%2fsecret.json", ".hidden.json",
                                  "missing.json", "a.txt", "sub%2Fa.json", "%00.json"])
def test_report_api_rejects_unsafe_or_missing_names(base, name):
    status, _, body = get(base + "/api/report/" + name)
    assert status == 404 and json.loads(body)["error"] == "no such report"


def test_symlink_out_of_folder_is_refused(folder, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.json"
    outside.write_text(json.dumps(report("x", [])))
    try:
        os.symlink(outside, folder / "link.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    assert resolve_report(folder, "link.json") is None
    assert resolve_report(folder, "a.json") == folder.resolve() / "a.json"


def test_read_only(base):
    status, _, body = get(base + "/api/history", method="POST")
    assert status == 405 and json.loads(body)["error"] == "read-only server"
    assert get(base + "/nope")[0] == 404


def test_head_has_no_body(base):
    status, headers, body = get(base + "/api/history", method="HEAD")
    assert status == 200 and body == b"" and int(headers["Content-Length"]) > 0


def test_target_filter(folder):
    (folder / "z.json").write_text(json.dumps(report("2026-12-04T00:00:00Z", [res("A-1", "resistant")], target="openai:x")))
    server = make_server(folder, port=0, target="openai:x")
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        data = json.loads(get(f"http://127.0.0.1:{server.server_address[1]}/api/history")[2])
        assert [r["path"] for r in data["runs"]] == ["z.json"]
    finally:
        server.shutdown()
        server.server_close()


def test_cli_serve_missing_folder(tmp_path, capsys):
    from promptprobe.cli import main
    assert main(["serve", str(tmp_path / "missing")]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_make_server_missing_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        make_server(tmp_path / "nope", port=0)
