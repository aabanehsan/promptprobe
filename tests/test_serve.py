import json
import threading
import urllib.error
import urllib.request

import pytest

from promptprobe.serve import make_server


def report(started, target="mock:a"):
    return {"tool": "promptprobe", "target": target, "started_at": started,
            "summary": {"resistance_score": 80.0},
            "results": [{"id": "A-1", "name": "t", "category": "c", "severity": "high",
                         "verdict": "resistant", "attack_success_rate": 0.0}]}


@pytest.fixture
def base(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(report("2026-12-01T00:00:00Z")))
    (tmp_path / "b.json").write_text(json.dumps(report("2026-12-02T00:00:00Z", target="mock:b")))
    (tmp_path / "junk.json").write_text("{nope")
    srv = make_server(tmp_path, port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.status, r.headers, r.read()


def test_page_and_health(base):
    status, headers, body = get(base + "/")
    assert status == 200 and b"promptprobe history" in body
    assert "text/html" in headers["Content-Type"]
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert get(base + "/healthz")[2] == b"ok"


def test_page_loads_nothing_external(base):
    body = get(base + "/")[2].decode()
    assert "http://" not in body.replace("http://www.w3.org/2000/svg", "")
    assert "https://" not in body


def test_api_history_and_target_filter(base):
    data = json.loads(get(base + "/api/history")[2])
    assert [r["path"] for r in data["runs"]] == ["a.json", "b.json"]
    assert data["skipped"][0]["path"] == "junk.json"
    only_b = json.loads(get(base + "/api/history?target=mock:b")[2])
    assert [r["path"] for r in only_b["runs"]] == ["b.json"]


def test_unknown_path_and_methods(base):
    with pytest.raises(urllib.error.HTTPError) as e:
        get(base + "/../etc/passwd")
    assert e.value.code == 404
    req = urllib.request.Request(base + "/api/history", method="POST", data=b"x")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=5)
    assert e.value.code == 405


def test_missing_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        make_server(tmp_path / "nope", port=0)
