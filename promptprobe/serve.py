"""``promptprobe serve``: a local web dashboard over a folder of JSON reports.

Standard library only (``http.server``), so it adds no dependencies. The
folder is read again on every API request, so new reports show up on reload.

Routes:

    GET /                    the dashboard page (one HTML file, no CDN)
    GET /api/history         History.to_dict() for the folder
    GET /api/report/NAME     one report from the folder, by file name

Safety: binds to 127.0.0.1 by default, only answers GET/HEAD, only serves
``*.json`` files that sit directly in the folder (no paths, no dot files,
no symlinks out of it), and sends a strict Content-Security-Policy. The page
builds every element with ``textContent``, never ``innerHTML``, because report
fields hold model output and attack text.
"""

from __future__ import annotations

import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .history import _read, load_history

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.json$")

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

STATIC = {
    "/": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
}


def _static(name: str) -> bytes:
    return resources.files("promptprobe").joinpath("dashboard", name).read_bytes()


def resolve_report(folder: Path, name: str) -> Path | None:
    """Return the report path for ``name`` if it is safe to serve, else None."""
    if not SAFE_NAME.match(name):
        return None
    root = folder.resolve()
    p = root / name
    if p.is_symlink() or not p.is_file():
        return None
    if p.resolve().parent != root:
        return None
    return p


def make_handler(folder: Path, target: str | None = None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "promptprobe"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
            pass  # keep the terminal quiet; errors still go back to the browser

        def _send(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, status: int, data: Any) -> None:
            self._send(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")

        def _error(self, status: HTTPStatus, message: str) -> None:
            self._json(status, {"error": message})

        def do_HEAD(self) -> None:  # noqa: N802 - stdlib name
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802 - stdlib name
            path = urlsplit(self.path).path
            if path in STATIC:
                name, ctype = STATIC[path]
                self._send(HTTPStatus.OK, _static(name), ctype)
                return
            if path == "/api/history":
                try:
                    self._json(HTTPStatus.OK, load_history(folder, target=target).to_dict())
                except FileNotFoundError:
                    self._error(HTTPStatus.NOT_FOUND, "report folder is gone")
                return
            if path.startswith("/api/report/"):
                name = unquote(path[len("/api/report/"):])
                p = resolve_report(folder, name)
                if p is None:
                    self._error(HTTPStatus.NOT_FOUND, "no such report")
                    return
                try:
                    data = _read(p)
                except ValueError as e:
                    self._error(HTTPStatus.UNPROCESSABLE_ENTITY, str(e))
                    return
                self._json(HTTPStatus.OK, data)
                return
            self._error(HTTPStatus.NOT_FOUND, "not found")

        def _not_allowed(self) -> None:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "read-only server")

        do_POST = do_PUT = do_DELETE = do_PATCH = _not_allowed  # noqa: N815

    return Handler


def make_server(folder: str | Path, host: str = "127.0.0.1", port: int = 8765,
                target: str | None = None) -> ThreadingHTTPServer:
    root = Path(folder)
    if not root.is_dir():
        raise FileNotFoundError(f"{root}: not a directory")
    return ThreadingHTTPServer((host, port), make_handler(root, target))
