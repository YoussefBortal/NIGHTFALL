"""Shared fixtures: local HTTP test server, scope writers and custom wordlists.

All end-to-end tests in this suite use an in-process ``ThreadingHTTPServer`` bound
to 127.0.0.1 with an ephemeral port. No external network access is required.
"""

from __future__ import annotations

import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ROBOTS_BODY = "User-agent: *\nDisallow: /admin\nDisallow: /internal\n"
SITEMAP_LOCATIONS = ("/about", "/blog")
SOFT404_BODY = (
    "<html><head><title>Catch-all page</title></head>"
    "<body><h1>Welcome to our catch-all page</h1>"
    "<p>This page was not found but the server still returns HTTP 200.</p></body></html>"
)
REAL_PAGE_BODY = (
    "<html><head><title>Real Page</title></head>"
    "<body><h1>Genuine content</h1><p>This page has unique content that differs from the catch-all template.</p></body></html>"
)


class _TestHandler(BaseHTTPRequestHandler):
    """Deterministic handler for NIGHTFALL's local end-to-end tests."""

    server_version = "nginx/1.24.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return

    # -- helpers ---------------------------------------------------------
    def _send(
        self,
        status: int,
        body: bytes = b"",
        *,
        content_type: str = "text/html; charset=utf-8",
        headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib naming
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        server: LocalTestServer = self.server  # type: ignore[assignment]
        raw_path = self.path
        path = raw_path.split("?", 1)[0]
        with server.lock:
            server.requests.append(raw_path)

        if server.redirect_root and path == "/":
            self._send(302, b"", headers=[("Location", server.redirect_root)])
            return

        if path == "/":
            body = (
                "<!doctype html><html><head><title>Nightfall Test App</title></head>"
                "<body><h1>Home</h1><p>Local test target.</p></body></html>"
            ).encode("utf-8")
            self._send(
                200,
                body,
                headers=[
                    ("X-Powered-By", "PHP/8.2.1"),
                    ("Set-Cookie", "sessionid=secret-session-value; Path=/; HttpOnly"),
                    ("Set-Cookie", "theme=dark; Path=/"),
                ],
            )
            return

        if path == "/robots.txt":
            robots = ROBOTS_BODY + f"Sitemap: {server.url}/sitemap.xml\n"
            self._send(200, robots.encode("utf-8"), content_type="text/plain; charset=utf-8")
            return

        if path == "/sitemap.xml":
            locations = "".join(
                f"<url><loc>{server.url}{location}</loc></url>" for location in SITEMAP_LOCATIONS
            )
            sitemap = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{locations}</urlset>'
            )
            self._send(200, sitemap.encode("utf-8"), content_type="application/xml")
            return

        if path == "/admin":
            self._send(403, b"<html><body><h1>403 Forbidden</h1></body></html>")
            return

        if path == "/.env":
            self._send(
                200,
                b"APP_ENV=testing\nAPP_KEY=example-not-a-real-secret\n",
                content_type="text/plain; charset=utf-8",
            )
            return

        if path == "/external":
            # Out-of-scope redirect target; the scoped HTTP client must block it
            # before any request is sent to example.invalid.
            self._send(302, b"", headers=[("Location", "http://example.invalid/escape")])
            return

        if path == "/go-home":
            self._send(302, b"", headers=[("Location", "/")])
            return

        if path == "/go-absolute":
            self._send(302, b"", headers=[("Location", f"{server.url}/")])
            return

        if path == "/redirect-loop":
            self._send(302, b"", headers=[("Location", "/redirect-loop")])
            return

        if path == "/large":
            self._send(200, b"A" * 5000, content_type="text/plain; charset=utf-8")
            return

        if path == "/json":
            self._send(200, b'{"status": "ok"}', content_type="application/json")
            return

        if path == "/real" and server.soft404:
            self._send(200, REAL_PAGE_BODY.encode("utf-8"))
            return

        if server.soft404:
            self._send(200, SOFT404_BODY.encode("utf-8"))
            return

        self._send(404, b"<html><body><h1>404 Not Found</h1></body></html>")


class LocalTestServer(ThreadingHTTPServer):
    """Thread-per-request HTTP server on 127.0.0.1 with configurable behavior."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int] = ("127.0.0.1", 0)) -> None:
        super().__init__(server_address, _TestHandler)
        self.requests: list[str] = []
        self.lock = threading.Lock()
        self.soft404 = False
        self.redirect_root = ""

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def request_paths(self) -> list[str]:
        with self.lock:
            return list(self.requests)

    def reset_requests(self) -> None:
        with self.lock:
            self.requests.clear()


@pytest.fixture
def local_server() -> LocalTestServer:
    """Start a local HTTP server for the duration of one test."""

    server = LocalTestServer()
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def build_scope_data(**overrides: Any) -> dict[str, Any]:
    """Return a valid scope mapping with optional overrides.

    Passing ``key=None`` removes the key from the mapping.
    """

    data: dict[str, Any] = {
        "authorized": True,
        "organization": "Nightfall Test Org",
        "engagement": "NF-TEST-001",
        "authorized_by": "Test Security Lead",
        "expires": (datetime.now(UTC) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "targets": ["127.0.0.1"],
        "exclude": [],
        "notes": "Automated local test scope.",
    }
    for key, value in overrides.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    return data


def write_scope_file(path: Path, **overrides: Any) -> Path:
    """Write a YAML scope file built from :func:`build_scope_data`."""

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == ".json":
        import json

        path.write_text(json.dumps(build_scope_data(**overrides), indent=2), encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump(build_scope_data(**overrides), sort_keys=False), encoding="utf-8")
    return path


@pytest.fixture
def scope_factory(tmp_path: Path):
    """Return a factory that writes valid scope files under ``tmp_path``."""

    counter = {"n": 0}

    def _factory(**overrides: Any) -> Path:
        counter["n"] += 1
        suffix = ".json" if overrides.pop("_json", False) else ".yaml"
        return write_scope_file(tmp_path / f"scope_{counter['n']}{suffix}", **overrides)

    return _factory


@pytest.fixture
def local_scope(scope_factory, local_server: LocalTestServer) -> Path:
    """A scope authorizing only 127.0.0.1 on the local test server's port."""

    return scope_factory(targets=["127.0.0.1"], ports=str(local_server.port))


@pytest.fixture
def local_wordlist(tmp_path: Path) -> Path:
    """Wordlist exercising exposed, restricted, missing and redirecting paths."""

    path = tmp_path / "directories.txt"
    path.write_text(
        "# test wordlist\n.env\nadmin\nexternal\nmissing-page\nnonexistent-one\nnonexistent-two\nreal\n",
        encoding="utf-8",
    )
    return path


@pytest.fixture
def soft404_wordlist(tmp_path: Path) -> Path:
    """Wordlist for a server that returns HTTP 200 for every unknown path."""

    path = tmp_path / "soft404_directories.txt"
    path.write_text(".env\nadmin\nreal\nnonexistent-one\nnonexistent-two\n", encoding="utf-8")
    return path


@pytest.fixture
def cli_env() -> dict[str, str]:
    """Environment for deterministic, plain-text CLI test output."""

    return {"COLUMNS": "140", "NO_COLOR": "1", "TERM": "dumb"}


def make_context(
    server: LocalTestServer,
    tmp_path: Path,
    *,
    modules: tuple[str, ...] = ("recon",),
    scope_overrides: dict[str, Any] | None = None,
    **config_overrides: Any,
):
    """Build a real ScanContext wired to the local HTTP server and a temp scope file.

    The caller owns the context's ``http`` client and should call ``ctx.http.close()``.
    """

    import io
    import logging

    from rich.console import Console

    from core.config import ScanConfig
    from core.http import ScopedHttpClient
    from core.module import ScanContext
    from core.scope import Scope
    from core.validator import validate_target

    data = build_scope_data(targets=["127.0.0.1"], ports=str(server.port))
    if scope_overrides:
        data.update(scope_overrides)
    scope = Scope.from_dict(data)
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    target = validate_target(f"{server.url}/")
    values: dict[str, Any] = {
        "target": target.original,
        "scope_path": scope_path,
        "modules": modules,
        "formats": ("json",),
        "output_dir": tmp_path / "results",
        "timeout": 5.0,
        "tool_timeout": 30.0,
        "workers": 4,
        "verify_tls": False,
    }
    values.update(config_overrides)
    config = ScanConfig(**values)
    config.validate()
    http = ScopedHttpClient(scope, timeout=config.timeout, verify=False, max_body_bytes=config.max_body_bytes)
    context = ScanContext(
        config=config,
        target=validate_target(config.target),
        scope=scope,
        http=http,
        logger=logging.getLogger("nightfall.tests"),
        console=Console(file=io.StringIO(), force_terminal=False),
        session_dir=tmp_path,
    )
    return context
