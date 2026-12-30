"""Tests for the scope-enforcing HTTP client (all traffic stays on 127.0.0.1)."""

from __future__ import annotations

import pytest
from conftest import LocalTestServer

from core.exceptions import HttpError, ScopeViolation
from core.http import ScopedHttpClient, discover_base_url, normalize_base_url
from core.scope import Scope
from core.validator import validate_target


def make_client(scope: Scope, **kwargs: object) -> ScopedHttpClient:
    return ScopedHttpClient(scope, timeout=5, **kwargs)  # type: ignore[arg-type]


def scope_for(server: LocalTestServer, *, ports: str | None = None, **overrides: object) -> Scope:
    from conftest import build_scope_data

    data = build_scope_data(targets=["127.0.0.1"], ports=ports or str(server.port), **overrides)
    return Scope.from_dict(data)


class TestScopedHttpClient:
    def test_get_returns_response_snapshot(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server), max_body_bytes=1024)
        try:
            response = client.get(f"{local_server.url}/")
        finally:
            client.close()
        assert response.status_code == 200
        assert response.requested_url == f"{local_server.url}/"
        assert response.url == f"{local_server.url}/"
        assert response.ok and not response.is_redirect
        assert response.headers["X-Powered-By"] == "PHP/8.2.1"
        assert response.header("x-powered-by") == "PHP/8.2.1"
        assert response.header("Missing", "fallback") == "fallback"
        assert len(response.set_cookies) == 2
        assert any("sessionid=" in cookie for cookie in response.set_cookies)
        assert "Nightfall Test App" in response.text
        assert response.content_length == len(response.content)
        assert not response.truncated

    def test_redirects_are_followed_within_scope(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server))
        try:
            response = client.get(f"{local_server.url}/go-home")
            absolute = client.get(f"{local_server.url}/go-absolute")
        finally:
            client.close()
        assert response.status_code == 200
        assert response.requested_url == f"{local_server.url}/go-home"
        assert response.url == f"{local_server.url}/"
        assert response.history == [(302, f"{local_server.url}/go-home")]
        assert "Nightfall Test App" in response.text
        assert absolute.url == f"{local_server.url}/"
        assert absolute.history == [(302, f"{local_server.url}/go-absolute")]

    def test_out_of_scope_redirect_is_blocked_before_contact(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server))
        try:
            with pytest.raises(ScopeViolation) as excinfo:
                client.get(f"{local_server.url}/external")
        finally:
            client.close()
        message = str(excinfo.value)
        assert "example.invalid" in message
        assert "not covered by any authorized target rule" in message
        # Only the in-scope endpoint was contacted; the redirect target never was.
        assert local_server.request_paths() == ["/external"]

    def test_redirects_can_be_disabled(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server))
        try:
            response = client.get(f"{local_server.url}/external", allow_redirects=False)
        finally:
            client.close()
        assert response.status_code == 302
        assert response.is_redirect
        assert response.header("Location") == "http://example.invalid/escape"
        assert response.history == []
        assert local_server.request_paths() == ["/external"]

    def test_redirect_loop_exceeding_max_redirects(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server), max_redirects=2)
        try:
            with pytest.raises(HttpError, match="Exceeded maximum redirects"):
                client.get(f"{local_server.url}/redirect-loop")
        finally:
            client.close()

    def test_redirect_with_zero_max_redirects_blocks_loop(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server), max_redirects=0)
        try:
            with pytest.raises(HttpError, match=r"Exceeded maximum redirects \(0\)"):
                client.get(f"{local_server.url}/go-home")
        finally:
            client.close()

    def test_body_size_is_bounded(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server), max_body_bytes=1024)
        try:
            response = client.get(f"{local_server.url}/large")
        finally:
            client.close()
        assert response.truncated is True
        assert len(response.content) == 1024
        assert response.text == "A" * 1024

    def test_head_request_has_no_body(self, local_server: LocalTestServer) -> None:
        client = make_client(scope_for(local_server))
        try:
            response = client.head(f"{local_server.url}/large")
        finally:
            client.close()
        assert response.status_code == 200
        assert response.content == b""
        assert response.text == ""

    def test_out_of_scope_port_and_host_are_rejected(self, local_server: LocalTestServer) -> None:
        scope = scope_for(local_server, ports="80")
        client = make_client(scope)
        try:
            with pytest.raises(ScopeViolation, match=f"port {local_server.port}"):
                client.get(f"{local_server.url}/")
            with pytest.raises(ScopeViolation, match="example.invalid"):
                client.get("http://example.invalid/")
            with pytest.raises(ScopeViolation, match="unsafe or invalid URL"):
                client.get("ftp://127.0.0.1/")
        finally:
            client.close()
        assert local_server.request_paths() == []

    def test_transport_failure_raises_http_error(self, scope_factory) -> None:
        # Bind a server port, then close it so connections are refused quickly.
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        scope = Scope.from_dict(
            __import__("conftest").build_scope_data(targets=["127.0.0.1"], ports=str(port))
        )
        client = make_client(scope)
        try:
            with pytest.raises(HttpError, match="failed"):
                client.get(f"http://127.0.0.1:{port}/")
        finally:
            client.close()

    def test_user_agent_is_sent(self, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch) -> None:
        client = make_client(scope_for(local_server), user_agent="NightfallTest/2.0")
        try:
            session = client._session()  # noqa: SLF001 - verifying configured headers
            assert session.headers["User-Agent"] == "NightfallTest/2.0"
            assert "text/html" in session.headers["Accept"]
        finally:
            client.close()


class TestDiscoverBaseUrl:
    def test_falls_back_from_https_to_http_candidate(self, local_server: LocalTestServer) -> None:
        scope = scope_for(local_server)
        target = validate_target(f"127.0.0.1:{local_server.port}")
        client = make_client(scope)
        try:
            response = discover_base_url(client, target, scope)
        finally:
            client.close()
        assert response.status_code == 200
        assert response.url == local_server.url + "/"

    def test_explicit_https_target_does_not_fall_back(self, local_server: LocalTestServer) -> None:
        scope = scope_for(local_server)
        target = validate_target(f"https://127.0.0.1:{local_server.port}/")
        client = make_client(scope)
        try:
            with pytest.raises(HttpError, match="Unable to establish an HTTP connection"):
                discover_base_url(client, target, scope)
        finally:
            client.close()

    def test_no_authorized_candidates_raises(self, local_server: LocalTestServer) -> None:
        scope = scope_for(local_server, ports="8080")
        target = validate_target("127.0.0.1")
        client = make_client(scope)
        try:
            with pytest.raises(ScopeViolation, match="no authorized HTTP"):
                discover_base_url(client, target, scope)
        finally:
            client.close()


class TestNormalizeBaseUrl:
    def test_strips_query_and_fragment(self) -> None:
        assert normalize_base_url("https://app.example.com:443/path/?q=1#frag") == "https://app.example.com/path"
        assert normalize_base_url("http://app.example.com") == "http://app.example.com/"

    def test_invalid_url_raises(self) -> None:
        from core.exceptions import ValidationError

        with pytest.raises(ValidationError):
            normalize_base_url("not-a-url")
