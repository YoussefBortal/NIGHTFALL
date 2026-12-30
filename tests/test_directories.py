"""Tests for directory/path discovery, soft-404 filtering and exposure severity."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import LocalTestServer, make_context

from core.http import HttpResponse
from modules.directories import (
    DirectoryModule,
    _normalize_entry,
    classify_exposure,
    is_soft_404,
)


def response(
    body: str,
    *,
    status: int = 200,
    url: str = "http://127.0.0.1:8080/x",
    location: str = "",
) -> HttpResponse:
    headers = {}
    if location:
        headers["Location"] = location
    return HttpResponse(
        requested_url=url,
        url=url,
        status_code=status,
        reason="",
        headers=headers,  # type: ignore[arg-type]
        text=body,
        content=body.encode("utf-8"),
    )


class TestNormalizeEntry:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("admin", "admin"),
            ("/admin/panel", "admin/panel"),
            ("  .env  ", ".env"),
            (".git/config", ".git/config"),
            ("api/v1/health?check=1", "api/v1/health?check=1"),
            ("café", "caf%C3%A9"),
            ("file with space", None),
        ],
    )
    def test_valid_entries(self, raw: str, expected: str | None) -> None:
        assert _normalize_entry(raw) == expected

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "   ",
            "# comment",
            "http://example.com/admin",
            "https://example.com/admin",
            "//example.com/admin",
            "admin\\panel",
            "admin#fragment",
            "admin/../secret",
            "./admin",
            "..",
            "/",
            "///",
            "bad\x00null",
            "line\nbreak",
        ],
    )
    def test_invalid_entries(self, raw: str) -> None:
        assert _normalize_entry(raw) is None

    def test_dot_segments_inside_path_are_rejected(self) -> None:
        assert _normalize_entry("a/./b") is None
        assert _normalize_entry("a/../b") is None
        # Names merely containing dots are still valid.
        assert _normalize_entry(".well-known/security.txt") == ".well-known/security.txt"
        assert _normalize_entry("backup..sql") == "backup..sql"


class TestClassifyExposure:
    @pytest.mark.parametrize(
        ("path", "status", "expected"),
        [
            ("/.env", 200, "high"),
            ("/.git/config", 200, "high"),
            ("/backup/credentials.txt", 200, "high"),
            ("/.git/HEAD", 200, "high"),
            ("/phpinfo.php", 200, "medium"),
            ("/server-status", 200, "medium"),
            ("/backup.zip", 200, "medium"),
            ("/package.json", 200, "medium"),
            ("/admin", 200, "info"),
            ("/.env", 403, "info"),
            ("/.env", 302, "info"),
            ("/.env", 404, "info"),
            ("/phpinfo.php", 401, "info"),
        ],
    )
    def test_severity(self, path: str, status: int, expected: str) -> None:
        assert classify_exposure(path, status) == expected


class TestSoft404:
    def test_identical_bodies_match(self) -> None:
        assert is_soft_404(response("<html>not found</html>", status=200), response("<html>not found</html>", status=200))

    def test_small_dynamic_difference_still_matches(self) -> None:
        template = (
            "<html><head><title>Not Found</title></head>"
            "<body><h1>404</h1><p>Not found. Request ID: {request_id}</p></body></html>"
        )
        candidate = response(template.format(request_id="abc123"), status=200)
        baseline = response(template.format(request_id="xyz999"), status=200)
        assert is_soft_404(candidate, baseline)

    def test_different_status_does_not_match(self) -> None:
        assert not is_soft_404(response("same", status=403), response("same", status=200))

    def test_different_body_does_not_match(self) -> None:
        candidate = response("<html><body>Genuine admin page with lots of unique content</body></html>", status=200)
        baseline = response("<html><body>Not found</body></html>", status=200)
        assert not is_soft_404(candidate, baseline)

    def test_length_difference_beyond_tolerance_does_not_match(self) -> None:
        baseline = response("Not found", status=200)
        candidate = response("Not found" + " detail" * 100, status=200)
        assert not is_soft_404(candidate, baseline)

    def test_empty_200_bodies_match(self) -> None:
        assert is_soft_404(response("", status=200), response("", status=200))

    def test_non_reportable_status_returns_false(self) -> None:
        assert not is_soft_404(response("x", status=500), response("x", status=500))

    def test_redirects_compared_by_location(self) -> None:
        base = "http://127.0.0.1:8080/candidate"
        assert is_soft_404(
            response("", status=302, url=base, location="/login"),
            response("", status=302, url=base, location="/login"),
        )
        assert not is_soft_404(
            response("", status=302, url=base, location="/login"),
            response("", status=302, url=base, location="/home"),
        )

    def test_redirects_with_relative_and_absolute_locations_match(self) -> None:
        base = "http://127.0.0.1:8080/candidate"
        assert is_soft_404(
            response("", status=301, url=base, location="http://127.0.0.1:8080/login"),
            response("", status=301, url=base, location="/login"),
        )


class TestDirectoryModule:
    def test_against_local_server(
        self, local_server: LocalTestServer, tmp_path, local_wordlist: Path
    ) -> None:
        ctx = make_context(
            local_server,
            tmp_path,
            modules=("directories",),
            dir_wordlist=local_wordlist,
        )
        try:
            result = DirectoryModule().run(ctx)
        finally:
            ctx.http.close()

        assert result.status == "success"
        data = result.data
        assert data["base_url"] == f"{local_server.url}/"
        assert data["wordlist"] == str(local_wordlist)
        assert data["wordlist_entries"] == 7  # comment line ignored
        assert data["candidates"] == 7
        assert data["baseline"]["status_code"] == 404
        assert data["baseline"]["path"].startswith("/nightfall-baseline-")

        discovered = {entry["path"]: entry for entry in data["discovered"]}
        assert set(discovered) == {"/.env", "/admin"}
        assert discovered["/.env"]["status_code"] == 200
        assert discovered["/.env"]["severity"] == "high"
        assert discovered["/.env"]["content_type"] == "text/plain; charset=utf-8"
        assert discovered["/admin"]["status_code"] == 403
        assert discovered["/admin"]["severity"] == "info"

        # /external redirects to http://example.invalid/escape, which must be
        # blocked before any request leaves the loopback interface.
        assert data["blocked_out_of_scope_redirects"] == 1
        assert len(data["blocked_redirect_examples"]) == 1
        assert "/external" in data["blocked_redirect_examples"][0]
        assert "example.invalid" in data["blocked_redirect_examples"][0]
        assert data["request_errors"] == 0
        assert data["errors"] == []
        # The remaining paths returned 404 from the baseline and were ignored.
        assert data["ignored_non_reportable"] == 4
        assert data["ignored_soft_404"] == 0
        assert data["discovered_count"] == 2

        by_title = {finding.title: finding for finding in result.findings}
        assert "Sensitive path accessible: /.env" in by_title
        assert by_title["Sensitive path accessible: /.env"].severity == "high"
        assert "Restricted path discovered: /admin (HTTP 403)" in by_title
        assert by_title["Restricted path discovered: /admin (HTTP 403)"].severity == "info"
        env_finding = by_title["Sensitive path accessible: /.env"]
        assert f"Requested URL: {local_server.url}/.env" in env_finding.evidence
        assert "HTTP status: 200 OK" in env_finding.evidence
        assert env_finding.metadata["path"] == "/.env"
        # The .env contents were never downloaded into evidence.
        assert "APP_KEY" not in env_finding.evidence

        assert result.summary.startswith("Discovered 2 path(s) from 7 candidate(s)")
        assert "blocked out-of-scope redirects: 1" in result.summary
        assert "example.invalid" not in " ".join(local_server.request_paths())

    def test_soft_404_wildcard_server_filters_catch_all(
        self, local_server: LocalTestServer, tmp_path, soft404_wordlist: Path
    ) -> None:
        local_server.soft404 = True
        ctx = make_context(
            local_server,
            tmp_path,
            modules=("directories",),
            dir_wordlist=soft404_wordlist,
        )
        try:
            result = DirectoryModule().run(ctx)
        finally:
            ctx.http.close()

        data = result.data
        assert data["baseline"]["status_code"] == 200
        discovered = {entry["path"]: entry for entry in data["discovered"]}
        assert set(discovered) == {"/.env", "/admin", "/real"}
        assert discovered["/.env"]["severity"] == "high"
        assert discovered["/real"]["severity"] == "info"
        assert discovered["/real"]["status_code"] == 200
        # nonexistent-one and nonexistent-two return the catch-all page.
        assert data["ignored_soft_404"] == 2
        assert data["ignored_non_reportable"] == 0
        assert data["discovered_count"] == 3

        titles = [finding.title for finding in result.findings]
        assert "Sensitive path accessible: /.env" in titles
        assert "Restricted path discovered: /admin (HTTP 403)" in titles
        assert "Path discovered: /real (HTTP 200)" in titles
        assert result.summary.startswith("Discovered 3 path(s) from 5 candidate(s)")
        assert "soft-404/wildcard filtered: 2" in result.summary

    def test_missing_wordlist_raises_config_error(
        self, local_server: LocalTestServer, tmp_path
    ) -> None:
        from core.exceptions import ConfigError

        placeholder = tmp_path / "placeholder.txt"
        placeholder.write_text("admin\n", encoding="utf-8")
        ctx = make_context(
            local_server,
            tmp_path,
            modules=("directories",),
            dir_wordlist=placeholder,
        )
        # Config validation (which normally catches a missing wordlist earlier)
        # has already succeeded; point the module at a missing file to exercise
        # its own guard.
        missing = tmp_path / "does-not-exist.txt"
        ctx.config.dir_wordlist = missing
        try:
            with pytest.raises(ConfigError, match="Directory wordlist not found"):
                DirectoryModule().run(ctx)
        finally:
            ctx.http.close()

    def test_empty_wordlist_raises_config_error(
        self, local_server: LocalTestServer, tmp_path
    ) -> None:
        from core.exceptions import ConfigError

        empty = tmp_path / "empty.txt"
        empty.write_text("# only comments\n\n", encoding="utf-8")
        ctx = make_context(
            local_server,
            tmp_path,
            modules=("directories",),
            dir_wordlist=empty,
        )
        try:
            with pytest.raises(ConfigError, match="Directory wordlist is empty"):
                DirectoryModule().run(ctx)
        finally:
            ctx.http.close()

    def test_wordlist_with_only_invalid_entries_raises_config_error(
        self, local_server: LocalTestServer, tmp_path
    ) -> None:
        from core.exceptions import ConfigError

        bad = tmp_path / "bad.txt"
        bad.write_text("http://example.com/a\n../secret\nhas space\n", encoding="utf-8")
        ctx = make_context(
            local_server,
            tmp_path,
            modules=("directories",),
            dir_wordlist=bad,
        )
        try:
            with pytest.raises(ConfigError, match="no usable paths"):
                DirectoryModule().run(ctx)
        finally:
            ctx.http.close()
