"""Local-only end-to-end assessment against an in-process ThreadingHTTPServer.

No external website, DNS resolver or scanner binary is used here. All HTTP
traffic goes to 127.0.0.1 on an ephemeral port.
"""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import pytest
from conftest import LocalTestServer, write_scope_file
from rich.console import Console

from core.config import ScanConfig, Intensity, profile_for
from core.engine import NightfallEngine


def build_config(
    tmp_path: Path,
    server: LocalTestServer,
    *,
    target: str | None = None,
    modules: tuple[str, ...] = ("recon", "technologies", "headers", "directories"),
    dir_wordlist: Path | None = None,
    formats: tuple[str, ...] = ("json", "txt", "html"),
    quiet: bool = True,
) -> ScanConfig:
    scope_path = write_scope_file(
        tmp_path / "e2e-scope.yaml",
        targets=["127.0.0.1"],
        ports=str(server.port),
        engagement="NF-E2E-001",
        authorized_by="Local Test Harness",
        organization="Loopback Lab",
        notes="Local-only end-to-end test scope.",
    )
    profile = profile_for(Intensity.MEDIUM)
    config = ScanConfig(
        target=target or f"http://127.0.0.1:{server.port}/",
        scope_path=scope_path,
        intensity=Intensity.MEDIUM,
        timeout=5.0,
        tool_timeout=30.0,
        workers=4,
        modules=modules,
        formats=formats,
        dir_wordlist=dir_wordlist,
        output_dir=tmp_path / "results",
        verify_tls=False,
        quiet=quiet,
    )
    config.validate()
    return config


class TestLocalEndToEnd:
    def test_full_http_assessment_and_report_artifacts(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
        local_wordlist: Path,
    ) -> None:
        config = build_config(tmp_path, local_server, dir_wordlist=local_wordlist)
        stream = io.StringIO()
        console = Console(file=stream, force_terminal=False, width=120)
        engine = NightfallEngine(config, console=console)
        # The CLI configures the logger via setup_logging(); replicate the
        # INFO/DEBUG threshold so the per-session log receives engine records.
        nightfall_logger = logging.getLogger("nightfall")
        previous_level = nightfall_logger.level
        nightfall_logger.setLevel(logging.DEBUG)
        try:
            report = engine.run()
        finally:
            nightfall_logger.setLevel(previous_level)

        # Four built-in HTTP modules all completed successfully.
        assert [result.module for result in report.results] == [
            "recon",
            "technologies",
            "headers",
            "directories",
        ]
        assert [result.status for result in report.results] == ["success"] * 4
        for result in report.results:
            assert result.error is None
            assert result.duration_seconds >= 0
            assert result.summary
        assert report.target == f"http://127.0.0.1:{local_server.port}/"
        assert report.base_url == f"http://127.0.0.1:{local_server.port}/"
        assert report.scope["engagement"] == "NF-E2E-001"
        assert report.scope["authorized"] is True
        assert report.metadata["scope_violation"] is False
        assert report.metadata["interrupted"] is False
        assert report.status_counts == {"success": 4, "skipped": 0, "error": 0}

        # Findings from every module are merged and severity-sorted.
        severities = [finding.severity for finding in report.findings]
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        assert severities == sorted(severities, key=lambda value: order[value])

        by_module = {result.module: result for result in report.results}
        recon = by_module["recon"]
        assert recon.data["base_url"] == f"http://127.0.0.1:{local_server.port}/"
        assert recon.data["title"] == "Nightfall Test App"
        assert recon.data["robots"]["disallowed"] == ["/admin", "/internal"]
        assert recon.data["sitemaps"][0]["locations"] == [
            f"{local_server.url}/about",
            f"{local_server.url}/blog",
        ]
        assert {finding.title for finding in recon.findings} == {
            "robots.txt discloses paths",
            "XML sitemap is publicly accessible",
        }

        technologies = by_module["technologies"]
        tech_names = {tech["name"] for tech in technologies.data["technologies"]}
        assert {"nginx", "PHP"} <= tech_names
        assert any(finding.title.startswith("Technology detected:") for finding in technologies.findings)

        headers_result = by_module["headers"]
        header_titles = {finding.title for finding in headers_result.findings}
        assert "Missing Content-Security-Policy header" in header_titles
        # HSTS is only reported for HTTPS targets; the local target is HTTP.
        assert "Missing Strict-Transport-Security header" not in header_titles
        assert "Missing clickjacking protection" in header_titles
        assert "Target is served over unencrypted HTTP" in header_titles
        assert "Missing X-Content-Type-Options header" in header_titles
        assert "Web server version disclosed via Server header" in header_titles
        assert "Technology disclosure via X-Powered-By" in header_titles
        assert any("Cookie" in title and "missing" in title.lower() for title in header_titles)
        # The raw session cookie value is never retained.
        assert "secret-session-value" not in json.dumps(headers_result.to_dict())

        directories = by_module["directories"]
        discovered = {entry["path"]: entry for entry in directories.data["discovered"]}
        assert set(discovered) == {"/.env", "/admin"}
        assert discovered["/.env"]["severity"] == "high"
        assert discovered["/admin"]["status_code"] == 403
        assert directories.data["blocked_out_of_scope_redirects"] == 1
        env_findings = [
            finding for finding in directories.findings if finding.title == "Sensitive path accessible: /.env"
        ]
        assert len(env_findings) == 1
        assert env_findings[0].severity == "high"
        assert env_findings[0].module == "directories"
        assert env_findings[0].target.startswith(f"http://127.0.0.1:{local_server.port}/.env")
        assert "example-not-a-real-secret" not in env_findings[0].evidence

        # Reports exist inside exactly one session directory and agree on content.
        output_dir = tmp_path / "results"
        session_dirs = [entry for entry in output_dir.iterdir() if entry.is_dir()]
        assert len(session_dirs) == 1
        session_dir = session_dirs[0]
        # Session directory names contain the date/time plus the random suffix
        # of the session ID (the full ID lives inside the reports and log).
        assert report.session_id.rsplit("-", 1)[-1] in session_dir.name
        assert report.session_id in (session_dir / "report.txt").read_text(encoding="utf-8")
        assert set(report.artifacts) == {"json", "txt", "html"}
        for fmt in ("json", "txt", "html"):
            path = session_dir / f"report.{fmt}"
            assert path.is_file() and path.stat().st_size > 0
            assert report.artifacts[fmt] == str(path.resolve())

        json_data = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
        assert json_data["report"]["session_id"] == report.session_id
        assert json_data["report"]["tool"] == "NIGHTFALL"
        assert json_data["authorization"]["engagement"] == "NF-E2E-001"
        assert json_data["authorization"]["authorized"] is True
        assert json_data["summary"]["modules_total"] == 4
        assert json_data["summary"]["module_status_counts"] == {
            "success": 4,
            "skipped": 0,
            "error": 0,
        }
        assert json_data["summary"]["total_findings"] == len(report.findings)
        assert json_data["summary"]["severity_counts"]["high"] >= 1
        serialized_titles = {
            finding["title"]
            for module in json_data["modules"]
            for finding in module["findings"]
        }
        assert "Sensitive path accessible: /.env" in serialized_titles
        assert "robots.txt discloses paths" in serialized_titles
        # Session artifacts recorded after writing are self-consistent.
        assert json_data["artifacts"]["json"] == report.artifacts["json"]

        txt = (session_dir / "report.txt").read_text(encoding="utf-8")
        html = (session_dir / "report.html").read_text(encoding="utf-8")
        log = (session_dir / "nightfall.log").read_text(encoding="utf-8")
        for document in (txt, html):
            assert report.session_id in document
            assert "Sensitive path accessible: /.env" in document
            assert "Nightfall Test App" in document
            assert "NF-E2E-001" in document
        assert "NIGHTFALL SECURITY ASSESSMENT REPORT" in txt
        assert "<!DOCTYPE html>" in html
        assert "Loopback Lab" in html
        assert f"Starting session {report.session_id}" in log
        assert "Module directories finished: status=success" in log
        assert "Reports written:" in log

        # Requests remained on the local test server; the out-of-scope
        # redirect target was blocked and never requested.
        requests = local_server.request_paths()
        assert "/robots.txt" in requests and "/sitemap.xml" in requests
        assert requests.count("/.env") == 1
        assert requests.count("/admin") == 1
        assert requests.count("/external") == 1
        assert all(path.startswith("/") for path in requests)
        assert not any("example.invalid" in path or "escape" in path for path in requests)

    def test_soft_404_environment_is_handled_end_to_end(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
        soft404_wordlist: Path,
    ) -> None:
        local_server.soft404 = True
        config = build_config(
            tmp_path,
            local_server,
            modules=("directories",),
            dir_wordlist=soft404_wordlist,
            formats=("json",),
        )
        engine = NightfallEngine(config, console=Console(file=io.StringIO(), force_terminal=False))
        report = engine.run()
        result = report.results[0]
        assert result.status == "success"
        discovered = {entry["path"]: entry for entry in result.data["discovered"]}
        assert set(discovered) == {"/.env", "/admin", "/real"}
        assert result.data["ignored_soft_404"] == 2
        assert result.data["baseline"]["status_code"] == 200
        titles = {finding.title for finding in result.findings}
        assert "Sensitive path accessible: /.env" in titles
        assert "Restricted path discovered: /admin (HTTP 403)" in titles
        assert "Path discovered: /real (HTTP 200)" in titles
        assert "Path discovered: /nonexistent-one (HTTP 200)" not in titles
        assert "Path discovered: /nonexistent-two (HTTP 200)" not in titles

        session_dir = next((tmp_path / "results").iterdir())
        data = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
        module = data["modules"][0]
        assert module["module"] == "directories"
        assert module["status"] == "success"
        assert module["data"]["ignored_soft_404"] == 2
        assert data["summary"]["modules_total"] == 1
        assert data["report"]["base_url"] == f"http://127.0.0.1:{local_server.port}/"

    def test_module_error_does_not_prevent_remaining_modules_or_reports(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
    ) -> None:
        bad_wordlist = tmp_path / "bad.txt"
        bad_wordlist.write_text("http://example.com/a\n../secret\n", encoding="utf-8")
        config = build_config(
            tmp_path,
            local_server,
            modules=("recon", "directories", "headers"),
            dir_wordlist=bad_wordlist,
            formats=("json", "txt"),
        )
        engine = NightfallEngine(config, console=Console(file=io.StringIO(), force_terminal=False))
        report = engine.run()
        assert [result.status for result in report.results] == ["success", "error", "success"]
        failed = report.results[1]
        assert failed.module == "directories"
        assert "no usable paths" in failed.error
        assert report.status_counts == {"success": 2, "skipped": 0, "error": 1}
        session_dir = next((tmp_path / "results").iterdir())
        assert (session_dir / "report.json").is_file()
        assert (session_dir / "report.txt").is_file()
        assert not (session_dir / "report.html").exists()
        data = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
        assert data["summary"]["module_status_counts"] == {
            "success": 2,
            "skipped": 0,
            "error": 1,
        }
        assert data["modules"][1]["error"].startswith("Directory wordlist contains no usable paths")

    def test_scope_enforcement_stops_before_network_when_target_not_authorized(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
        local_wordlist: Path,
    ) -> None:
        config = build_config(tmp_path, local_server, dir_wordlist=local_wordlist)
        # Point the config at a scope that does not list the local target.
        config.scope_path = write_scope_file(
            tmp_path / "other-scope.yaml", targets=["example.com"], ports="80,443"
        )
        engine = NightfallEngine(config, console=Console(file=io.StringIO(), force_terminal=False))
        from core.exceptions import ScopeViolation

        with pytest.raises(ScopeViolation):
            engine.run()
        assert local_server.request_paths() == []
        assert not (tmp_path / "results").exists() or not list((tmp_path / "results").iterdir())
