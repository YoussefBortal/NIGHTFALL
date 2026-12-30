"""CLI tests using Typer's CliRunner and the local HTTP server."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import LocalTestServer, build_scope_data, write_scope_file
from typer.testing import CliRunner

import nightfall
from core.models import ModuleResult, ScanReport

runner = CliRunner()


def invoke(args: list[str], *, env: dict[str, str] | None = None):
    merged = {"COLUMNS": "140", "NO_COLOR": "1", "TERM": "dumb"}
    if env:
        merged.update(env)
    return runner.invoke(nightfall.app, args, env=merged)


def local_scope_file(tmp_path: Path, server: LocalTestServer, **overrides) -> Path:
    values = {"targets": ["127.0.0.1"], "ports": str(server.port)}
    values.update(overrides)
    return write_scope_file(tmp_path / "local-scope.yaml", **values)


class TestTopLevel:
    def test_help_lists_all_commands_and_scope_requirement(self) -> None:
        result = invoke(["--help"])
        assert result.exit_code == 0
        for fragment in ("scan", "scope-check", "modules", "version", "--version"):
            assert fragment in result.output, fragment
        assert "authorization scope" in result.output.lower()

    def test_short_help_option(self) -> None:
        result = invoke(["-h"])
        assert result.exit_code == 0
        assert "Usage:" in result.output

    def test_no_arguments_shows_help_and_usage_error(self) -> None:
        result = invoke([])
        assert result.exit_code == 2
        assert "Usage:" in result.output

    def test_version_flag_is_eager_and_prints_version(self) -> None:
        result = invoke(["--version"])
        assert result.exit_code == 0
        assert "NIGHTFALL v1.0.0" in result.output

    def test_version_command_shows_python_and_tools(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            nightfall,
            "tool_available",
            lambda tool: tool in {"nmap", "nuclei"},
        )
        result = invoke(["version"])
        assert result.exit_code == 0
        assert "NIGHTFALL v1.0.0" in result.output
        assert "Advanced Web Reconnaissance & Security Assessment Framework" in result.output
        assert "Python " in result.output
        assert "nmap" in result.output and "available" in result.output
        assert "nikto" in result.output and "missing" in result.output
        assert "wpscan" in result.output

    def test_modules_command_lists_modules_and_tool_status(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            nightfall,
            "tool_available",
            lambda tool: tool in {"nmap", "wpscan"},
        )
        result = invoke(["modules"])
        assert result.exit_code == 0
        for module in (
            "recon",
            "dns",
            "subdomains",
            "ports",
            "technologies",
            "headers",
            "directories",
            "vulnerabilities",
        ):
            assert module in result.output, module
        assert "none (built-in)" in result.output
        assert "nmap:available" in result.output
        assert "nuclei:missing" in result.output
        assert "wpscan:available" in result.output


class TestScopeCheck:
    def test_missing_scope_exits_two(self) -> None:
        result = invoke(["scope-check", "--no-banner"])
        assert result.exit_code == 2
        assert "A scope file is required" in result.output

    def test_valid_scope_with_target_allowed(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "scope.yaml",
            targets=["app.example.com", "*.example.com"],
            exclude=["blog.example.com"],
            ports="80,443,8000-8010",
            notes="Internal engagement",
        )
        result = invoke(
            ["scope-check", "--no-banner", "--scope", str(scope_path), "--target", "https://app.example.com/path"]
        )
        assert result.exit_code == 0
        assert "NF-TEST-001" in result.output
        assert "AUTHORIZED (authorized: true)" in result.output
        assert "80,443,8000-8010" in result.output
        assert "Exclusions (always override includes)" in result.output
        assert "blog.example.com" in result.output
        assert "ALLOWED" in result.output
        assert "https://app.example.com/" in result.output
        assert "Scope is valid and not expired." in result.output
        assert "Internal engagement" in result.output

    def test_valid_scope_without_target(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["app.example.com"])
        result = invoke(["scope-check", "--no-banner", "--scope", str(scope_path)])
        assert result.exit_code == 0
        assert "Target Check" not in result.output
        assert "Scope is valid and not expired." in result.output

    def test_excluded_target_is_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "scope.yaml",
            targets=["*.example.com"],
            exclude=["secret.example.com"],
        )
        result = invoke(
            [
                "scope-check",
                "--no-banner",
                "--scope",
                str(scope_path),
                "--target",
                "https://secret.example.com/",
            ]
        )
        assert result.exit_code == 2
        assert "Scope Violation" in result.output
        assert "secret.example.com" in result.output

    def test_out_of_scope_target_is_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["app.example.com"])
        result = invoke(
            ["scope-check", "--no-banner", "--scope", str(scope_path), "--target", "other.example.org"]
        )
        assert result.exit_code == 2
        assert "Scope Violation" in result.output

    def test_invalid_target_syntax_is_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["app.example.com"])
        result = invoke(
            ["scope-check", "--no-banner", "--scope", str(scope_path), "--target", "http://"]
        )
        assert result.exit_code == 2
        assert "Validation Error" in result.output

    def test_expired_scope_is_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "scope.yaml",
            targets=["app.example.com"],
            expires="2000-01-01T00:00:00Z",
        )
        result = invoke(["scope-check", "--no-banner", "--scope", str(scope_path)])
        assert result.exit_code == 2
        assert "expired" in result.output.lower()

    def test_invalid_scope_configuration_is_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "scope.yaml", authorized=False, targets=["app.example.com"]
        )
        result = invoke(["scope-check", "--no-banner", "--scope", str(scope_path)])
        assert result.exit_code == 2
        assert "authorized: true" in result.output

    def test_missing_scope_file_is_rejected(self, tmp_path: Path) -> None:
        result = invoke(
            ["scope-check", "--no-banner", "--scope", str(tmp_path / "missing.yaml")]
        )
        assert result.exit_code == 2
        assert "Scope Error" in result.output


class TestScanValidation:
    @pytest.mark.parametrize(
        ("args", "fragment"),
        [
            (["scan", "127.0.0.1", "--no-banner"], "authorization scope file is required"),
            (["scan", "127.0.0.1", "--no-banner", "--intro", "fast"], "No such option"),
        ],
    )
    def test_missing_scope_or_unknown_option_exits_two(self, args: list[str], fragment: str) -> None:
        result = invoke(args)
        assert result.exit_code == 2
        assert fragment.lower() in result.output.lower()

    def test_bad_intensity(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "--intensity", "ludicrous"]
        )
        assert result.exit_code == 2
        assert "Unknown intensity" in result.output

    def test_bad_module_list(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "-m", "recon,unknown"]
        )
        assert result.exit_code == 2
        assert "Unknown module(s): unknown" in result.output

    def test_bad_format_list(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "-f", "pdf"]
        )
        assert result.exit_code == 2
        assert "Unknown report format(s): pdf" in result.output

    def test_bad_fail_on(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "--fail-on", "severe"]
        )
        assert result.exit_code == 2
        assert "Invalid --fail-on value" in result.output

    def test_bad_port_spec(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "-p", "80-abc"]
        )
        assert result.exit_code == 2
        assert "Invalid --ports value" in result.output

    def test_workers_out_of_range_click_validation(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            ["scan", "127.0.0.1", "--no-banner", "--scope", str(scope_path), "--workers", "0"]
        )
        assert result.exit_code == 2
        assert "Invalid value" in result.output

    def test_missing_wordlist_file_fails_config(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        result = invoke(
            [
                "scan",
                "127.0.0.1",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "directories",
                "--dir-wordlist",
                str(tmp_path / "missing.txt"),
            ]
        )
        assert result.exit_code == 2
        assert "dir_wordlist file not found" in result.output

    def test_target_outside_scope_exits_two_without_scanning(
        self, tmp_path: Path, local_server: LocalTestServer
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server, targets=["example.com"])
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-o",
                str(tmp_path / "results"),
            ]
        )
        assert result.exit_code == 2
        assert "Scope Violation" in result.output or "scope" in result.output.lower()
        assert local_server.request_paths() == []
        assert not (tmp_path / "results").exists() or not list((tmp_path / "results").iterdir())


class TestDryRun:
    def test_dry_run_validates_and_shows_plan_without_requests(
        self, tmp_path: Path, local_server: LocalTestServer
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        target = f"http://127.0.0.1:{local_server.port}/"
        result = invoke(
            [
                "scan",
                target,
                "--no-banner",
                "--scope",
                str(scope_path),
                "--dry-run",
                "-m",
                "recon,ports,directories",
                "-i",
                "low",
                "--ports",
                str(local_server.port),
                "-f",
                "json,html",
                "-o",
                str(tmp_path / "results"),
                "--nuclei-tags",
                "cve,exposure",
            ]
        )
        assert result.exit_code == 0
        assert "DRY RUN" in result.output
        assert "no network requests were sent" in result.output
        assert "Scan Plan" in result.output
        assert target in result.output
        assert "http://127.0.0.1:" in result.output
        assert "Port scan plan" in result.output
        assert "Nuclei tags" in result.output and "cve, exposure" in result.output
        assert "json, html" in result.output
        assert local_server.request_paths() == []
        assert not (tmp_path / "results").exists()

    def test_dry_run_rejects_out_of_scope_target(
        self, tmp_path: Path, local_server: LocalTestServer
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server, ports="80")
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "--dry-run",
            ]
        )
        assert result.exit_code == 2
        assert "scope" in result.output.lower()
        assert local_server.request_paths() == []

    def test_dry_run_banner_shown_by_default(
        self, tmp_path: Path, local_server: LocalTestServer
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--scope",
                str(scope_path),
                "--dry-run",
                "-m",
                "recon",
            ]
        )
        assert result.exit_code == 0
        assert "Advanced Web Reconnaissance & Security Assessment Framework" in result.output


class TestScanExecution:
    def test_local_scan_writes_reports_and_returns_one_on_fail_on(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
        local_wordlist: Path,
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        target = f"http://127.0.0.1:{local_server.port}/"
        output_dir = tmp_path / "results"
        result = invoke(
            [
                "scan",
                target,
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon,technologies,headers,directories",
                "-f",
                "json,txt,html",
                "--dir-wordlist",
                str(local_wordlist),
                "-o",
                str(output_dir),
                "-i",
                "low",
                "--fail-on",
                "high",
            ]
        )
        assert result.exit_code == 1, result.output
        assert "Assessment Summary" in result.output
        assert "Failure threshold reached" in result.output
        assert "Sensitive path accessible: /.env" in result.output
        assert "Reachable at" in result.output
        session_dirs = [path for path in output_dir.iterdir() if path.is_dir()]
        assert len(session_dirs) == 1
        session_dir = session_dirs[0]
        for name in ("report.json", "report.txt", "report.html", "nightfall.log"):
            assert (session_dir / name).is_file(), name
        data = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
        assert data["report"]["target"] == target
        assert data["authorization"]["engagement"] == "NF-TEST-001"
        assert data["summary"]["total_findings"] >= 1
        assert {module["module"] for module in data["modules"]} == {
            "recon",
            "technologies",
            "headers",
            "directories",
        }
        assert all(module["status"] == "success" for module in data["modules"])
        assert data["summary"]["severity_counts"]["high"] >= 1
        html = (session_dir / "report.html").read_text(encoding="utf-8")
        assert "Sensitive path accessible: /.env" in html
        assert "Nightfall Test App" in (session_dir / "report.txt").read_text(encoding="utf-8")
        # Only the local server was contacted, never example.invalid.
        assert "/external" in local_server.request_paths()
        assert all(not path.startswith("http") for path in local_server.request_paths())

    def test_local_scan_returns_zero_when_threshold_not_met(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon",
                "-f",
                "json",
                "-o",
                str(tmp_path / "results"),
                "--fail-on",
                "critical",
            ]
        )
        assert result.exit_code == 0, result.output
        assert "Assessment Summary" in result.output
        assert "Failure threshold reached" not in result.output

    def test_quiet_mode_prints_compact_summary(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--quiet",
                "--scope",
                str(scope_path),
                "-m",
                "recon",
                "-f",
                "json",
                "-o",
                str(tmp_path / "results"),
            ]
        )
        assert result.exit_code == 0, result.output
        assert "NIGHTFALL Summary" in result.output
        assert "Target" in result.output and "Findings" in result.output
        assert "JSON" in result.output
        assert "Assessment Summary" not in result.output
        assert "Modules" not in result.output
        assert "Nightfall Test App" not in result.output

    def test_module_error_returns_three_and_precedes_fail_on(
        self,
        tmp_path: Path,
        local_server: LocalTestServer,
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        bad_wordlist = tmp_path / "bad.txt"
        bad_wordlist.write_text("http://example.com/a\n../secret\nhas space\n", encoding="utf-8")
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon,directories",
                "-f",
                "json",
                "--dir-wordlist",
                str(bad_wordlist),
                "-o",
                str(tmp_path / "results"),
                "--fail-on",
                "info",
            ]
        )
        assert result.exit_code == 3, result.output
        assert "reported errors" in result.output
        # Both conditions are true (recon produced info findings and
        # directories failed), but module errors take precedence over --fail-on.
        assert "Failure threshold reached" in result.output
        session_dir = next((tmp_path / "results").iterdir())
        data = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
        statuses = {module["module"]: module["status"] for module in data["modules"]}
        assert statuses == {"recon": "success", "directories": "error"}
        assert any(module["status"] == "error" for module in data["modules"])

    def test_keyboard_interrupt_returns_130(
        self, tmp_path: Path, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)

        def interrupting_run(self):
            raise KeyboardInterrupt

        monkeypatch.setattr(nightfall.NightfallEngine, "run", interrupting_run)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon",
            ]
        )
        assert result.exit_code == 130
        assert "Interrupted by user." in result.output

    def test_interrupted_report_returns_130_and_ignores_fail_on(
        self, tmp_path: Path, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)

        def interrupted_run(self):
            now = datetime.now(UTC)
            result = ModuleResult(module="recon", status="success", summary="partial")
            result.add_finding("High finding", "high", "desc")
            return ScanReport(
                session_id="NF-TEST-INTERRUPTED",
                target="http://127.0.0.1/",
                intensity="low",
                started_at=now,
                finished_at=now,
                duration_seconds=0.2,
                results=[result],
                scope={"authorized": True, "targets": ["127.0.0.1"]},
                metadata={"interrupted": True},
            )

        monkeypatch.setattr(nightfall.NightfallEngine, "run", interrupted_run)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon",
                "--fail-on",
                "high",
            ]
        )
        assert result.exit_code == 130, result.output
        assert "The scan was interrupted; results are partial." in result.output
        assert "Failure threshold reached" not in result.output

    def test_scan_error_during_engine_returns_three(
        self, tmp_path: Path, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from core.exceptions import ReportError

        scope_path = local_scope_file(tmp_path, local_server)

        def failing_run(self):
            raise ReportError("disk full")

        monkeypatch.setattr(nightfall.NightfallEngine, "run", failing_run)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "recon",
            ]
        )
        assert result.exit_code == 3
        assert "Scan Error" in result.output
        assert "disk full" in result.output

    def test_wpscan_environment_token_is_passed_and_not_echoed(
        self, tmp_path: Path, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)
        captured: dict[str, object] = {}

        class FakeEngine:
            def __init__(self, config, console=None):
                captured["config"] = config

            def run(self):
                now = datetime.now(UTC)
                return ScanReport(
                    session_id="NF-FAKE",
                    target="http://127.0.0.1/",
                    intensity="low",
                    started_at=now,
                    finished_at=now,
                    duration_seconds=0.1,
                    results=[],
                    scope={"authorized": True, "targets": ["127.0.0.1"]},
                )

        monkeypatch.setattr(nightfall, "NightfallEngine", FakeEngine)
        monkeypatch.setenv("WPSCAN_TOKEN", "ENV-SECRET-TOKEN")
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "-m",
                "vulnerabilities",
                "--wpscan",
                "-o",
                str(tmp_path / "results"),
            ]
        )
        assert result.exit_code == 0, result.output
        assert captured["config"].wpscan_token == "ENV-SECRET-TOKEN"
        assert captured["config"].enable_wpscan is True
        assert "ENV-SECRET-TOKEN" not in result.output

    def test_dry_run_does_not_start_engine(
        self, tmp_path: Path, local_server: LocalTestServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        scope_path = local_scope_file(tmp_path, local_server)

        def fail_run(self):
            raise AssertionError("engine.run must not be called for --dry-run")

        monkeypatch.setattr(nightfall.NightfallEngine, "run", fail_run)
        result = invoke(
            [
                "scan",
                f"http://127.0.0.1:{local_server.port}/",
                "--no-banner",
                "--scope",
                str(scope_path),
                "--dry-run",
                "-m",
                "recon",
            ]
        )
        assert result.exit_code == 0, result.output
        assert "DRY RUN" in result.output
        assert local_server.request_paths() == []
