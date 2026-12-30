"""Tests for vulnerability-scanner orchestration (scanners are stubbed)."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import modules.vulnerabilities as vuln_module
from core.config import ScanConfig
from core.exceptions import ScannerError, ScannerNotApplicable, ToolNotFoundError
from modules.vulnerabilities import (
    _DEFAULT_RECOMMENDATION,
    VulnerabilityModule,
)


def make_ctx(**config_overrides: Any):
    values: dict[str, Any] = {
        "target": "https://app.example.com/",
        "scope_path": Path("scope.yaml"),
        "timeout": 10.0,
        "tool_timeout": 300.0,
        "output_dir": Path("/tmp/nightfall-tests"),
    }
    values.update(config_overrides)
    config = ScanConfig(**values)
    config.validate()
    return SimpleNamespace(
        config=config,
        module_logger=lambda name: logging.getLogger(f"test.vuln.{name}"),
        base_url="https://app.example.com/",
    )


class _StubScanner:
    """Configurable stand-in for a scanner wrapper."""

    def __init__(
        self,
        name: str,
        *,
        available: bool = True,
        result: Any = None,
        error: BaseException | None = None,
    ) -> None:
        self.name = name
        self.available = available
        self.result = result
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def is_available(self) -> bool:
        return self.available

    def scan(self, target_url: str, **kwargs: Any) -> Any:
        self.calls.append({"target_url": target_url, **kwargs})
        if self.error is not None:
            raise self.error
        return self.result


def _nuclei_result(**overrides: Any):
    defaults: dict[str, Any] = {
        "findings": [
            {
                "title": "Nuclei finding",
                "severity": "high",
                "description": "desc",
                "recommendation": "",
                "evidence": "evidence",
                "target": "https://app.example.com/x",
                "metadata": {"template_id": "tpl-1"},
            }
        ],
        "command": ["nuclei", "-target", "https://app.example.com/"],
        "duration_seconds": 1.23456,
        "warning": "",
        "malformed_lines": 0,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _nikto_result(**overrides: Any):
    defaults: dict[str, Any] = {
        "findings": [
            {
                "title": "Nikto finding",
                "severity": "medium",
                "description": "desc",
                "recommendation": "fix it",
                "evidence": "GET /x",
                "target": "https://app.example.com/x",
                "metadata": {"id": "1"},
            }
        ],
        "host_info": {"ip": "203.0.113.5"},
        "command": ["nikto", "-h", "https://app.example.com/"],
        "duration_seconds": 2.0,
        "warning": "minor warning",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _wpscan_result(**overrides: Any):
    defaults: dict[str, Any] = {
        "findings": [
            {
                "title": "WordPress finding",
                "severity": "low",
                "description": "desc",
                "recommendation": "update",
                "evidence": "version 6.0",
                "target": "https://app.example.com/",
                "metadata": {"component": "core"},
            }
        ],
        "data": {"version": {"number": "6.0"}},
        "command": ["wpscan", "--url", "https://app.example.com/"],
        "duration_seconds": 3.0,
        "warning": "",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _install(
    monkeypatch: pytest.MonkeyPatch,
    *,
    nuclei: _StubScanner | None = None,
    nikto: _StubScanner | None = None,
    wpscan: _StubScanner | None = None,
) -> tuple[_StubScanner, _StubScanner, _StubScanner]:
    nuclei = nuclei or _StubScanner("nuclei", available=False)
    nikto = nikto or _StubScanner("nikto", available=False)
    wpscan = wpscan or _StubScanner("wpscan", available=False)
    monkeypatch.setattr(vuln_module, "NucleiScanner", lambda: nuclei)
    monkeypatch.setattr(vuln_module, "NiktoScanner", lambda: nikto)
    monkeypatch.setattr(vuln_module, "WPScanScanner", lambda: wpscan)
    return nuclei, nikto, wpscan


class TestAvailabilityAndSelection:
    def test_no_scanner_available_skips_with_reasons(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install(monkeypatch)
        result = VulnerabilityModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert result.summary == "Skipped: no vulnerability scanner available"
        assert "nuclei: nuclei is not installed or not on PATH" in result.reason
        data = result.data["scanners"]
        assert data["nuclei"] == {
            "enabled": True,
            "available": False,
            "status": "skipped",
            "reason": "nuclei is not installed or not on PATH",
        }
        assert data["nikto"] == {
            "enabled": False,
            "available": False,
            "status": "disabled",
            "reason": "disabled for this engagement",
        }

    def test_all_disabled_or_unavailable_reports_none_enabled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", available=False),
        )
        # Even though nuclei is always requested, it is unavailable; nikto and
        # wpscan are disabled by default.
        result = VulnerabilityModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert "nuclei" in result.reason

    def test_disabled_scanner_is_never_scanned(self, monkeypatch: pytest.MonkeyPatch) -> None:
        nuclei, nikto, wpscan = _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            nikto=_StubScanner("nikto", available=True, result=_nikto_result()),
        )
        result = VulnerabilityModule().run(make_ctx(enable_nikto=False))  # type: ignore[arg-type]
        assert result.status == "success"
        assert len(nuclei.calls) == 1
        assert nikto.calls == []
        assert wpscan.calls == []
        data = result.data["scanners"]
        assert data["nikto"]["enabled"] is False
        assert data["nikto"]["status"] == "disabled"
        assert data["wpscan"]["status"] == "disabled"
        assert data["nuclei"]["enabled"] is True
        assert data["nuclei"]["available"] is True
        assert data["nuclei"]["status"] == "success"
        assert result.summary == "Nuclei: 1 finding(s)"


class TestScannerInvocation:
    def test_nuclei_arguments_and_finding_mapping(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        nuclei = _StubScanner("nuclei", result=_nuclei_result())
        _install(monkeypatch, nuclei=nuclei)
        templates = tmp_path / "templates"
        templates.mkdir()
        ctx = make_ctx(
            nuclei_tags=("cve", "exposure"),
            nuclei_templates=templates,
            nuclei_rate_limit=15,
            nuclei_concurrency=7,
        )
        result = VulnerabilityModule().run(ctx)  # type: ignore[arg-type]
        assert nuclei.calls == [
            {
                "target_url": "https://app.example.com/",
                "tags": ("cve", "exposure"),
                "templates": templates,
                "rate_limit": 15,
                "concurrency": 7,
                "timeout": 10,
                "tool_timeout": 300.0,
            }
        ]
        assert result.status == "success"
        entry = result.data["scanners"]["nuclei"]
        assert entry["finding_count"] == 1
        assert entry["duration_seconds"] == 1.235
        assert entry["warning"] is None
        assert entry["malformed_lines"] == 0
        assert entry["safe_profile"] == {
            "excluded_tags": ["dos", "fuzz", "intrusive", "brute-force", "bruteforce"],
            "protocol_types": ["http", "dns", "ssl"],
            "interactsh": False,
            "follow_redirects": False,
            "requested_tags": ["cve", "exposure"],
        }
        finding = result.findings[0]
        assert finding.title == "Nuclei finding"
        assert finding.severity == "high"
        assert finding.module == "vulnerabilities"
        assert finding.metadata == {"template_id": "tpl-1", "scanner": "nuclei"}
        # Empty recommendation falls back to the safe default review advice.
        assert finding.recommendation == _DEFAULT_RECOMMENDATION

    def test_nikto_arguments_and_entry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        nikto = _StubScanner("nikto", result=_nikto_result())
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result(findings=[])),
            nikto=nikto,
        )
        result = VulnerabilityModule().run(
            make_ctx(enable_nikto=True, verify_tls=False, tool_timeout=900.0, timeout=12.5)  # type: ignore[arg-type]
        )
        assert nikto.calls == [
            {
                "target_url": "https://app.example.com/",
                "tuning": "123bde",
                "max_time": 600.0,
                "timeout": 12.5,
                "tool_timeout": 900.0,
                "user_agent": "Nightfall/1.0 (+authorized-security-assessment)",
                "verify_tls": False,
            }
        ]
        entry = result.data["scanners"]["nikto"]
        assert entry["status"] == "success"
        assert entry["finding_count"] == 1
        assert entry["warning"] == "minor warning"
        assert entry["host_info"] == {"ip": "203.0.113.5"}
        assert entry["tuning"] == "123bde"
        finding = result.findings[0]
        assert finding.metadata["scanner"] == "nikto"
        assert finding.recommendation == "fix it"
        # Findings from multiple scanners are combined in the module result.
        assert result.finding_count == 1

    def test_wpscan_arguments_token_and_summary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        wpscan = _StubScanner("wpscan", result=_wpscan_result())
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            wpscan=wpscan,
        )
        result = VulnerabilityModule().run(
            make_ctx(enable_wpscan=True, wpscan_token="TOKEN", workers=5, verify_tls=False)  # type: ignore[arg-type]
        )
        assert wpscan.calls == [
            {
                "target_url": "https://app.example.com/",
                "timeout": 10.0,
                "tool_timeout": 300.0,
                "workers": 5,
                "verify_tls": False,
                "token": "TOKEN",
            }
        ]
        entry = result.data["scanners"]["wpscan"]
        assert entry["status"] == "success"
        assert entry["api_token_used"] is True
        assert entry["summary"] == {"version": {"number": "6.0"}}
        assert entry["finding_count"] == 1
        assert [finding.metadata["scanner"] for finding in result.findings] == ["nuclei", "wpscan"]
        assert result.summary == "Nuclei: 1 finding(s) | WPScan: 1 finding(s)"
        # The token must never be copied into report data or findings.
        assert "TOKEN" not in repr(result.data)

    def test_wpscan_without_token(self, monkeypatch: pytest.MonkeyPatch) -> None:
        wpscan = _StubScanner("wpscan", result=_wpscan_result())
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            wpscan=wpscan,
        )
        result = VulnerabilityModule().run(make_ctx(enable_wpscan=True))  # type: ignore[arg-type]
        assert wpscan.calls[0]["token"] is None
        assert result.data["scanners"]["wpscan"]["api_token_used"] is False

    def test_timeout_rounding_minimum_one(self, monkeypatch: pytest.MonkeyPatch) -> None:
        nuclei = _StubScanner("nuclei", result=_nuclei_result())
        _install(monkeypatch, nuclei=nuclei)
        VulnerabilityModule().run(make_ctx(timeout=0.2))  # type: ignore[arg-type]
        assert nuclei.calls[0]["timeout"] == 1


class TestErrorIsolation:
    def test_tool_not_found_marks_scanner_skipped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        nuclei = _StubScanner("nuclei", error=ToolNotFoundError("nuclei vanished"))
        _install(monkeypatch, nuclei=nuclei)
        result = VulnerabilityModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert result.summary == "Skipped: no vulnerability scanner could run"
        entry = result.data["scanners"]["nuclei"]
        assert entry["status"] == "skipped"
        assert entry["reason"] == "nuclei vanished"
        assert entry["error"] is None

    def test_scanner_not_applicable_is_skipped_while_others_continue(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            wpscan=_StubScanner(
                "wpscan",
                result=_wpscan_result(),
                error=ScannerNotApplicable("Target is not running WordPress"),
            ),
        )
        result = VulnerabilityModule().run(make_ctx(enable_wpscan=True))  # type: ignore[arg-type]
        assert result.status == "success"
        entry = result.data["scanners"]["wpscan"]
        assert entry["status"] == "skipped"
        assert "not running WordPress" in entry["reason"]
        assert entry["error"] is None
        assert result.summary.startswith("Nuclei: 1 finding(s)")
        assert "WPScan: skipped (Target is not running WordPress)" in result.summary

    def test_scanner_error_with_other_success(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            nikto=_StubScanner("nikto", result=_nikto_result(), error=ScannerError("nikto crashed")),
        )
        result = VulnerabilityModule().run(make_ctx(enable_nikto=True))  # type: ignore[arg-type]
        assert result.status == "success"
        entry = result.data["scanners"]["nikto"]
        assert entry["status"] == "error"
        assert entry["error"] == "nikto crashed"
        assert "Nikto: error (nikto crashed)" in result.summary

    def test_all_runnable_scanners_failing_is_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", error=ScannerError("nuclei exit 2")),
            nikto=_StubScanner("nikto", error=ScannerError("nikto timeout")),
        )
        result = VulnerabilityModule().run(make_ctx(enable_nikto=True))  # type: ignore[arg-type]
        assert result.status == "error"
        assert result.summary == "Vulnerability scanners failed"
        assert result.error == "nuclei: nuclei exit 2; nikto: nikto timeout"
        assert result.finding_count == 0

    def test_unexpected_exception_is_isolated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", result=_nuclei_result()),
            wpscan=_StubScanner("wpscan", error=RuntimeError("boom"), result=_wpscan_result()),
        )
        result = VulnerabilityModule().run(make_ctx(enable_wpscan=True))  # type: ignore[arg-type]
        assert result.status == "success"
        entry = result.data["scanners"]["wpscan"]
        assert entry["status"] == "error"
        assert entry["error"] == "RuntimeError: boom"
        assert result.summary.startswith("Nuclei: 1 finding(s)")

    def test_nikto_only_failure_marks_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install(
            monkeypatch,
            nuclei=_StubScanner("nuclei", available=False),
            nikto=_StubScanner("nikto", error=ScannerError("failed")),
        )
        result = VulnerabilityModule().run(make_ctx(enable_nikto=True))  # type: ignore[arg-type]
        assert result.status == "error"
        assert result.error == "nikto: failed"
        assert result.data["scanners"]["nuclei"]["status"] == "skipped"
        assert result.data["scanners"]["wpscan"]["status"] == "disabled"

    def test_all_findings_scanner_metadata_defaults(self, monkeypatch: pytest.MonkeyPatch) -> None:
        nuclei = _StubScanner(
            "nuclei",
            result=_nuclei_result(
                findings=[
                    {
                        "title": "",
                        "severity": "",
                        "description": "",
                        "recommendation": "",
                        "evidence": "",
                        "target": "",
                        "metadata": None,
                    },
                    {
                        "title": "Other",
                        "severity": "info",
                        "description": "d",
                        "recommendation": "r",
                        "evidence": "e",
                        "target": "https://app.example.com/y",
                        "metadata": {"scanner": "custom"},
                    },
                ]
            ),
        )
        _install(monkeypatch, nuclei=nuclei)
        result = VulnerabilityModule().run(make_ctx())  # type: ignore[arg-type]
        first, second = result.findings
        assert first.title == "nuclei finding"
        assert first.severity == "info"
        assert first.target == "https://app.example.com/"
        assert first.metadata == {"scanner": "nuclei"}
        assert second.metadata == {"scanner": "custom"}
