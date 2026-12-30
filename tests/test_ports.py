"""Tests for scope-aware Nmap port planning and the ports module."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from conftest import build_scope_data

from core.config import Intensity, profile_for
from core.exceptions import ConfigError, ScannerError, ScopeViolation, ToolNotFoundError
from core.models import ModuleResult
from core.scope import Scope
from modules.ports import PortsModule, PortPlan, build_port_plan
from scanners.nmap import NmapPort, NmapScanResult


def scope_with(ports: object = None, targets: list[str] | None = None, exclude: list[str] | None = None) -> Scope:
    data = build_scope_data(targets=targets or ["app.example.com"])
    if ports is None:
        data.pop("ports", None)
    else:
        data["ports"] = ports
    if exclude:
        data["exclude"] = exclude
    return Scope.from_dict(data)


class TestBuildPortPlan:
    def test_unrestricted_low_uses_top_ports(self) -> None:
        plan = build_port_plan(scope_with(), intensity="low")
        assert plan.args == ["--top-ports", "100"]
        assert plan.authorized_ports.startswith("all ports")
        assert plan.is_empty is False
        assert "top 100" in plan.description
        assert plan.to_dict()["reason"] is None

    def test_unrestricted_medium_and_high(self) -> None:
        assert build_port_plan(scope_with(), intensity=Intensity.MEDIUM).args == ["--top-ports", "1000"]
        high = build_port_plan(scope_with(), intensity=Intensity.HIGH)
        assert high.args == ["-p", "1-65535"]
        assert "all 65535" in high.description

    def test_explicit_ports_unrestricted(self) -> None:
        plan = build_port_plan(scope_with(), intensity="low", explicit_ports="443,80,8000-8002,81")
        assert plan.args == ["-p", "80-81,443,8000-8002"]
        assert "custom ports 80-81,443,8000-8002" in plan.description

    def test_explicit_ports_intersected_with_scope(self) -> None:
        scope = scope_with(ports="80,443,8000-8010")
        plan = build_port_plan(scope, intensity="low", explicit_ports="22,80,8005,8006,9000")
        assert plan.args == ["-p", "80,8005-8006"]
        assert plan.authorized_ports == "80,443,8000-8010"
        assert "intersected with scope" in plan.description

    def test_explicit_ports_completely_outside_scope(self) -> None:
        scope = scope_with(ports="80,443")
        plan = build_port_plan(scope, intensity="low", explicit_ports="22,3306")
        assert plan.is_empty
        assert plan.args == []
        assert "None of the ports requested" in plan.reason
        assert "80,443" in plan.reason
        assert plan.to_dict()["reason"] == plan.reason

    def test_explicit_ports_invalid_raises_config_error(self) -> None:
        with pytest.raises(ConfigError, match="Invalid --ports value"):
            build_port_plan(scope_with(), intensity="low", explicit_ports="not-a-port")

    def test_small_authorized_scope_uses_explicit_ports(self) -> None:
        scope = scope_with(ports="80,443,8000-8009")  # 12 ports <= top 100
        plan = build_port_plan(scope, intensity="low")
        assert plan.args == ["-p", "80,443,8000-8009"]
        assert "all 12 scope-authorized" in plan.description
        assert "low-intensity top-100 budget" in plan.description

    def test_authorized_scope_equal_to_budget_uses_explicit_ports(self) -> None:
        scope = scope_with(ports="1-100")
        plan = build_port_plan(scope, intensity="low")
        assert plan.args == ["-p", "1-100"]

    def test_large_authorized_scope_uses_top_ports_with_exclusion(self) -> None:
        scope = scope_with(ports="80,443,8000-8200")  # 203 ports > top 100
        plan = build_port_plan(scope, intensity="low")
        assert plan.args[0:2] == ["--top-ports", "100"]
        excluded = plan.args[plan.args.index("--exclude-ports") + 1]
        assert excluded == "1-79,81-442,444-7999,8201-65535"
        assert "excluding ports outside the authorized scope" in plan.description

    def test_high_intensity_with_restricted_scope_scans_every_authorized_port(self) -> None:
        scope = scope_with(ports="1-2000")
        plan = build_port_plan(scope, intensity="high")
        assert plan.args == ["-p", "1-2000"]
        assert "all 2000 scope-authorized" in plan.description

    def test_medium_restricted_scope_larger_than_1000(self) -> None:
        scope = scope_with(ports="1-1500")
        plan = build_port_plan(scope, intensity="medium")
        assert plan.args[:2] == ["--top-ports", "1000"]
        assert plan.args[plan.args.index("--exclude-ports") + 1] == "1501-65535"

    def test_profile_values_match_plan(self) -> None:
        assert profile_for("low").nmap_top_ports == 100
        assert profile_for("medium").nmap_top_ports == 1000
        assert profile_for("high").nmap_top_ports is None


class _StubContext:
    def __init__(self, scope: Scope, *, intensity: str = "low", ports: str | None = None) -> None:
        from core.config import ScanConfig
        from core.validator import validate_target

        profile = profile_for(intensity)
        self.config = ScanConfig(
            target="app.example.com",
            scope_path=Path("scope.yaml"),
            intensity=intensity,  # type: ignore[arg-type]
            timeout=profile.timeout,
            tool_timeout=profile.tool_timeout,
            workers=profile.workers,
            ports=ports,
            output_dir=Path("/tmp/nightfall-tests"),
        )
        self.config.validate()
        self.scope = scope
        self.target = validate_target("app.example.com")
        self.logger = logging.getLogger("test.ports")
        self.http = object()
        self.console = None
        self.session_dir = Path("/tmp")

    def module_logger(self, name: str) -> logging.Logger:
        return self.logger.getChild(name)

    @property
    def workers(self) -> int:
        return self.config.workers


def _result(ports: list[NmapPort], *, state: str = "up", warning: str = "") -> NmapScanResult:
    return NmapScanResult(
        host="app.example.com",
        state=state,
        addresses=[{"addr": "203.0.113.5", "type": "ipv4"}],
        hostnames=["app.example.com"],
        ports=ports,
        command=["nmap", "-Pn", "-sT", "app.example.com"],
        returncode=0,
        duration_seconds=1.25,
        warning=warning,
    )


class TestPortsModule:
    def test_empty_plan_skips_without_running_nmap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="80,443")
        ctx = _StubContext(scope, ports="22")

        def fail(*args, **kwargs):
            raise AssertionError("nmap should not have been invoked")

        monkeypatch.setattr("modules.ports.NmapScanner.scan", fail)
        result = PortsModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert "no requested ports are authorized" in result.summary
        assert "None of the ports requested with --ports fall inside the authorized port ranges" in result.reason
        assert result.finding_count == 0
        assert result.data["port_plan"]["args"] == []

    def test_missing_nmap_gracefully_skips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="80,443")

        def missing(*args, **kwargs):
            raise ToolNotFoundError("nmap not found; sudo apt install nmap")

        monkeypatch.setattr("modules.ports.NmapScanner.scan", missing)
        result = PortsModule().run(_StubContext(scope))  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert result.summary == "Skipped: nmap is not installed"
        assert "apt install nmap" in result.reason
        assert result.finding_count == 0

    def test_scan_success_builds_findings_for_open_ports(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="22,80,443,3306")
        captured: dict[str, object] = {}

        def fake_scan(self, host, **kwargs):
            captured["host"] = host
            captured.update(kwargs)
            return _result(
                [
                    NmapPort(22, "tcp", "open", service="ssh", product="OpenSSH", version="9.6", extrainfo="Ubuntu", reason="syn-ack", cpe=["cpe:/a:openbsd:openssh:9.6"]),
                    NmapPort(80, "tcp", "open", service="http", product="nginx", version="1.24.0", reason="syn-ack"),
                    NmapPort(3306, "tcp", "open", service="mysql", product="MySQL", version="8.0", reason="syn-ack"),
                    NmapPort(443, "tcp", "closed", service="https", reason="reset"),
                    NmapPort(9999, "tcp", "filtered", reason="no-response"),
                ]
            )

        monkeypatch.setattr("modules.ports.NmapScanner.scan", fake_scan)
        result = PortsModule().run(_StubContext(scope))  # type: ignore[arg-type]

        assert result.status == "success"
        assert captured["host"] == "app.example.com"
        assert captured["port_args"] == ["-p", "22,80,443,3306"]
        assert captured["timing"] == "T2"
        assert captured["tool_timeout"] == 180.0
        assert captured["service_detection"] is True
        assert captured["ipv6"] is False

        # Findings are emitted in ascending port order by the module; the
        # engine sorts them by severity before reporting.
        titles = [finding.title for finding in result.findings]
        assert titles == [
            "Potentially sensitive service exposed: Open port 22/tcp (ssh)",
            "Open port 80/tcp (http)",
            "Potentially sensitive service exposed: Open port 3306/tcp (mysql)",
        ]
        ssh, http, mysql = result.findings
        assert ssh.severity == "medium" and mysql.severity == "medium" and http.severity == "info"
        assert ssh.target == "app.example.com:22"
        assert "Product: OpenSSH 9.6" in ssh.evidence
        assert "Extra info: Ubuntu" in ssh.evidence
        assert "CPE: cpe:/a:openbsd:openssh:9.6" in ssh.evidence
        assert "State: open (syn-ack)" in ssh.evidence
        assert ssh.metadata["port"] == 22
        assert "commonly sensitive" in mysql.description

        assert result.data["host"] == "app.example.com"
        assert result.data["host_state"] == "up"
        assert result.data["open_port_count"] == 3
        assert result.data["closed_port_count"] == 1
        assert result.data["filtered_or_other_count"] == 1
        assert [port["port"] for port in result.data["open_ports"]] == [22, 80, 3306]
        assert [port["port"] for port in result.data["filtered_or_other_ports"]] == [9999]
        assert result.data["warning"] is None
        assert result.data["port_plan"]["args"] == ["-p", "22,80,443,3306"]
        assert result.summary == "Host up | 3 open port(s): 22/ssh, 80/http, 3306/mysql | 1 closed | 1 filtered/other"

    def test_no_open_ports_summary_and_ipv6(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="80-90")
        from core.validator import validate_target

        ctx = _StubContext(scope)
        ctx.target = validate_target("::1")
        captured: dict[str, object] = {}

        def fake_scan(self, host, **kwargs):
            captured["ipv6"] = kwargs["ipv6"]
            return _result([NmapPort(80, "tcp", "closed", service="http", reason="reset")])

        monkeypatch.setattr("modules.ports.NmapScanner.scan", fake_scan)
        result = PortsModule().run(ctx)  # type: ignore[arg-type]
        assert captured["ipv6"] is True
        assert result.status == "success"
        assert result.finding_count == 0
        assert "no open ports found" in result.summary
        assert "1 closed" in result.summary

    def test_more_than_eight_open_ports_are_abbreviated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="1-20")
        ports = [NmapPort(port, "tcp", "open", service="svc", reason="syn-ack") for port in range(1, 12)]
        monkeypatch.setattr("modules.ports.NmapScanner.scan", lambda self, host, **kwargs: _result(ports))
        result = PortsModule().run(_StubContext(scope))  # type: ignore[arg-type]
        assert result.finding_count == 11
        assert "+3 more" in result.summary

    def test_scanner_error_propagates_to_engine(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="80")

        def failing(*args, **kwargs):
            raise ScannerError("nmap failed")

        monkeypatch.setattr("modules.ports.NmapScanner.scan", failing)
        with pytest.raises(ScannerError, match="nmap failed"):
            PortsModule().run(_StubContext(scope))  # type: ignore[arg-type]

    def test_scope_violation_propagates(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scope = scope_with(ports="80")

        def violation(*args, **kwargs):
            raise ScopeViolation("out of scope")

        monkeypatch.setattr("modules.ports.NmapScanner.scan", violation)
        with pytest.raises(ScopeViolation):
            PortsModule().run(_StubContext(scope))  # type: ignore[arg-type]
