"""Tests for orchestration, error isolation and reporting in the scan engine."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import build_scope_data, write_scope_file
from rich.console import Console

from core.config import ScanConfig
from core.engine import NightfallEngine
from core.exceptions import ConfigError, ScopeError, ScopeViolation
from core.models import ModuleResult
from core.module import BaseModule


def make_config(tmp_path: Path, **overrides: Any) -> ScanConfig:
    scope_path = overrides.pop("scope_path", None)
    if scope_path is None:
        scope_path = write_scope_file(
            tmp_path / "scope.yaml", targets=["127.0.0.1"], ports="80,443"
        )
    values: dict[str, Any] = {
        "target": "127.0.0.1",
        "scope_path": scope_path,
        "modules": ("recon",),
        "formats": ("json", "txt", "html"),
        "output_dir": tmp_path / "results",
        "timeout": 2.0,
        "tool_timeout": 30.0,
        "workers": 2,
    }
    values.update(overrides)
    config = ScanConfig(**values)
    config.validate()
    return config


class _FakeClient:
    instances: list["_FakeClient"] = []

    def __init__(self, scope, **kwargs: Any) -> None:
        self.scope = scope
        self.kwargs = kwargs
        self.closed = False
        _FakeClient.instances.append(self)

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_client(monkeypatch: pytest.MonkeyPatch):
    _FakeClient.instances = []
    return _FakeClient


def make_engine(
    tmp_path: Path,
    module_classes: list[type[BaseModule]],
    *,
    console: Console | None = None,
    logger: logging.Logger | None = None,
    **config_overrides: Any,
) -> NightfallEngine:
    config = make_config(tmp_path, **config_overrides)
    return NightfallEngine(
        config,
        console=console,
        logger=logger or logging.getLogger("nightfall.engine.tests"),
        module_classes=module_classes,
        http_client_factory=_FakeClient,
    )


class _RecorderModule(BaseModule):
    """Base helper that records calls on the class-level log."""

    calls: list[str] = []

    def __init__(self) -> None:
        type(self).calls.append(f"init:{self.name}")

    def run(self, ctx):
        type(self).calls.append(f"run:{self.name}")
        return ModuleResult(module=self.name, status="success", summary=f"{self.name} ok")


class TestPrepare:
    def test_valid_prepare_returns_scope_and_target(self, tmp_path: Path) -> None:
        engine = make_engine(tmp_path, [])
        scope, target = engine.prepare()
        assert target.canonical == "127.0.0.1/"
        assert scope.engagement == "NF-TEST-001"
        assert "127.0.0.1" in scope.summary()["targets"]

    def test_invalid_config_fails_before_scope(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(tmp_path / "scope.yaml", targets=["127.0.0.1"])
        config = ScanConfig(
            target="127.0.0.1",
            scope_path=scope_path,
            modules=("not-a-module",),
            output_dir=tmp_path / "results",
        )
        engine = NightfallEngine(config, module_classes=[], http_client_factory=_FakeClient)
        with pytest.raises(ConfigError, match="Unknown module"):
            engine.prepare()

    def test_missing_scope_file(self, tmp_path: Path) -> None:
        config = make_config(tmp_path, scope_path=tmp_path / "missing.yaml")
        engine = NightfallEngine(config, module_classes=[], http_client_factory=_FakeClient)
        with pytest.raises(ScopeError):
            engine.prepare()

    def test_out_of_scope_target_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "other.yaml", targets=["example.com"], ports="80,443"
        )
        config = make_config(tmp_path, scope_path=scope_path)
        engine = NightfallEngine(config, module_classes=[], http_client_factory=_FakeClient)
        with pytest.raises(ScopeViolation, match="127.0.0.1"):
            engine.prepare()

    def test_no_authorized_http_candidates(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "ports.yaml", targets=["127.0.0.1"], ports="8080"
        )
        config = make_config(tmp_path, scope_path=scope_path)
        engine = NightfallEngine(config, module_classes=[], http_client_factory=_FakeClient)
        with pytest.raises(ScopeViolation, match="no candidate web port is allowed"):
            engine.prepare()

    def test_expired_scope_rejected(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "expired.yaml",
            targets=["127.0.0.1"],
            ports="80,443",
            expires="2000-01-01T00:00:00Z",
        )
        config = make_config(tmp_path, scope_path=scope_path)
        engine = NightfallEngine(config, module_classes=[], http_client_factory=_FakeClient)
        with pytest.raises(ScopeError, match="expired"):
            engine.prepare()


class TestModuleSelection:
    def test_selection_follows_config_order(self, tmp_path: Path) -> None:
        class Recon(_RecorderModule):
            name = "recon"

        class Dns(_RecorderModule):
            name = "dns"

        engine = make_engine(
            tmp_path, [Recon, Dns], modules=("dns", "recon")
        )
        selected = engine._selected_modules()
        assert [module.name for module in selected] == ["dns", "recon"]

    def test_duplicate_registered_module_is_rejected(self, tmp_path: Path) -> None:
        class ReconA(_RecorderModule):
            name = "recon"

        class ReconB(_RecorderModule):
            name = "recon"

        engine = make_engine(tmp_path, [ReconA, ReconB])
        with pytest.raises(ConfigError, match="Duplicate module registered: recon"):
            engine._selected_modules()

    def test_selected_module_missing_from_registry(self, tmp_path: Path) -> None:
        class Dns(_RecorderModule):
            name = "dns"

        engine = make_engine(tmp_path, [Dns], modules=("recon",))
        with pytest.raises(ConfigError, match="Module 'recon' is selected but not registered"):
            engine._selected_modules()


class TestRunBehavior:
    def test_modules_run_in_order_and_reports_written(self, tmp_path: Path) -> None:
        calls: list[str] = []

        class Recon(BaseModule):
            name = "recon"

            def run(self, ctx):
                calls.append("recon")
                assert ctx.config.modules == ("recon", "headers")
                assert ctx.session_dir.is_dir()
                ctx._base_response = SimpleNamespace(url="http://127.0.0.1:8080/base?x=1")
                result = ModuleResult(module="wrong-name", status="success", summary="recon ok")
                result.add_finding("Low issue", "low", "low desc")
                result.add_finding("High issue", "high", "high desc")
                return result

        class Headers(BaseModule):
            name = "headers"

            def run(self, ctx):
                calls.append("headers")
                result = ModuleResult(module="headers", status="success", summary="headers ok")
                result.add_finding("Medium issue", "medium", "medium desc")
                return result

        console_stream = io.StringIO()
        console = Console(file=console_stream, force_terminal=False, width=120)
        logger = logging.getLogger("nightfall.engine.run")
        logger.setLevel(logging.DEBUG)
        engine = make_engine(
            tmp_path,
            [Recon, Headers],
            console=console,
            logger=logger,
            modules=("recon", "headers"),
        )
        report = engine.run()

        assert calls == ["recon", "headers"]
        assert _FakeClient.instances and _FakeClient.instances[0].closed is True
        assert [result.module for result in report.results] == ["recon", "headers"]
        # Module name is overwritten with the registered module name and
        # findings within each result are severity-sorted by the engine.
        recon_result = report.results[0]
        assert [finding.title for finding in recon_result.findings] == ["High issue", "Low issue"]
        assert all(finding.module == "wrong-name" for finding in recon_result.findings)
        assert report.base_url == "http://127.0.0.1:8080/base"
        assert report.target == "127.0.0.1/"
        assert report.intensity == "medium"
        assert report.interrupted is False
        assert report.metadata["scope_violation"] is False
        assert report.metadata["target_original"] == "127.0.0.1"
        assert report.metadata["enable_nikto"] is False
        assert report.metadata["enable_wpscan"] is False
        assert report.status_counts == {"success": 2, "skipped": 0, "error": 0}
        assert report.severity_counts["high"] == 1
        assert report.severity_counts["medium"] == 1
        assert report.severity_counts["low"] == 1

        # All three report formats are present and consistent.
        assert set(report.artifacts) == {"json", "txt", "html"}
        for fmt, path in report.artifacts.items():
            assert Path(path).is_file(), fmt
            assert Path(path).name == f"report.{fmt}"
        data = json.loads(Path(report.artifacts["json"]).read_text(encoding="utf-8"))
        assert data["report"]["session_id"] == report.session_id
        assert data["report"]["base_url"] == "http://127.0.0.1:8080/base"
        assert data["summary"]["total_findings"] == 3
        assert data["authorization"]["engagement"] == "NF-TEST-001"

        # Per-session nightfall.log is written and the handler is detached after run.
        log_path = next(Path(report.artifacts["json"]).parent.glob("nightfall.log"))
        log_text = log_path.read_text(encoding="utf-8")
        assert f"Starting session {report.session_id}" in log_text
        assert "Module 1/2 starting: recon" in log_text
        assert "Module recon finished: status=success findings=2" in log_text
        assert "Module headers finished: status=success findings=1" in log_text
        assert "Reports written:" in log_text
        assert f"Session {report.session_id} finished" in log_text
        nightfall_logger = logging.getLogger("nightfall")
        assert not any(
            isinstance(handler, logging.FileHandler) for handler in nightfall_logger.handlers
        )

        output = console_stream.getvalue()
        assert report.session_id in output
        assert "[1/2]" in output and "[2/2]" in output
        assert "recon" in output and "headers" in output
        assert "recon ok" in output

    def test_quiet_mode_suppresses_console_output(self, tmp_path: Path) -> None:
        class Recon(_RecorderModule):
            name = "recon"

        stream = io.StringIO()
        console = Console(file=stream, force_terminal=False, width=120)
        engine = make_engine(
            tmp_path, [Recon], console=console, quiet=True, modules=("recon",)
        )
        report = engine.run()
        assert report.status_counts["success"] == 1
        assert stream.getvalue() == ""

    def test_preflight_skip_does_not_call_run(self, tmp_path: Path) -> None:
        calls: list[str] = []

        class Dns(BaseModule):
            name = "dns"

            def preflight(self, ctx):
                calls.append("preflight:dns")
                return "DNS is not applicable to this target"

            def run(self, ctx):
                calls.append("run:dns")
                raise AssertionError("preflight skip must prevent run()")

        class Recon(BaseModule):
            name = "recon"

            def run(self, ctx):
                calls.append("run:recon")
                return ModuleResult(module=self.name, status="success", summary="recon ok")

        engine = make_engine(tmp_path, [Dns, Recon], modules=("dns", "recon"))
        report = engine.run()
        assert calls == ["preflight:dns", "run:recon"]
        dns_result = report.results[0]
        assert dns_result.status == "skipped"
        assert dns_result.summary == "Skipped: DNS is not applicable to this target"
        assert dns_result.reason == "DNS is not applicable to this target"
        assert report.results[1].status == "success"

    def test_nightfall_error_is_isolated(self, tmp_path: Path) -> None:
        class Broken(BaseModule):
            name = "recon"

            def run(self, ctx):
                raise ConfigError("bad wordlist")

        class Working(_RecorderModule):
            name = "headers"

        engine = make_engine(tmp_path, [Broken, Working], modules=("recon", "headers"))
        report = engine.run()
        broken, working = report.results
        assert broken.status == "error"
        assert broken.summary == "Module failed"
        assert broken.error == "bad wordlist"
        assert working.status == "success"

    def test_unexpected_exception_is_isolated(self, tmp_path: Path) -> None:
        class Broken(BaseModule):
            name = "recon"

            def run(self, ctx):
                raise RuntimeError("boom")

        class Working(_RecorderModule):
            name = "headers"

        engine = make_engine(tmp_path, [Broken, Working], modules=("recon", "headers"))
        report = engine.run()
        assert report.results[0].status == "error"
        assert report.results[0].summary == "Unexpected module error"
        assert report.results[0].error == "RuntimeError: boom"
        assert report.results[1].status == "success"
        # The failure does not prevent final report generation.
        assert set(report.artifacts) == {"json", "txt", "html"}

    def test_invalid_return_value_is_error(self, tmp_path: Path) -> None:
        class BadReturn(BaseModule):
            name = "recon"

            def run(self, ctx):
                return {"not": "a module result"}

        engine = make_engine(tmp_path, [BadReturn], modules=("recon",))
        report = engine.run()
        result = report.results[0]
        assert result.status == "error"
        assert result.summary == "Module returned an invalid result"
        assert "Expected ModuleResult, got dict" in result.error

    def test_scope_violation_stops_remaining_modules(self, tmp_path: Path) -> None:
        calls: list[str] = []

        class Violating(BaseModule):
            name = "recon"

            def run(self, ctx):
                calls.append("recon")
                raise ScopeViolation("redirect to example.invalid blocked")

        class NeverRuns(BaseModule):
            name = "headers"

            def run(self, ctx):
                calls.append("headers")
                return ModuleResult(module="headers", summary="should not run")

        engine = make_engine(
            tmp_path, [Violating, NeverRuns], modules=("recon", "headers")
        )
        report = engine.run()
        assert calls == ["recon"]
        violating, skipped = report.results
        assert violating.status == "error"
        assert violating.summary == "Blocked by authorization scope enforcement"
        assert violating.error == "Blocked out-of-scope operation: redirect to example.invalid blocked"
        assert skipped.status == "skipped"
        assert skipped.summary == "Skipped: scan stopped before this module ran"
        assert skipped.reason == "redirect to example.invalid blocked"
        assert report.metadata["scope_violation"] is True
        assert report.metadata["stop_reason"] == "redirect to example.invalid blocked"
        assert report.interrupted is False
        assert report.status_counts == {"success": 0, "skipped": 1, "error": 1}
        assert _FakeClient.instances[0].closed is True

    def test_keyboard_interrupt_stops_remaining_modules(self, tmp_path: Path) -> None:
        class Interrupting(BaseModule):
            name = "recon"

            def run(self, ctx):
                raise KeyboardInterrupt

        class NeverRuns(BaseModule):
            name = "headers"

            def run(self, ctx):
                raise AssertionError("must not run after interruption")

        engine = make_engine(
            tmp_path, [Interrupting, NeverRuns], modules=("recon", "headers")
        )
        report = engine.run()
        interrupted, skipped = report.results
        assert interrupted.status == "error"
        assert interrupted.summary == "Interrupted by user"
        assert interrupted.error == "Scan interrupted by user."
        assert skipped.status == "skipped"
        assert report.interrupted is True
        assert report.metadata["stop_reason"] == "Scan interrupted by user."
        assert report.metadata["scope_violation"] is False
        assert _FakeClient.instances[0].closed is True

    def test_http_client_is_closed_when_module_raises(self, tmp_path: Path) -> None:
        class Broken(BaseModule):
            name = "recon"

            def run(self, ctx):
                raise RuntimeError("boom")

        engine = make_engine(tmp_path, [Broken], modules=("recon",))
        engine.run()
        assert _FakeClient.instances[0].closed is True
        assert not any(
            isinstance(handler, logging.FileHandler)
            for handler in logging.getLogger("nightfall").handlers
        )

    def test_prepare_failure_does_not_create_session_dir(self, tmp_path: Path) -> None:
        scope_path = write_scope_file(
            tmp_path / "other.yaml", targets=["example.com"], ports="80"
        )
        engine = make_engine(tmp_path, [], scope_path=scope_path)
        with pytest.raises(ScopeViolation):
            engine.run()
        output_dir = tmp_path / "results"
        assert not output_dir.exists() or not list(output_dir.iterdir())

    def test_custom_report_generator_is_used(self, tmp_path: Path) -> None:
        from reports.generator import ReportGenerator

        class Recon(_RecorderModule):
            name = "recon"

        config = make_config(tmp_path, modules=("recon",), formats=("txt",))
        generator = ReportGenerator(tmp_path / "custom-results")
        engine = NightfallEngine(
            config,
            logger=logging.getLogger("nightfall.engine.custom"),
            module_classes=[Recon],
            http_client_factory=_FakeClient,
            report_generator=generator,
        )
        report = engine.run()
        assert list(report.artifacts) == ["txt"]
        assert Path(report.artifacts["txt"]).parent.parent == (tmp_path / "custom-results").resolve()

    def test_empty_module_list_after_config_validation_is_impossible(
        self, tmp_path: Path
    ) -> None:
        # Guard document: config.validate rejects an empty module list before
        # the engine can execute anything.
        with pytest.raises(ConfigError, match="At least one module"):
            make_config(tmp_path, modules=())
