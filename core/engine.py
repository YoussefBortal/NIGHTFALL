"""Scan orchestration engine.

The engine validates configuration, target and authorization scope before any
module runs, inserts a Rich console layer, catches expected and unexpected
module failures, writes all report formats, and returns the ScanReport.
"""

from __future__ import annotations

import logging
import secrets
import time
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.text import Text

from core.config import ScanConfig
from core.exceptions import ConfigError, NightfallError, ScopeViolation
from core.http import ScopedHttpClient, normalize_base_url
from core.logger import add_file_handler, get_logger, remove_file_handler
from core.models import ModuleResult, ScanReport
from core.module import BaseModule, ScanContext
from core.scope import Scope
from core.validator import Target, validate_target
from modules import MODULE_CLASSES
from reports.generator import ReportGenerator
from utils.colors import STATUS_SYMBOLS, status_style
from utils.helpers import format_duration, utcnow

HttpClientFactory = Callable[..., ScopedHttpClient]


class NightfallEngine:
    """Coordinates one complete assessment session."""

    def __init__(
        self,
        config: ScanConfig,
        *,
        console: Console | None = None,
        logger: logging.Logger | None = None,
        module_classes: Iterable[type[BaseModule]] | None = None,
        http_client_factory: HttpClientFactory | None = None,
        report_generator: ReportGenerator | None = None,
    ) -> None:
        self.config = config
        self.console = console
        self.logger = logger or get_logger("engine")
        self.module_classes: tuple[type[BaseModule], ...] = tuple(
            module_classes if module_classes is not None else MODULE_CLASSES
        )
        self.http_client_factory: HttpClientFactory = http_client_factory or ScopedHttpClient
        self.report_generator = report_generator or ReportGenerator(config.output_dir)

    # ------------------------------------------------------------------ setup
    def prepare(self) -> tuple[Scope, Target]:
        """Validate configuration, target and scope without touching the target."""

        self.config.validate()
        target = validate_target(self.config.target)
        scope = Scope.load(self.config.scope_path)
        scope.ensure_target_allowed(target)
        if not scope.authorized_candidates(target):
            raise ScopeViolation(
                "Scope violation: no authorized HTTP(S) base URL candidate exists for this target."
            )
        return scope, target

    def _selected_modules(self) -> list[BaseModule]:
        registry: dict[str, BaseModule] = {}
        for module_class in self.module_classes:
            instance = module_class()
            if instance.name in registry:
                raise ConfigError(f"Duplicate module registered: {instance.name}")
            registry[instance.name] = instance
        selected: list[BaseModule] = []
        for name in self.config.modules:
            if name not in registry:
                raise ConfigError(f"Module '{name}' is selected but not registered in the engine.")
            selected.append(registry[name])
        return selected

    # ------------------------------------------------------------------ output
    def _emit(self, text: Text) -> None:
        if self.console is not None and not self.config.quiet:
            self.console.print(text)

    def _emit_result(self, result: ModuleResult, index: int, total: int) -> None:
        if self.console is None or self.config.quiet:
            return
        style = status_style(result.status)
        symbol = STATUS_SYMBOLS.get(result.status, "?")
        header = Text()
        header.append(f"[{index}/{total}] ", style="nf.muted")
        header.append(f"{result.module:<15} ", style="bold white")
        header.append(f"{symbol} {result.status.upper():<7} ", style=style)
        header.append(format_duration(result.duration_seconds), style="nf.muted")
        self.console.print(header)
        if result.summary:
            self.console.print(Text(f"        {result.summary}", style="white"))
        if result.reason:
            self.console.print(Text(f"        reason: {result.reason}", style="nf.warn"))
        if result.error:
            self.console.print(Text(f"        error: {result.error}", style="nf.error"))

    # ------------------------------------------------------------------ run
    def run(self) -> ScanReport:
        """Execute the assessment and return the populated report."""

        overall_started_perf = time.perf_counter()
        started_at: datetime = utcnow()

        scope, target = self.prepare()
        modules = self._selected_modules()
        session_id = f"NF-{started_at.strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"
        session_dir = self.report_generator.create_session_dir(
            target.host, session_id=session_id, started_at=started_at
        )

        file_handler: logging.Handler | None = None
        http_client: ScopedHttpClient | None = None
        results: list[ModuleResult] = []
        interrupted = False
        stopped_by_scope = False
        stop_reason = ""

        try:
            file_handler = add_file_handler(session_dir / "nightfall.log")
            self.logger.info(
                "Starting session %s | target=%s | engagement=%s | intensity=%s | modules=%s",
                session_id,
                target.canonical,
                scope.engagement,
                self.config.intensity,
                ",".join(self.config.modules),
            )
            self.logger.info("Authorization scope: %s", scope.summary())
            self._emit(
                Text(
                    f"Session {session_id}  |  scope: {scope.engagement}  |  intensity: {self.config.intensity.value}",
                    style="nf.muted",
                )
            )
            self._emit(Text(f"Output directory: {session_dir}", style="nf.muted"))
            self._emit(Text(""))

            http_client = self.http_client_factory(
                scope,
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
                user_agent=self.config.user_agent,
                max_redirects=self.config.max_redirects,
                max_body_bytes=self.config.max_body_bytes,
                logger=self.logger.getChild("http"),
            )
            context = ScanContext(
                config=self.config,
                target=target,
                scope=scope,
                http=http_client,
                logger=self.logger,
                console=self.console,  # type: ignore[arg-type]
                session_dir=session_dir,
            )

            total = len(modules)
            index = 1
            while index <= total:
                module = modules[index - 1]
                module_started = utcnow()
                module_started_perf = time.perf_counter()
                self.logger.info("Module %s/%s starting: %s", index, total, module.name)
                result: ModuleResult | None = None
                stop_after_this = False

                try:
                    preflight_reason = module.preflight(context)
                    if preflight_reason:
                        result = ModuleResult(
                            module=module.name,
                            status="skipped",
                            summary=f"Skipped: {preflight_reason}",
                            reason=preflight_reason,
                            started_at=module_started,
                        )
                    elif self.console is not None and not self.config.quiet and self.console.is_terminal:
                        with self.console.status(
                            f"[nf.info]Running {module.name} ({index}/{total})...[/]",
                            spinner="dots",
                        ):
                            result = module.run(context)
                    else:
                        result = module.run(context)
                except KeyboardInterrupt:
                    interrupted = True
                    stop_reason = "Scan interrupted by user."
                    result = ModuleResult(
                        module=module.name,
                        status="error",
                        summary="Interrupted by user",
                        error=stop_reason,
                        started_at=module_started,
                    )
                    stop_after_this = True
                except ScopeViolation as exc:
                    stopped_by_scope = True
                    stop_reason = str(exc)
                    result = ModuleResult(
                        module=module.name,
                        status="error",
                        summary="Blocked by authorization scope enforcement",
                        error=f"Blocked out-of-scope operation: {exc}",
                        started_at=module_started,
                    )
                    stop_after_this = True
                    self.logger.error("Scope violation in module %s: %s", module.name, exc)
                except NightfallError as exc:
                    result = ModuleResult(
                        module=module.name,
                        status="error",
                        summary="Module failed",
                        error=str(exc),
                        started_at=module_started,
                    )
                    self.logger.error("Module %s failed: %s", module.name, exc)
                except Exception as exc:  # unexpected bug: isolate and report, keep running
                    result = ModuleResult(
                        module=module.name,
                        status="error",
                        summary="Unexpected module error",
                        error=f"{type(exc).__name__}: {exc}",
                        started_at=module_started,
                    )
                    self.logger.exception("Unexpected error in module %s", module.name)

                if not isinstance(result, ModuleResult):
                    result = ModuleResult(
                        module=module.name,
                        status="error",
                        summary="Module returned an invalid result",
                        error=f"Expected ModuleResult, got {type(result).__name__}",
                        started_at=module_started,
                    )

                result.module = module.name
                result.started_at = module_started
                result.duration_seconds = time.perf_counter() - module_started_perf
                if result.findings:
                    result.findings.sort(key=lambda finding: finding.sort_key())
                results.append(result)
                self.logger.info(
                    "Module %s finished: status=%s findings=%s duration=%.3fs summary=%s%s",
                    module.name,
                    result.status,
                    result.finding_count,
                    result.duration_seconds,
                    result.summary,
                    f" error={result.error}" if result.error else "",
                )
                self._emit_result(result, index, total)

                if stop_after_this:
                    # Explicitly record that remaining modules were not executed.
                    for remaining_index, remaining in enumerate(modules[index:], start=index + 1):
                        skipped = ModuleResult(
                            module=remaining.name,
                            status="skipped",
                            summary="Skipped: scan stopped before this module ran",
                            reason=stop_reason,
                            started_at=utcnow(),
                        )
                        results.append(skipped)
                        self.logger.info("Module %s not run: %s", remaining.name, stop_reason)
                        self._emit_result(skipped, remaining_index, total)
                    break
                index += 1

            finished_at = utcnow()
            duration_seconds = time.perf_counter() - overall_started_perf
            base_url: str | None = None
            if context._base_response is not None:  # noqa: SLF001 - intentional shared cache
                try:
                    base_url = normalize_base_url(context._base_response.url)  # noqa: SLF001
                except NightfallError:
                    base_url = context._base_response.url  # noqa: SLF001

            report = ScanReport(
                session_id=session_id,
                target=target.canonical,
                base_url=base_url,
                intensity=self.config.intensity.value,
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=duration_seconds,
                results=results,
                scope=scope.summary(),
                metadata={
                    "interrupted": interrupted,
                    "scope_violation": stopped_by_scope,
                    "stop_reason": stop_reason or None,
                    "target_original": target.original,
                    "timeout_seconds": self.config.timeout,
                    "tool_timeout_seconds": self.config.tool_timeout,
                    "workers": self.config.workers,
                    "verify_tls": self.config.verify_tls,
                    "nuclei_rate_limit": self.config.nuclei_rate_limit,
                    "nuclei_concurrency": self.config.nuclei_concurrency,
                    "enable_nikto": self.config.enable_nikto,
                    "enable_wpscan": self.config.enable_wpscan,
                },
            )
            written = self.report_generator.write(report, session_dir, self.config.formats)
            self.logger.info("Reports written: %s", {fmt: str(path) for fmt, path in written.items()})
            self.logger.info(
                "Session %s finished: findings=%s duration=%.2fs interrupted=%s scope_violation=%s",
                session_id,
                len(report.findings),
                duration_seconds,
                interrupted,
                stopped_by_scope,
            )
            return report
        finally:
            if http_client is not None:
                http_client.close()
            remove_file_handler(file_handler)
