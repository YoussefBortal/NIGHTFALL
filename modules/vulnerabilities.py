"""Vulnerability scanning orchestration for Nuclei and optional Nikto/WPScan."""

from __future__ import annotations

from typing import Any

from core.exceptions import ScannerError, ScannerNotApplicable, ToolNotFoundError
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from scanners.nikto import SAFE_NIKTO_TUNING, NiktoScanner
from scanners.nuclei import (
    DEFAULT_EXCLUDE_TAGS,
    DEFAULT_PROTOCOL_TYPES,
    NucleiScanner,
)
from scanners.wpscan import WPScanScanner
from utils.helpers import truncate_text, utcnow

_DEFAULT_RECOMMENDATION = (
    "Review this scanner finding manually, confirm whether it applies to the target, and "
    "remediate the affected component or configuration."
)


class VulnerabilityModule(BaseModule):
    """Run template-based checks without performing exploitation."""

    name = "vulnerabilities"
    description = "Template-based checks via Nuclei, optional Nikto and WPScan"
    external_tools = ("nuclei", "nikto", "wpscan")

    def _add_scanner_findings(
        self,
        result: ModuleResult,
        findings: list[dict[str, Any]],
        *,
        source: str,
        base_url: str,
    ) -> None:
        for item in findings:
            metadata = dict(item.get("metadata") or {})
            metadata.setdefault("scanner", source)
            result.add_finding(
                title=str(item.get("title") or f"{source} finding"),
                severity=str(item.get("severity") or "info"),
                description=str(item.get("description") or ""),
                recommendation=str(item.get("recommendation") or _DEFAULT_RECOMMENDATION),
                evidence=str(item.get("evidence") or ""),
                target=str(item.get("target") or base_url),
                metadata=metadata,
            )

    def _skipped_result(self, reason: str, summary: str, scanners: dict[str, Any]) -> ModuleResult:
        return ModuleResult(
            module=self.name,
            status="skipped",
            summary=summary,
            reason=reason,
            data={"scanners": scanners},
            started_at=utcnow(),
        )

    def run(self, ctx: ScanContext) -> ModuleResult:
        logger = ctx.module_logger(self.name)
        config = ctx.config

        requested: list[tuple[str, bool, Any]] = [
            ("nuclei", True, NucleiScanner()),
            ("nikto", bool(config.enable_nikto), NiktoScanner()),
            ("wpscan", bool(config.enable_wpscan), WPScanScanner()),
        ]
        scanners_data: dict[str, Any] = {}
        runnable: list[tuple[str, Any]] = []
        for name, enabled, scanner in requested:
            available = scanner.is_available()
            scanners_data[name] = {
                "enabled": enabled,
                "available": available,
                "status": "pending" if enabled and available else ("skipped" if enabled else "disabled"),
                "reason": None,
            }
            if not enabled:
                scanners_data[name]["reason"] = "disabled for this engagement"
                continue
            if not available:
                scanners_data[name]["status"] = "skipped"
                scanners_data[name]["reason"] = f"{name} is not installed or not on PATH"
                continue
            runnable.append((name, scanner))

        if not runnable:
            reasons = [
                f"{name}: {entry['reason']}"
                for name, entry in scanners_data.items()
                if entry["enabled"] and entry["status"] == "skipped"
            ]
            return self._skipped_result(
                "No enabled vulnerability scanner is available (" + "; ".join(reasons or ["none enabled"]) + ").",
                "Skipped: no vulnerability scanner available",
                scanners_data,
            )

        result = ModuleResult(module=self.name, started_at=utcnow())
        base_url = ctx.base_url

        for name, scanner in runnable:
            entry = scanners_data[name]
            entry["status"] = "running"
            try:
                if name == "nuclei":
                    scan_result = scanner.scan(
                        base_url,
                        tags=config.nuclei_tags,
                        templates=config.nuclei_templates,
                        rate_limit=config.nuclei_rate_limit,
                        concurrency=config.nuclei_concurrency,
                        timeout=max(1, int(round(config.timeout))),
                        tool_timeout=config.tool_timeout,
                    )
                    self._add_scanner_findings(result, scan_result.findings, source=name, base_url=base_url)
                    entry.update(
                        {
                            "status": "success",
                            "finding_count": len(scan_result.findings),
                            "duration_seconds": round(scan_result.duration_seconds, 3),
                            "command": scan_result.command,
                            "warning": scan_result.warning or None,
                            "malformed_lines": scan_result.malformed_lines,
                            "safe_profile": {
                                "excluded_tags": list(DEFAULT_EXCLUDE_TAGS),
                                "protocol_types": list(DEFAULT_PROTOCOL_TYPES),
                                "interactsh": False,
                                "follow_redirects": False,
                                "requested_tags": list(config.nuclei_tags),
                            },
                        }
                    )
                elif name == "nikto":
                    scan_result = scanner.scan(
                        base_url,
                        tuning=SAFE_NIKTO_TUNING,
                        max_time=min(float(config.tool_timeout), 600.0),
                        timeout=config.timeout,
                        tool_timeout=config.tool_timeout,
                        user_agent=config.user_agent,
                        verify_tls=config.verify_tls,
                    )
                    self._add_scanner_findings(result, scan_result.findings, source=name, base_url=base_url)
                    entry.update(
                        {
                            "status": "success",
                            "finding_count": len(scan_result.findings),
                            "duration_seconds": round(scan_result.duration_seconds, 3),
                            "command": scan_result.command,
                            "warning": scan_result.warning or None,
                            "host_info": scan_result.host_info,
                            "tuning": SAFE_NIKTO_TUNING,
                        }
                    )
                elif name == "wpscan":
                    token = config.wpscan_token or None
                    scan_result = scanner.scan(
                        base_url,
                        timeout=config.timeout,
                        tool_timeout=config.tool_timeout,
                        workers=config.workers,
                        verify_tls=config.verify_tls,
                        token=token,
                    )
                    self._add_scanner_findings(result, scan_result.findings, source=name, base_url=base_url)
                    entry.update(
                        {
                            "status": "success",
                            "finding_count": len(scan_result.findings),
                            "duration_seconds": round(scan_result.duration_seconds, 3),
                            "command": scan_result.command,
                            "warning": scan_result.warning or None,
                            "api_token_used": bool(token),
                            "summary": scan_result.data,
                        }
                    )
                entry["reason"] = None
                entry["error"] = None
            except ToolNotFoundError as exc:
                entry.update({"status": "skipped", "reason": str(exc), "error": None})
                logger.warning("%s skipped: %s", name, exc)
            except ScannerNotApplicable as exc:
                entry.update({"status": "skipped", "reason": str(exc), "error": None})
                logger.info("%s skipped: %s", name, exc)
            except ScannerError as exc:
                entry.update({"status": "error", "error": str(exc), "reason": None})
                logger.error("%s failed: %s", name, exc)
            except Exception as exc:  # defensive: one scanner must not abort the others
                entry.update(
                    {
                        "status": "error",
                        "error": f"{type(exc).__name__}: {truncate_text(str(exc), 400)}",
                        "reason": None,
                    }
                )
                logger.exception("%s raised an unexpected error", name)

        result.data = {
            "base_url": base_url,
            "scanners": scanners_data,
        }

        completed = [name for name, entry in scanners_data.items() if entry["status"] == "success"]
        failed = [name for name, entry in scanners_data.items() if entry["status"] == "error"]
        result_parts: list[str] = []
        display_names = {"nuclei": "Nuclei", "nikto": "Nikto", "wpscan": "WPScan"}
        for name in ("nuclei", "nikto", "wpscan"):
            entry = scanners_data[name]
            label = display_names[name]
            if entry["status"] == "success":
                result_parts.append(f"{label}: {entry.get('finding_count', 0)} finding(s)")
            elif entry["status"] == "skipped" and entry["enabled"]:
                result_parts.append(f"{label}: skipped ({truncate_text(str(entry.get('reason') or 'unavailable'), 80)})")
            elif entry["status"] == "error":
                result_parts.append(f"{label}: error ({truncate_text(str(entry.get('error') or 'failed'), 100)})")

        if completed:
            result.summary = " | ".join(result_parts)
            result.status = "success"
        elif failed:
            result.status = "error"
            result.error = "; ".join(
                f"{name}: {truncate_text(str(scanners_data[name].get('error') or 'failed'), 300)}"
                for name in failed
            )
            result.summary = "Vulnerability scanners failed"
        else:
            result.status = "skipped"
            result.reason = "; ".join(
                f"{name}: {entry.get('reason')}"
                for name, entry in scanners_data.items()
                if entry["status"] == "skipped" and entry["enabled"]
            )
            result.summary = "Skipped: no vulnerability scanner could run"
        return result
