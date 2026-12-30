"""Serializable data models for findings, module results and full reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from core import __app_name__, __version__
from utils.helpers import isoformat_z, json_safe, utcnow

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITIES)}
NUMERIC_SEVERITY = SEVERITIES
STATUS_VALUES: tuple[str, ...] = ("success", "skipped", "error")


def normalize_severity(value: str | None) -> str:
    """Normalize scanner-specific severity labels to NIGHTFALL's scale."""

    if not value:
        return "info"
    lowered = str(value).strip().lower()
    mapping = {
        "informational": "info",
        "information": "info",
        "moderate": "medium",
        "med": "medium",
        "crit": "critical",
        "unknown": "info",
    }
    lowered = mapping.get(lowered, lowered)
    return lowered if lowered in SEVERITY_RANK else "info"


@dataclass(slots=True)
class Finding:
    """A single observation or issue discovered by a module."""

    module: str
    title: str
    severity: str
    description: str
    recommendation: str = ""
    evidence: str = ""
    target: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.title = str(self.title).strip() or "Untitled finding"
        self.description = str(self.description).strip()
        self.recommendation = str(self.recommendation or "").strip()
        self.evidence = str(self.evidence or "").strip()
        self.target = str(self.target or "").strip()

    def sort_key(self) -> tuple[int, str, str]:
        return (-SEVERITY_RANK[self.severity], self.module, self.title.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
            "target": self.target,
            "metadata": json_safe(self.metadata),
        }


@dataclass(slots=True)
class ModuleResult:
    """Outcome of one reconnaissance/assessment module."""

    module: str
    status: str = "success"
    summary: str = ""
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    reason: str | None = None
    duration_seconds: float = 0.0
    started_at: datetime = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        if self.status not in STATUS_VALUES:
            raise ValueError(f"Invalid module status: {self.status!r}")
        self.summary = str(self.summary or "").strip()
        if self.findings:
            self.findings.sort(key=lambda finding: finding.sort_key())

    def add_finding(
        self,
        title: str,
        severity: str,
        description: str,
        *,
        recommendation: str = "",
        evidence: str = "",
        target: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Finding:
        """Create and append a finding to this result."""

        finding = Finding(
            module=self.module,
            title=title,
            severity=severity,
            description=description,
            recommendation=recommendation,
            evidence=evidence,
            target=target,
            metadata=metadata or {},
        )
        self.findings.append(finding)
        return finding

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "status": self.status,
            "summary": self.summary,
            "error": self.error,
            "reason": self.reason,
            "duration_seconds": round(float(self.duration_seconds), 3),
            "started_at": isoformat_z(self.started_at),
            "finding_count": len(self.findings),
            "findings": [finding.to_dict() for finding in self.findings],
            "data": json_safe(self.data),
        }


@dataclass(slots=True)
class ScanReport:
    """Complete, serializable result of a NIGHTFALL assessment."""

    session_id: str
    target: str
    intensity: str
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    results: list[ModuleResult] = field(default_factory=list)
    base_url: str | None = None
    scope: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    tool: str = __app_name__
    version: str = __version__

    @property
    def findings(self) -> list[Finding]:
        flattened = [finding for result in self.results for finding in result.findings]
        flattened.sort(key=lambda finding: finding.sort_key())
        return flattened

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    @property
    def status_counts(self) -> dict[str, int]:
        counts = {status: 0 for status in STATUS_VALUES}
        for result in self.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return counts

    @property
    def interrupted(self) -> bool:
        return bool(self.metadata.get("interrupted"))

    def to_dict(self) -> dict[str, Any]:
        counts = self.severity_counts
        return {
            "report": {
                "tool": self.tool,
                "version": self.version,
                "session_id": self.session_id,
                "target": self.target,
                "base_url": self.base_url,
                "intensity": self.intensity,
                "started_at": isoformat_z(self.started_at),
                "finished_at": isoformat_z(self.finished_at),
                "duration_seconds": round(float(self.duration_seconds), 3),
            },
            "authorization": json_safe(self.scope),
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": counts,
                "modules_total": len(self.results),
                "module_status_counts": self.status_counts,
            },
            "artifacts": dict(self.artifacts),
            "modules": [result.to_dict() for result in self.results],
            "metadata": json_safe(self.metadata),
        }
