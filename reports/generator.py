"""JSON, TXT and HTML report generation."""

from __future__ import annotations

import html
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.exceptions import ReportError
from core.models import Finding, ModuleResult, ScanReport, SEVERITIES
from utils.helpers import format_duration, isoformat_z, json_safe, slugify, truncate_text

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_TEMPLATE_TOKEN_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
_TEMPLATE_PATH = Path(__file__).resolve().parent / "templates" / "report.html"
_TXT_DATA_LIMIT = 6000
_HTML_DATA_LIMIT = 15000
_HTML_METADATA_LIMIT = 2500


def clean_text(value: Any) -> str:
    """Remove ANSI escapes and non-printable control characters from output."""

    text = _ANSI_RE.sub("", str(value))
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(char for char in text if char in {"\n", "\t"} or 32 <= ord(char) != 127)


def _esc(value: Any) -> str:
    return html.escape(clean_text(value), quote=True)


def _json_block(data: Any, limit: int) -> str:
    try:
        rendered = json.dumps(json_safe(data), ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        rendered = str(data)
    if len(rendered) > limit:
        rendered = truncate_text(rendered, limit, suffix="\n... [truncated; see report.json for full data]")
    return rendered


def _sorted_findings(result: ModuleResult) -> list[Finding]:
    return sorted(result.findings, key=lambda finding: finding.sort_key())


def _status_counts(report: ScanReport) -> tuple[int, int, int]:
    counts = report.status_counts
    return counts.get("success", 0), counts.get("skipped", 0), counts.get("error", 0)


# --------------------------------------------------------------------------- TXT
def render_txt(report: ScanReport) -> str:
    """Render a readable plain-text report."""

    lines: list[str] = []
    width = 88
    counts = report.severity_counts
    success, skipped, errors = _status_counts(report)

    def add(line: str = "") -> None:
        lines.append(line)

    add("=" * width)
    add(" NIGHTFALL SECURITY ASSESSMENT REPORT")
    add("=" * width)
    add(f"Target           : {clean_text(report.target)}")
    if report.base_url:
        add(f"Base URL         : {clean_text(report.base_url)}")
    add(f"Session          : {report.session_id}")
    add(f"Tool / Version   : {report.tool} {report.version}")
    add(f"Scan intensity   : {report.intensity}")
    add(f"Started (UTC)    : {isoformat_z(report.started_at)}")
    add(f"Finished (UTC)   : {isoformat_z(report.finished_at)}")
    add(f"Duration         : {format_duration(report.duration_seconds)}")
    if report.interrupted:
        add("Status           : INTERRUPTED - results are partial")
    add()

    add("AUTHORIZATION SCOPE")
    add("-" * width)
    scope = report.scope or {}
    add(f"Engagement       : {clean_text(scope.get('engagement') or 'n/a')}")
    add(f"Organization     : {clean_text(scope.get('organization') or 'n/a')}")
    add(f"Authorized by    : {clean_text(scope.get('authorized_by') or 'n/a')}")
    add(f"Authorized       : {scope.get('authorized')}")
    add(f"Expires          : {clean_text(scope.get('expires') or 'no expiry set')}")
    add(f"Authorized ports : {clean_text(scope.get('ports') or 'n/a')}")
    add("Targets          : " + ", ".join(clean_text(item) for item in scope.get("targets", []) or ["n/a"]))
    if scope.get("exclude"):
        add("Excluded         : " + ", ".join(clean_text(item) for item in scope.get("exclude", [])))
    if scope.get("source"):
        add(f"Scope file       : {clean_text(scope.get('source'))}")
    add()

    add("EXECUTIVE SUMMARY")
    add("-" * width)
    add(f"Total findings   : {len(report.findings)}")
    add(
        "Severity         : "
        + " | ".join(f"{severity.upper()}={counts.get(severity, 0)}" for severity in reversed(SEVERITIES))
    )
    add(f"Modules          : success={success} skipped={skipped} error={errors}")
    add()

    add("MODULE OVERVIEW")
    add("-" * width)
    for result in report.results:
        status = result.status.upper()
        add(f"[{status:<7}] {result.module:<15} {format_duration(result.duration_seconds):>9}  "
            f"{result.finding_count} finding(s)")
        if result.summary:
            add(f"           {clean_text(result.summary)}")
        if result.reason:
            add(f"           Reason: {clean_text(result.reason)}")
        if result.error:
            add(f"           Error: {clean_text(result.error)}")
    add()

    add("FINDINGS")
    add("-" * width)
    if not report.findings:
        add("No findings were recorded.")
        add()
    for result in report.results:
        findings = _sorted_findings(result)
        if not findings:
            continue
        add(f"[{result.module}] {len(findings)} finding(s)")
        for finding in findings:
            add(f"  [{finding.severity.upper()}] {clean_text(finding.title)}")
            if finding.target:
                add(f"      Target: {clean_text(finding.target)}")
            if finding.description:
                for line in clean_text(finding.description).splitlines():
                    add(f"      {line}")
            if finding.evidence:
                add("      Evidence:")
                for line in clean_text(finding.evidence).splitlines():
                    add(f"        {line}")
            if finding.recommendation:
                add(f"      Recommendation: {clean_text(finding.recommendation)}")
            add()

    add("MODULE DETAILS (technical data excerpt; full data in report.json)")
    add("-" * width)
    for result in report.results:
        add(f"[{result.module}] status={result.status}")
        add(_json_block(result.data, _TXT_DATA_LIMIT))
        add()

    if report.artifacts:
        add("ARTIFACTS")
        add("-" * width)
        for fmt, path in report.artifacts.items():
            add(f"{fmt.upper():<5} {path}")
        add()

    add("=" * width)
    add("DISCLAIMER")
    add("-" * width)
    for line in [
        "NIGHTFALL performs reconnaissance and template-based checks only. It does not automatically",
        "exploit vulnerabilities or bypass authentication. Scanner output can contain false positives",
        "and false negatives; every finding should be validated by a qualified analyst before action.",
        "This report may contain sensitive information. Share it only with authorized recipients.",
    ]:
        add(line)
    add("=" * width)
    add()
    return "\n".join(lines)


# -------------------------------------------------------------------------- HTML
def _render_summary_cards(report: ScanReport) -> str:
    counts = report.severity_counts
    cards: list[str] = []
    for severity in reversed(SEVERITIES):
        cards.append(
            f'<div class="card sev-{severity}">'
            f'<div class="card-count">{counts.get(severity, 0)}</div>'
            f'<div class="card-label">{severity.upper()}</div>'
            f"</div>"
        )
    return "\n".join(cards)


def _render_severity_bars(report: ScanReport) -> str:
    counts = report.severity_counts
    total = len(report.findings)
    if total == 0:
        return '<p class="muted">No findings were recorded for this assessment.</p>'
    bars: list[str] = []
    for severity in reversed(SEVERITIES):
        count = counts.get(severity, 0)
        if not count:
            continue
        width = max(2.0, round(count / total * 100, 1))
        bars.append(
            f'<div class="bar-row"><div class="bar-label">{severity.upper()}</div>'
            f'<div class="bar-track"><div class="bar-fill sev-{severity}" style="width:{width}%"></div></div>'
            f'<div class="bar-count">{count}</div></div>'
        )
    return "\n".join(bars)


def _render_scope(report: ScanReport) -> str:
    scope = report.scope or {}
    targets = "".join(f"<code>{_esc(item)}</code> " for item in (scope.get("targets") or ["n/a"]))
    excluded = scope.get("exclude") or []
    excluded_html = (
        "".join(f"<code>{_esc(item)}</code> " for item in excluded) if excluded else '<span class="muted">None</span>'
    )
    rows = [
        ("Engagement", _esc(scope.get("engagement") or "n/a")),
        ("Organization", _esc(scope.get("organization") or "n/a")),
        ("Authorized by", _esc(scope.get("authorized_by") or "n/a")),
        ("Explicit authorization", '<span class="badge status-success">AUTHORIZED</span>' if scope.get("authorized") else '<span class="badge status-error">NOT AUTHORIZED</span>'),
        ("Expires", _esc(scope.get("expires") or "No expiry set")),
        ("Authorized ports", f"<code>{_esc(scope.get('ports') or 'n/a')}</code>"),
        ("Included targets", targets),
        ("Excluded targets", excluded_html),
    ]
    if scope.get("source"):
        rows.append(("Scope file", f"<code>{_esc(scope.get('source'))}</code>"))
    if scope.get("notes"):
        rows.append(("Notes", _esc(scope.get("notes"))))
    cells = "".join(f'<div class="scope-item"><span>{label}</span><div>{value}</div></div>' for label, value in rows)
    return f'<div class="scope-grid">{cells}</div>'


def _render_module_overview(report: ScanReport) -> str:
    rows: list[str] = []
    for result in report.results:
        rows.append(
            "<tr>"
            f"<td><code>{_esc(result.module)}</code></td>"
            f'<td><span class="badge status-{_esc(result.status)}">{_esc(result.status.upper())}</span></td>'
            f"<td>{result.finding_count}</td>"
            f"<td>{_esc(format_duration(result.duration_seconds))}</td>"
            f"<td>{_esc(result.summary or '')}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5" class="muted">No modules were executed.</td></tr>')
    return (
        '<div class="table-wrap"><table class="modules-table">'
        "<thead><tr><th>Module</th><th>Status</th><th>Findings</th><th>Duration</th><th>Summary</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_finding_html(finding: Finding) -> str:
    parts = [
        f'<article class="finding finding-{_esc(finding.severity)}">',
        '<div class="finding-head">',
        f'<span class="badge sev-{_esc(finding.severity)}">{_esc(finding.severity.upper())}</span>',
        f"<h4>{_esc(finding.title)}</h4>",
        "</div>",
    ]
    if finding.target:
        parts.append(f'<div class="finding-target"><span>Target</span> <code>{_esc(finding.target)}</code></div>')
    if finding.description:
        parts.append(f'<p class="finding-desc">{_esc(finding.description)}</p>')
    if finding.evidence:
        parts.append(f'<div class="evidence-block"><div class="label">Evidence</div><pre>{_esc(finding.evidence)}</pre></div>')
    if finding.recommendation:
        parts.append(
            f'<div class="recommendation"><div class="label">Recommendation</div><p>{_esc(finding.recommendation)}</p></div>'
        )
    if finding.metadata:
        parts.append(
            '<details class="nested"><summary>Finding metadata</summary>'
            f"<pre>{_esc(_json_block(finding.metadata, _HTML_METADATA_LIMIT))}</pre></details>"
        )
    parts.append("</article>")
    return "\n".join(parts)


def _render_module_sections(report: ScanReport) -> str:
    sections: list[str] = []
    for index, result in enumerate(report.results, start=1):
        status = _esc(result.status)
        parts = [
            f'<article class="module" id="module-{_esc(result.module)}">',
            '<div class="module-head">',
            f'<h3><span class="module-index">{index:02d}</span> {_esc(result.module)}</h3>',
            f'<div class="module-meta"><span class="badge status-{status}">{_esc(result.status.upper())}</span>'
            f'<span class="module-time">{_esc(format_duration(result.duration_seconds))}</span></div>',
            "</div>",
        ]
        if result.summary:
            parts.append(f'<p class="module-summary">{_esc(result.summary)}</p>')
        if result.reason:
            parts.append(f'<div class="callout warn"><strong>Reason:</strong> {_esc(result.reason)}</div>')
        if result.error:
            parts.append(f'<div class="callout error"><strong>Error:</strong> {_esc(result.error)}</div>')

        findings = _sorted_findings(result)
        if findings:
            parts.extend(_render_finding_html(finding) for finding in findings)
        else:
            parts.append('<p class="empty">No findings recorded for this module.</p>')
        if result.data:
            parts.append(
                '<details class="tech"><summary>Technical module data (JSON)</summary>'
                f"<pre>{_esc(_json_block(result.data, _HTML_DATA_LIMIT))}</pre></details>"
            )
        parts.append("</article>")
        sections.append("\n".join(parts))
    if not sections:
        return '<p class="muted">No module results are available.</p>'
    return "\n".join(sections)


def render_html(report: ScanReport) -> str:
    """Render the standalone HTML report using the bundled template."""

    try:
        template = _TEMPLATE_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"Could not load HTML report template: {exc}") from exc

    artifacts_html = ""
    if report.artifacts:
        links = "".join(
            f'<div class="artifact"><span>{_esc(fmt.upper())}</span><code>{_esc(path)}</code></div>'
            for fmt, path in report.artifacts.items()
        )
        artifacts_html = f'<section class="panel"><h2>Generated Artifacts</h2><div class="artifacts">{links}</div></section>'

    replacements = {
        "{{TITLE}}": _esc(f"NIGHTFALL Security Assessment - {report.target}"),
        "{{VERSION}}": _esc(report.version),
        "{{TARGET}}": _esc(report.target),
        "{{BASE_URL}}": _esc(report.base_url or "No HTTP endpoint established"),
        "{{SESSION_ID}}": _esc(report.session_id),
        "{{GENERATED_AT}}": _esc(isoformat_z(report.finished_at)),
        "{{STARTED_AT}}": _esc(isoformat_z(report.started_at)),
        "{{DURATION}}": _esc(format_duration(report.duration_seconds)),
        "{{INTENSITY}}": _esc(report.intensity.upper()),
        "{{TOTAL_FINDINGS}}": str(len(report.findings)),
        "{{SCOPE_DETAILS}}": _render_scope(report),
        "{{SUMMARY_CARDS}}": _render_summary_cards(report),
        "{{SEVERITY_BARS}}": _render_severity_bars(report),
        "{{MODULE_OVERVIEW}}": _render_module_overview(report),
        "{{MODULE_SECTIONS}}": _render_module_sections(report),
        "{{ARTIFACTS_SECTION}}": artifacts_html,
        "{{TOOL_NAME}}": _esc(report.tool),
    }
    # Single-pass substitution: values inserted for one token must never be
    # re-scanned for other tokens. Otherwise a target/title containing e.g.
    # "{{SCOPE_DETAILS}}" would be expanded with HTML fragments.
    return _TEMPLATE_TOKEN_RE.sub(lambda match: replacements.get(match.group(0), match.group(0)), template)


class ReportGenerator:
    """Create session directories and write report artifacts."""

    def __init__(self, output_dir: str | Path) -> None:
        self.output_dir = Path(output_dir).expanduser()

    def create_session_dir(self, target_label: str, *, session_id: str, started_at: datetime) -> Path:
        """Create and return a unique session output directory."""

        started = started_at if started_at.tzinfo else started_at.replace(tzinfo=UTC)
        stamp = started.astimezone(UTC).strftime("%Y%m%d-%H%M%S")
        compact_session = re.sub(r"[^A-Za-z0-9]", "", session_id)
        suffix = compact_session[-8:] or "session"
        base_name = f"{slugify(target_label, max_length=40)}_{stamp}_{suffix}"
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            session_dir = self.output_dir / base_name
            counter = 2
            while session_dir.exists():
                session_dir = self.output_dir / f"{base_name}_{counter}"
                counter += 1
            session_dir.mkdir(parents=False, exist_ok=False)
        except OSError as exc:
            raise ReportError(f"Could not create output directory under {self.output_dir}: {exc}") from exc
        return session_dir.resolve()

    def write(
        self,
        report: ScanReport,
        session_dir: str | Path,
        formats: tuple[str, ...] | list[str],
    ) -> dict[str, Path]:
        """Write the requested report formats and return their paths."""

        directory = Path(session_dir)
        writers = {"json": self._write_json, "txt": self._write_txt, "html": self._write_html}
        selected = [fmt.lower() for fmt in formats]
        unknown = sorted(set(selected) - set(writers))
        if unknown:
            raise ReportError(f"Unsupported report format(s): {', '.join(unknown)}")
        if not selected:
            raise ReportError("No report formats selected.")

        report.artifacts = {
            fmt: str((directory / f"report.{fmt}").resolve()) for fmt in selected
        }
        written: dict[str, Path] = {}
        for fmt in selected:
            target = directory / f"report.{fmt}"
            try:
                writers[fmt](report, target)
            except OSError as exc:
                raise ReportError(f"Could not write {fmt.upper()} report to {target}: {exc}") from exc
            written[fmt] = target.resolve()
        return written

    @staticmethod
    def _write_json(report: ScanReport, path: Path) -> None:
        path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    @staticmethod
    def _write_txt(report: ScanReport, path: Path) -> None:
        path.write_text(render_txt(report), encoding="utf-8")

    @staticmethod
    def _write_html(report: ScanReport, path: Path) -> None:
        path.write_text(render_html(report), encoding="utf-8")
