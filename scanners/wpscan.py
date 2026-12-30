"""Optional WPScan integration (non-brute-force, JSON output)."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.exceptions import ScannerError, ScannerNotApplicable
from scanners.base import run_command
from utils.helpers import truncate_text


@dataclass(slots=True)
class WPScanScanResult:
    """Parsed outcome of one WPScan run."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    command: list[str] = field(default_factory=list)
    returncode: int = 0
    duration_seconds: float = 0.0
    warning: str = ""


def _is_not_wordpress(message: str) -> bool:
    lowered = message.lower()
    return any(
        marker in lowered
        for marker in (
            "not seem to be running wordpress",
            "not running wordpress",
            "not a wordpress",
            "wordpress not detected",
        )
    )


def cvss_to_severity(score: Any) -> str:
    """Map a CVSS base score to a NIGHTFALL severity."""

    if score is None or score == "":
        return "medium"
    try:
        numeric = float(score)
    except (TypeError, ValueError):
        return "medium"
    if numeric >= 9.0:
        return "critical"
    if numeric >= 7.0:
        return "high"
    if numeric >= 4.0:
        return "medium"
    if numeric > 0:
        return "low"
    return "info"


def _version_text(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("number", "version", "display"):
            if value.get(key):
                return str(value[key]).strip()
        return ""
    if value is None:
        return ""
    return str(value).strip()


def _flatten_references(references: Any) -> list[str]:
    flattened: list[str] = []
    if isinstance(references, dict):
        for key, value in references.items():
            values = value if isinstance(value, list) else [value]
            for entry in values:
                if entry is not None and str(entry).strip():
                    flattened.append(f"{key}: {entry}")
    elif isinstance(references, list):
        flattened.extend(str(item) for item in references if item is not None)
    elif references:
        flattened.append(str(references))
    return flattened


def _normalize_vulnerability(
    vulnerability: Any,
    *,
    component: str,
    component_type: str,
    target_url: str,
) -> dict[str, Any] | None:
    if not isinstance(vulnerability, dict):
        return None
    title = str(vulnerability.get("title") or "Unspecified WordPress vulnerability").strip()
    fixed_in = str(vulnerability.get("fixed_in") or "").strip()
    cvss = vulnerability.get("cvss") if isinstance(vulnerability.get("cvss"), dict) else {}
    score = cvss.get("score")
    severity = cvss_to_severity(score)
    references = _flatten_references(vulnerability.get("references"))

    description = (
        f"{component_type.capitalize()} '{component}' has a known vulnerability: {title}."
        + (f" Fixed in version {fixed_in}." if fixed_in else "")
    )
    recommendation = f"Update the affected {component_type} '{component}'"
    recommendation += f" to version {fixed_in} or later." if fixed_in else " to a patched version."
    evidence = (
        f"Component: {component_type} {component}\n"
        f"Vulnerability: {title}\n"
        f"Fixed in: {fixed_in or 'unknown'}\n"
        f"CVSS: {score if score not in (None, '') else 'not provided'}"
    )
    if references:
        evidence += "\nReferences: " + ", ".join(references[:5])
    return {
        "title": f"WordPress {component_type} vulnerability: {title}",
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "target": target_url,
        "evidence": evidence,
        "metadata": {
            "source": "wpscan",
            "component": component,
            "component_type": component_type,
            "vulnerability": title,
            "fixed_in": fixed_in or None,
            "cvss": cvss or None,
            "references": references,
        },
    }


def _outdated_finding(
    *,
    component: str,
    component_type: str,
    current: str,
    latest: str,
    target_url: str,
    severity: str = "low",
) -> dict[str, Any]:
    title = f"Outdated WordPress {component_type}: {component}"
    latest_text = latest or "the latest version"
    return {
        "title": title,
        "severity": severity,
        "description": (
            f"{component_type.capitalize()} '{component}' is at version {current or 'unknown'}, "
            f"but the latest available version is {latest_text}."
        ),
        "recommendation": f"Update the {component_type} '{component}' to {latest_text} after testing.",
        "target": target_url,
        "evidence": f"Installed: {current or 'unknown'}\nLatest: {latest_text}",
        "metadata": {
            "source": "wpscan",
            "component": component,
            "component_type": component_type,
            "installed_version": current or None,
            "latest_version": latest or None,
        },
    }


def _interesting_finding(entry: Any, target_url: str) -> dict[str, Any] | None:
    if not isinstance(entry, dict):
        return None
    summary = " ".join(str(entry.get("to_s") or entry.get("url") or "Interesting finding").split())
    url = str(entry.get("url") or "").strip()
    lowered = f"{summary} {entry.get('type', '')}".lower()
    severity = "info"
    if any(term in lowered for term in ("xmlrpc", "config backup", "database export", "directory listing", "debug log")):
        severity = "low"
    if any(term in lowered for term in ("full path disclosure", "backup", "exposed")):
        severity = "low"
    references = _flatten_references(entry.get("references"))
    return {
        "title": truncate_text(f"WordPress finding: {summary}", 180),
        "severity": severity,
        "description": summary,
        "recommendation": "Review the exposed WordPress feature or information and disable it if not required.",
        "target": url or target_url,
        "evidence": f"{summary}" + (f"\nURL: {url}" if url else ""),
        "metadata": {
            "source": "wpscan",
            "type": entry.get("type"),
            "found_by": entry.get("found_by"),
            "confidence": entry.get("confidence"),
            "references": references,
        },
    }


def parse_wpscan_json(text: str, target_url: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse WPScan JSON into normalized findings and a compact data summary."""

    if not text.strip():
        return [], {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"WPScan produced invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ScannerError("WPScan JSON has an unexpected top-level type.")

    if data.get("scan_aborted"):
        return [], {"scan_aborted": str(data.get("scan_aborted")), "target_url": data.get("target_url") or target_url}

    findings: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "target_url": data.get("target_url") or target_url,
        "version": None,
        "main_theme": None,
        "plugins": {},
        "themes": {},
        "interesting_findings": 0,
        "users": [],
    }

    version = data.get("version")
    if isinstance(version, dict):
        number = _version_text(version.get("number") or version.get("version"))
        status = str(version.get("status") or "")
        summary["version"] = {"number": number, "status": status}
        for vulnerability in version.get("vulnerabilities") or []:
            normalized = _normalize_vulnerability(
                vulnerability,
                component=number or "wordpress",
                component_type="wordpress core",
                target_url=target_url,
            )
            if normalized:
                findings.append(normalized)
        if status.lower() in {"insecure", "outdated"} and number:
            findings.append(
                _outdated_finding(
                    component=f"WordPress {number}",
                    component_type="core",
                    current=number,
                    latest="",
                    target_url=target_url,
                    severity="medium",
                )
            )

    # Some WPScan output versions expose top-level vulnerabilities.
    for vulnerability in data.get("vulnerabilities") or []:
        normalized = _normalize_vulnerability(
            vulnerability,
            component=_version_text((version or {}).get("number")) if isinstance(version, dict) else "wordpress",
            component_type="wordpress core",
            target_url=target_url,
        )
        if normalized:
            findings.append(normalized)

    main_theme = data.get("main_theme")
    if isinstance(main_theme, dict):
        slug = str(main_theme.get("slug") or main_theme.get("name") or "main-theme")
        current = _version_text(main_theme.get("version"))
        latest = _version_text(main_theme.get("latest_version"))
        summary["main_theme"] = {
            "slug": slug,
            "version": current or None,
            "latest_version": latest or None,
            "outdated": bool(main_theme.get("outdated")),
        }
        for vulnerability in main_theme.get("vulnerabilities") or []:
            normalized = _normalize_vulnerability(
                vulnerability, component=slug, component_type="theme", target_url=target_url
            )
            if normalized:
                findings.append(normalized)
        if main_theme.get("outdated") is True or (current and latest and current != latest):
            findings.append(
                _outdated_finding(
                    component=slug, component_type="theme", current=current, latest=latest, target_url=target_url
                )
            )

    for section, component_type in (("plugins", "plugin"), ("themes", "theme")):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for slug, raw_info in sorted(entries.items()):
            info = raw_info if isinstance(raw_info, dict) else {}
            current = _version_text(info.get("version"))
            latest = _version_text(info.get("latest_version"))
            vulnerabilities = info.get("vulnerabilities") or []
            summary[section][str(slug)] = {
                "version": current or None,
                "latest_version": latest or None,
                "outdated": bool(info.get("outdated")),
                "vulnerabilities": len(vulnerabilities) if isinstance(vulnerabilities, list) else 0,
            }
            if isinstance(vulnerabilities, list):
                for vulnerability in vulnerabilities:
                    normalized = _normalize_vulnerability(
                        vulnerability,
                        component=str(slug),
                        component_type=component_type,
                        target_url=target_url,
                    )
                    if normalized:
                        findings.append(normalized)
            if info.get("outdated") is True or (current and latest and current != latest):
                findings.append(
                    _outdated_finding(
                        component=str(slug),
                        component_type=component_type,
                        current=current,
                        latest=latest,
                        target_url=target_url,
                    )
                )

    interesting = data.get("interesting_findings") or []
    if isinstance(interesting, list):
        normalized_interesting = [
            normalized
            for normalized in (
                _interesting_finding(entry, target_url) for entry in interesting[:50]
            )
            if normalized
        ]
        summary["interesting_findings"] = len(normalized_interesting)
        findings.extend(normalized_interesting)

    users = data.get("users")
    if isinstance(users, dict) and users:
        names = sorted(str(name) for name in users)[:50]
        summary["users"] = names
        findings.append(
            {
                "title": "WordPress user account(s) enumerated",
                "severity": "info",
                "description": "WPScan identified WordPress user account names: " + ", ".join(names),
                "recommendation": "Limit user enumeration where possible and enforce strong authentication.",
                "target": target_url,
                "evidence": "Users: " + ", ".join(names),
                "metadata": {"source": "wpscan", "users": names},
            }
        )

    return findings, summary


class WPScanScanner:
    """Wrapper around the optional ``wpscan`` WordPress scanner."""

    name = "wpscan"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("wpscan") is not None

    def build_command(
        self,
        target_url: str,
        *,
        output_path: Path,
        timeout: float = 10.0,
        workers: int = 5,
        verify_tls: bool = True,
        token: str | None = None,
    ) -> list[str]:
        request_timeout = max(1, int(round(timeout)))
        command = [
            "wpscan",
            "--url",
            target_url,
            "--format",
            "json",
            "--output",
            str(output_path),
            "--no-banner",
            "--no-update",
            "--random-user-agent",
            "--enumerate",
            "vp,vt",
            "--request-timeout",
            str(request_timeout),
            "--connect-timeout",
            str(min(10, request_timeout)),
            "--max-threads",
            str(max(1, min(int(workers), 10))),
        ]
        if not verify_tls:
            command.append("--disable-tls-checks")
        if token:
            command.extend(["--api-token", token])
        return command

    def scan(
        self,
        target_url: str,
        *,
        timeout: float = 10.0,
        tool_timeout: float = 300.0,
        workers: int = 5,
        verify_tls: bool = True,
        token: str | None = None,
    ) -> WPScanScanResult:
        """Run WPScan against one authorized WordPress URL.

        Raises:
            ScannerNotApplicable: when the target is not running WordPress.
            ScannerError: on execution failure or malformed output.
        """

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="nightfall-wpscan-") as temp_dir:
            output_path = Path(temp_dir) / "wpscan.json"
            command = self.build_command(
                target_url,
                output_path=output_path,
                timeout=timeout,
                workers=workers,
                verify_tls=verify_tls,
                token=token,
            )
            completed = run_command(
                command,
                timeout=float(tool_timeout) + 15.0,
                secrets=[token] if token else (),
            )
            raw_output = ""
            if output_path.is_file():
                try:
                    raw_output = output_path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    raise ScannerError(f"Could not read WPScan output file: {exc}") from exc

        if not raw_output.strip():
            detail = truncate_text(completed.stderr.strip() or completed.stdout.strip(), 700)
            if _is_not_wordpress(detail):
                raise ScannerNotApplicable(f"Target does not appear to be running WordPress: {detail}")
            raise ScannerError(
                f"WPScan produced no report (exit code {completed.returncode})"
                + (f": {detail}" if detail else ".")
            )

        findings, data = parse_wpscan_json(raw_output, target_url=target_url)
        aborted = data.get("scan_aborted")
        if aborted:
            if _is_not_wordpress(str(aborted)):
                raise ScannerNotApplicable(f"Target does not appear to be running WordPress: {aborted}")
            raise ScannerError(f"WPScan aborted: {aborted}")

        warning = ""
        if completed.returncode != 0:
            warning = truncate_text(completed.stderr.strip() or f"exit code {completed.returncode}", 400)
        return WPScanScanResult(
            findings=findings,
            data=data,
            command=completed.command,
            returncode=completed.returncode,
            duration_seconds=time.monotonic() - started,
            warning=warning,
        )
