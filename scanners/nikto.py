"""Optional Nikto integration with a conservative tuning profile."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.exceptions import ScannerError
from scanners.base import run_command
from utils.helpers import truncate_text

# Nikto tuning codes:
#   1 Interesting files, 2 Misconfiguration, 3 Information disclosure,
#   b Software identification, d WebService, e Administrative console.
# Deliberately excluded: 4 Injection, 5/7 File retrieval, 6 DoS,
#   8 Command execution, 9 SQL injection, 0 Upload, a Auth bypass, c RFI.
SAFE_NIKTO_TUNING = "123bde"
_TUNING_RE = re.compile(r"^[0-9a-ex]+$")
_SAFE_TUNING_CHARS = frozenset(SAFE_NIKTO_TUNING)

_HIGH_RISK_TERMS = (
    "remote code execution",
    "command execution",
    "sql injection",
    "arbitrary file upload",
    "authentication bypass",
    "remote shell",
)
_MEDIUM_RISK_TERMS = (
    "cross site scripting",
    "cross-site scripting",
    " xss",
    "vulnerable",
    "default password",
    "directory indexing",
    "directory listing",
    "disclosed",
    "information disclosure",
    "path traversal",
    "local file inclusion",
    "backup file",
    "database",
    "injection",
    "shell",
    "exposed",
)


@dataclass(slots=True)
class NiktoScanResult:
    """Parsed outcome of one Nikto run."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    host_info: dict[str, Any] = field(default_factory=dict)
    command: list[str] = field(default_factory=list)
    returncode: int = 0
    duration_seconds: float = 0.0
    warning: str = ""


def infer_nikto_severity(message: str) -> str:
    """Infer a conservative severity from Nikto's free-text message.

    Nikto does not emit a normalized severity. This heuristic errs on the low
    side and should be reviewed by an analyst.
    """

    lowered = f" {message.lower()} "
    if any(term in lowered for term in _HIGH_RISK_TERMS):
        return "high"
    if any(term in lowered for term in _MEDIUM_RISK_TERMS):
        return "medium"
    return "low"


def _first_text(item: dict[str, Any], keys: tuple[str, ...], default: str = "") -> str:
    for key in keys:
        value = item.get(key)
        if value is None:
            continue
        if isinstance(value, list):
            rendered = ", ".join(str(entry) for entry in value)
            if rendered:
                return rendered
        elif str(value).strip():
            return str(value).strip()
    return default


def _parse_nikto_object(data: dict[str, Any], target: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    host_value = data.get("host")
    if isinstance(host_value, dict):
        host_info = dict(host_value)
    else:
        host_info = {}
        for key in ("host", "ip", "port", "banner"):
            if data.get(key) is not None:
                host_info[key] = data.get(key)
    if target:
        host_info.setdefault("target", target)

    raw_vulnerabilities = data.get("vulnerabilities") or []
    if isinstance(raw_vulnerabilities, dict):
        raw_vulnerabilities = list(raw_vulnerabilities.values())
    if not isinstance(raw_vulnerabilities, list):
        raise ScannerError("Nikto JSON 'vulnerabilities' is not a list.")

    findings: list[dict[str, Any]] = []
    for item in raw_vulnerabilities:
        if not isinstance(item, dict):
            continue
        message = _first_text(item, ("msg", "message", "title"), "Nikto finding")
        item_id = _first_text(item, ("id", "osvdb", "OSVDB"))
        method = _first_text(item, ("method",), "GET")
        url = _first_text(item, ("url", "uri", "path"), "/")
        raw_references = item.get("references") or item.get("refs") or item.get("reference") or []
        references: list[str] = []
        if isinstance(raw_references, dict):
            for key, value in raw_references.items():
                values = value if isinstance(value, list) else [value]
                references.extend(
                    f"{key}: {entry}" for entry in values if entry is not None and str(entry).strip()
                )
        elif isinstance(raw_references, list):
            references = [str(entry) for entry in raw_references if entry is not None and str(entry).strip()]
        elif raw_references:
            references = [str(raw_references)]

        severity = infer_nikto_severity(message)
        title = truncate_text(message.replace("\n", " "), 150)
        if item_id and f"[{item_id}]" not in title:
            title = f"{title} [{item_id}]"
        evidence_lines = [f"{method} {url}", message]
        if references:
            evidence_lines.append("References: " + ", ".join(str(ref) for ref in references[:5]))
        findings.append(
            {
                "title": title,
                "severity": severity,
                "description": message,
                "recommendation": (
                    "Review the Nikto finding, confirm it manually, and remediate the affected "
                    "web server configuration or application component."
                ),
                "target": url if not target else f"{target.rstrip('/')}/{url.lstrip('/')}",
                "evidence": "\n".join(evidence_lines),
                "metadata": {
                    "id": item_id,
                    "method": method,
                    "url": url,
                    "references": references,
                    "severity_inferred": True,
                },
            }
        )
    return findings, host_info


def parse_nikto_json(text: str, target: str = "") -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse Nikto's JSON report into normalized finding dicts and host metadata."""

    if not text.strip():
        return [], {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Nikto produced invalid JSON: {exc}") from exc

    objects: list[dict[str, Any]]
    if isinstance(data, dict):
        objects = [data]
    elif isinstance(data, list):
        objects = [item for item in data if isinstance(item, dict)]
    else:
        raise ScannerError("Nikto JSON has an unexpected top-level type.")

    findings: list[dict[str, Any]] = []
    host_info: dict[str, Any] = {}
    for obj in objects:
        parsed_findings, parsed_host = _parse_nikto_object(obj, target=target)
        findings.extend(parsed_findings)
        host_info.update(parsed_host)
    return findings, host_info


class NiktoScanner:
    """Wrapper around the optional ``nikto`` web server scanner."""

    name = "nikto"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nikto") is not None

    def build_command(
        self,
        target_url: str,
        *,
        output_path: Path,
        tuning: str = SAFE_NIKTO_TUNING,
        max_time: float = 300.0,
        timeout: float = 10.0,
        user_agent: str = "Nightfall/1.0",
    ) -> list[str]:
        if (
            not tuning
            or not _TUNING_RE.match(tuning)
            or any(code not in _SAFE_TUNING_CHARS for code in tuning)
        ):
            raise ScannerError(
                f"Invalid Nikto tuning '{tuning}'. Only the safe tuning codes "
                f"'{SAFE_NIKTO_TUNING}' are permitted."
            )
        return [
            "nikto",
            "-h",
            target_url,
            "-Format",
            "json",
            "-output",
            str(output_path),
            "-nointeractive",
            "-nocheck",
            "-ask",
            "no",
            "-Tuning",
            tuning,
            "-maxtime",
            f"{max(10, int(max_time))}s",
            "-timeout",
            str(max(1, int(round(timeout)))),
            "-useragent",
            user_agent,
        ]

    def scan(
        self,
        target_url: str,
        *,
        tuning: str = SAFE_NIKTO_TUNING,
        max_time: float = 300.0,
        timeout: float = 10.0,
        tool_timeout: float = 300.0,
        user_agent: str = "Nightfall/1.0",
        verify_tls: bool = True,
    ) -> NiktoScanResult:
        """Run Nikto with non-intrusive tuning and parse its JSON report."""

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="nightfall-nikto-") as temp_dir:
            output_path = Path(temp_dir) / "nikto.json"
            command = self.build_command(
                target_url,
                output_path=output_path,
                tuning=tuning,
                max_time=min(float(tool_timeout), float(max_time)),
                timeout=timeout,
                user_agent=user_agent,
            )
            env = None
            if not verify_tls:
                env = {"PERL_LWP_SSL_VERIFY_HOSTNAME": "0"}
            completed = run_command(
                command,
                timeout=float(tool_timeout) + 15.0,
                env=env,
            )
            raw_output = ""
            if output_path.is_file():
                try:
                    raw_output = output_path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    raise ScannerError(f"Could not read Nikto output file: {exc}") from exc

        if not raw_output.strip():
            detail = truncate_text(completed.stderr.strip() or completed.stdout.strip(), 700)
            if completed.returncode == 0 and not detail:
                return NiktoScanResult(
                    command=completed.command,
                    returncode=completed.returncode,
                    duration_seconds=time.monotonic() - started,
                )
            raise ScannerError(
                f"Nikto produced no report (exit code {completed.returncode})"
                + (f": {detail}" if detail else ".")
            )

        findings, host_info = parse_nikto_json(raw_output, target=target_url)
        warning = ""
        if completed.returncode != 0:
            warning = truncate_text(completed.stderr.strip() or f"exit code {completed.returncode}", 400)
        return NiktoScanResult(
            findings=findings,
            host_info=host_info,
            command=completed.command,
            returncode=completed.returncode,
            duration_seconds=time.monotonic() - started,
            warning=warning,
        )
