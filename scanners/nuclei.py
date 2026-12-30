"""Nuclei integration with conservative, non-intrusive defaults."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.exceptions import ScannerError
from core.models import normalize_severity
from scanners.base import run_command
from utils.helpers import truncate_text

# Templates with these tags are excluded by default. Fuzzing, denial-of-service,
# brute-force and explicitly intrusive checks are not part of routine recon.
DEFAULT_EXCLUDE_TAGS: tuple[str, ...] = (
    "dos",
    "fuzz",
    "intrusive",
    "brute-force",
    "bruteforce",
)
DEFAULT_PROTOCOL_TYPES: tuple[str, ...] = ("http", "dns", "ssl")
DEFAULT_SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")


@dataclass(slots=True)
class NucleiScanResult:
    """Parsed outcome of one Nuclei invocation."""

    findings: list[dict[str, Any]] = field(default_factory=list)
    command: list[str] = field(default_factory=list)
    returncode: int = 0
    duration_seconds: float = 0.0
    malformed_lines: int = 0
    warning: str = ""


def parse_nuclei_jsonl(text: str) -> tuple[list[dict[str, Any]], int]:
    """Parse Nuclei JSONL output, skipping blank and malformed lines.

    Returns ``(records, malformed_count)``.
    """

    records: list[dict[str, Any]] = []
    malformed = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(item, dict):
            records.append(item)
        else:
            malformed += 1
    return records, malformed


def normalize_nuclei_record(record: dict[str, Any]) -> dict[str, Any]:
    """Convert one raw Nuclei JSONL record into NIGHTFALL finding fields."""

    info = record.get("info") if isinstance(record.get("info"), dict) else {}
    template_id = str(record.get("template-id") or record.get("templateID") or "unknown")
    title = str(info.get("name") or template_id).strip()
    severity = normalize_severity(info.get("severity"))
    description = str(info.get("description") or "").strip()
    remediation = str(info.get("remediation") or "").strip()
    matched_at = str(record.get("matched-at") or record.get("matched") or record.get("host") or "").strip()
    if not description:
        description = f"Nuclei template '{template_id}' matched at {matched_at or 'the target'}."

    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [item.strip() for item in tags.split(",") if item.strip()]
    references = info.get("reference") or []
    if isinstance(references, str):
        references = [references]
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    extracted = record.get("extracted-results") or []
    if isinstance(extracted, str):
        extracted = [extracted]

    evidence_parts = [f"Matched at: {matched_at}"] if matched_at else []
    if extracted:
        rendered = ", ".join(truncate_text(str(item), 160) for item in extracted[:5])
        evidence_parts.append(f"Extracted: {rendered}")
    if record.get("matcher-name"):
        evidence_parts.append(f"Matcher: {record.get('matcher-name')}")

    metadata: dict[str, Any] = {
        "template_id": template_id,
        "type": record.get("type"),
        "host": record.get("host"),
        "ip": record.get("ip"),
        "matcher_name": record.get("matcher-name"),
        "tags": tags if isinstance(tags, list) else [],
        "references": references if isinstance(references, list) else [],
        "classification": classification,
        "extracted_results": extracted if isinstance(extracted, list) else [],
        "timestamp": record.get("timestamp"),
    }
    return {
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": remediation,
        "target": matched_at,
        "evidence": "\n".join(evidence_parts),
        "metadata": metadata,
    }


class NucleiScanner:
    """Wrapper around the ``nuclei`` binary."""

    name = "nuclei"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nuclei") is not None

    def build_command(
        self,
        target_url: str,
        *,
        output_path: Path,
        severity: Sequence[str] = DEFAULT_SEVERITIES,
        tags: Sequence[str] = (),
        templates: Path | None = None,
        rate_limit: int = 30,
        concurrency: int = 25,
        timeout: int = 10,
        exclude_tags: Sequence[str] = DEFAULT_EXCLUDE_TAGS,
        protocol_types: Sequence[str] = DEFAULT_PROTOCOL_TYPES,
    ) -> list[str]:
        """Build a conservative Nuclei command line.

        No interactsh/OAST callbacks, no fuzzing DAST mode, no redirects and
        only web/DNS/TLS protocol templates are enabled by default.
        """

        command = [
            "nuclei",
            "-target",
            target_url,
            "-jsonl",
            "-o",
            str(output_path),
            "-silent",
            "-nc",
            "-duc",
            "-ot",
            "-or",
            "-dr",
            "-ni",
            "-pt",
            ",".join(protocol_types),
            "-s",
            ",".join(severity),
            "-rl",
            str(max(1, int(rate_limit))),
            "-c",
            str(max(1, int(concurrency))),
            "-timeout",
            str(max(1, int(timeout))),
            "-retries",
            "1",
        ]
        if exclude_tags:
            command.extend(["-etags", ",".join(exclude_tags)])
        if tags:
            command.extend(["-tags", ",".join(tags)])
        if templates is not None:
            command.extend(["-t", str(templates)])
        return command

    def scan(
        self,
        target_url: str,
        *,
        severity: Sequence[str] = DEFAULT_SEVERITIES,
        tags: Sequence[str] = (),
        templates: Path | None = None,
        rate_limit: int = 30,
        concurrency: int = 25,
        timeout: int = 10,
        tool_timeout: float = 300.0,
        exclude_tags: Sequence[str] = DEFAULT_EXCLUDE_TAGS,
        protocol_types: Sequence[str] = DEFAULT_PROTOCOL_TYPES,
    ) -> NucleiScanResult:
        """Run Nuclei against one authorized URL and parse its JSONL output."""

        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="nightfall-nuclei-") as temp_dir:
            output_path = Path(temp_dir) / "nuclei.jsonl"
            command = self.build_command(
                target_url,
                output_path=output_path,
                severity=severity,
                tags=tags,
                templates=templates,
                rate_limit=rate_limit,
                concurrency=concurrency,
                timeout=timeout,
                exclude_tags=exclude_tags,
                protocol_types=protocol_types,
            )
            completed = run_command(command, timeout=float(tool_timeout) + 15.0)
            raw_output = ""
            if output_path.is_file():
                try:
                    raw_output = output_path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    raise ScannerError(f"Could not read Nuclei output file: {exc}") from exc

        records, malformed = parse_nuclei_jsonl(raw_output)
        warning = ""
        if completed.returncode != 0 and not records:
            detail = truncate_text(completed.stderr.strip() or completed.stdout.strip(), 700)
            raise ScannerError(
                f"Nuclei exited with code {completed.returncode}"
                + (f": {detail}" if detail else " and produced no findings.")
            )
        if completed.returncode != 0:
            warning = truncate_text(completed.stderr.strip(), 400)
        if malformed:
            extra = f"{malformed} malformed Nuclei output line(s) were ignored."
            warning = f"{warning} {extra}".strip()

        findings = [normalize_nuclei_record(record) for record in records]
        return NucleiScanResult(
            findings=findings,
            command=completed.command,
            returncode=completed.returncode,
            duration_seconds=time.monotonic() - started,
            malformed_lines=malformed,
            warning=warning,
        )
