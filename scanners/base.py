"""Shared helpers for wrapping external command-line scanners."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.exceptions import ScannerError, ToolNotFoundError
from utils.helpers import redact_command, truncate_text

logger = logging.getLogger("nightfall.scanners")

TOOL_INSTALL_HINTS: dict[str, str] = {
    "nmap": "Install with: sudo apt install nmap",
    "nuclei": "Install with: sudo apt install nuclei (or go install), then run: nuclei -update-templates",
    "nikto": "Install with: sudo apt install nikto",
    "wpscan": "Install with: sudo apt install wpscan",
}


def tool_available(name: str) -> bool:
    """Return True when an executable is available on PATH."""

    return shutil.which(name) is not None


def require_tool(name: str) -> str:
    """Resolve an executable path or raise a helpful ToolNotFoundError."""

    path = shutil.which(name)
    if path is None:
        hint = TOOL_INSTALL_HINTS.get(name, f"Install '{name}' and ensure it is on PATH.")
        raise ToolNotFoundError(f"Required external tool '{name}' was not found in PATH. {hint}")
    return path


@dataclass(slots=True)
class CommandResult:
    """Result of a finished subprocess invocation."""

    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float


def run_command(
    command: Sequence[str],
    *,
    timeout: float,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    secrets: Iterable[str] = (),
) -> CommandResult:
    """Run an external scanner without a shell and with a hard timeout.

    ``secrets`` are redacted from the stored command and debug logs. stdout and
    stderr are always captured and decoded defensively.
    """

    if not command:
        raise ScannerError("Empty command.")
    executable = require_tool(command[0])
    sanitized = redact_command(command, secrets=secrets)
    display = " ".join(sanitized)

    process_env = os.environ.copy()
    process_env.setdefault("NO_COLOR", "1")
    process_env.setdefault("TERM", "dumb")
    if env:
        process_env.update(env)

    logger.debug("Running external tool: %s", display)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [executable, *command[1:]],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=process_env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(
            f"External tool '{command[0]}' timed out after {timeout:.0f} seconds."
        ) from exc
    except OSError as exc:
        raise ScannerError(f"Could not execute '{command[0]}': {exc}") from exc

    duration = time.monotonic() - started
    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    logger.debug(
        "External tool '%s' exited with code %s in %.2fs%s",
        command[0],
        completed.returncode,
        duration,
        f"; stderr: {truncate_text(stderr.strip(), 400)}" if stderr.strip() else "",
    )
    return CommandResult(
        command=sanitized,
        returncode=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=duration,
    )
