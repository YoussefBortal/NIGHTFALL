"""Rich terminal styling shared across the application."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

THEME = Theme(
    {
        "nf.brand": "bold bright_cyan",
        "nf.accent": "bright_magenta",
        "nf.muted": "dim",
        "nf.ok": "bold green",
        "nf.warn": "bold yellow",
        "nf.error": "bold red",
        "nf.info": "bold cyan",
        "sev.info": "bold cyan",
        "sev.low": "bold green",
        "sev.medium": "bold yellow",
        "sev.high": "bold bright_red",
        "sev.critical": "bold white on red",
    }
)

# A module-level console is safe with Click's test runner because Rich resolves
# the output stream lazily when ``file`` is None.
console = Console(theme=THEME, highlight=False, emoji=False, soft_wrap=False)
error_console = Console(
    theme=THEME, stderr=True, highlight=False, emoji=False, soft_wrap=False
)

SEVERITY_STYLES: dict[str, str] = {
    "critical": "sev.critical",
    "high": "sev.high",
    "medium": "sev.medium",
    "low": "sev.low",
    "info": "sev.info",
}

STATUS_STYLES: dict[str, str] = {
    "success": "nf.ok",
    "skipped": "nf.warn",
    "error": "nf.error",
}

STATUS_SYMBOLS: dict[str, str] = {
    "success": "+",
    "skipped": "-",
    "error": "x",
}


def severity_style(severity: str) -> str:
    """Return the Rich style name for a severity."""

    return SEVERITY_STYLES.get(severity.lower(), "nf.muted")


def status_style(status: str) -> str:
    """Return the Rich style name for a module status."""

    return STATUS_STYLES.get(status.lower(), "nf.muted")
