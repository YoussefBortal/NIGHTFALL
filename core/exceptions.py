"""Exception hierarchy used across NIGHTFALL.

Keeping domain errors under a single base class lets the CLI distinguish
expected, user-facing failures (bad configuration, out-of-scope target,
missing tools) from genuine programming errors.
"""

from __future__ import annotations


class NightfallError(Exception):
    """Base class for all expected NIGHTFALL errors."""


class ConfigError(NightfallError):
    """Invalid or inconsistent scan configuration."""


class ValidationError(NightfallError):
    """A target, URL, port specification or other input is invalid."""


class ScopeError(NightfallError):
    """The authorization scope file is missing, invalid or expired."""


class ScopeViolation(ScopeError):
    """An operation was blocked because it would leave the authorized scope."""


class ToolNotFoundError(NightfallError):
    """A required external scanner binary is not installed."""


class ScannerError(NightfallError):
    """An external scanner failed to run or produced unusable output."""


class ScannerNotApplicable(ScannerError):
    """A specialized scanner does not apply to the target (e.g. not WordPress)."""


class HttpError(NightfallError):
    """A scoped HTTP request could not be completed."""


class ReportError(NightfallError):
    """Report generation failed."""
