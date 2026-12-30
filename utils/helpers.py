"""Small, dependency-free helpers shared by NIGHTFALL components."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_PORT_TOKEN_RE = re.compile(r"^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$")
_MAX_PORT = 65535


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""

    return datetime.now(UTC)


def isoformat_z(value: datetime | None) -> str | None:
    """Format a datetime as ISO-8601 with a ``Z`` suffix."""

    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def format_duration(seconds: float) -> str:
    """Format a duration in seconds for terminal and report output."""

    seconds = max(0.0, float(seconds))
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes, remaining = divmod(seconds, 60)
    return f"{int(minutes)}m {remaining:.1f}s"


def _iter_port_tokens(value: str | int | Iterable[str | int]) -> list[str]:
    if isinstance(value, bool):
        raise ValueError("Boolean values are not valid port specifications.")
    if isinstance(value, int):
        return [str(value)]
    if isinstance(value, str):
        return [token for token in (part.strip() for part in value.split(",")) if token]
    tokens: list[str] = []
    for item in value:
        if isinstance(item, bool):
            raise ValueError("Boolean values are not valid port specifications.")
        if isinstance(item, int):
            tokens.append(str(item))
        elif isinstance(item, str):
            tokens.extend(part.strip() for part in item.split(",") if part.strip())
        else:
            raise ValueError(f"Unsupported port value: {item!r}")
    return tokens


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge overlapping/adjacent inclusive port ranges."""

    ordered = sorted((int(start), int(end)) for start, end in ranges)
    merged: list[tuple[int, int]] = []
    for start, end in ordered:
        if start > end:
            raise ValueError(f"Invalid port range {start}-{end}.")
        if not merged or start > merged[-1][1] + 1:
            merged.append((start, end))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
    return merged


def parse_port_spec(value: str | int | Iterable[str | int]) -> list[tuple[int, int]]:
    """Parse ``"80,443,8000-8100"`` (or a list of entries) into merged ranges.

    Raises:
        ValueError: if the specification is empty or contains invalid ports.
    """

    tokens = _iter_port_tokens(value)
    if not tokens:
        raise ValueError("Port specification is empty.")
    ranges: list[tuple[int, int]] = []
    for token in tokens:
        match = _PORT_TOKEN_RE.match(token.strip())
        if not match:
            raise ValueError(f"Invalid port or range: {token!r}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if not (1 <= start <= _MAX_PORT and 1 <= end <= _MAX_PORT):
            raise ValueError(f"Ports must be between 1 and {_MAX_PORT}: {token!r}")
        if start > end:
            raise ValueError(f"Port range start exceeds end: {token!r}")
        ranges.append((start, end))
    return merge_ranges(ranges)


def ranges_to_spec(ranges: Iterable[tuple[int, int]]) -> str:
    """Render merged ranges as an Nmap-compatible port specification."""

    merged = merge_ranges(ranges)
    return ",".join(str(start) if start == end else f"{start}-{end}" for start, end in merged)


def ranges_count(ranges: Iterable[tuple[int, int]]) -> int:
    """Return the number of ports covered by ranges."""

    return sum(end - start + 1 for start, end in ranges)


def complement_ranges(
    ranges: Iterable[tuple[int, int]], low: int = 1, high: int = _MAX_PORT
) -> list[tuple[int, int]]:
    """Return the inclusive ranges inside ``[low, high]`` not covered by ``ranges``."""

    merged = merge_ranges(ranges)
    result: list[tuple[int, int]] = []
    cursor = low
    for start, end in merged:
        if end < low or start > high:
            continue
        start = max(start, low)
        end = min(end, high)
        if start > cursor:
            result.append((cursor, start - 1))
        cursor = max(cursor, end + 1)
    if cursor <= high:
        result.append((cursor, high))
    return result


def intersect_ranges(
    left: Iterable[tuple[int, int]], right: Iterable[tuple[int, int]]
) -> list[tuple[int, int]]:
    """Return the intersection of two inclusive range lists."""

    a = merge_ranges(left)
    b = merge_ranges(right)
    result: list[tuple[int, int]] = []
    i = j = 0
    while i < len(a) and j < len(b):
        start = max(a[i][0], b[j][0])
        end = min(a[i][1], b[j][1])
        if start <= end:
            result.append((start, end))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return merge_ranges(result)


def port_in_ranges(port: int, ranges: Iterable[tuple[int, int]] | None) -> bool:
    """Return True if ``ranges`` is None (unrestricted) or contains ``port``."""

    if ranges is None:
        return True
    return any(start <= port <= end for start, end in ranges)


def load_wordlist(path: Path, *, max_items: int | None = None) -> list[str]:
    """Load a newline-separated wordlist, ignoring blanks, comments and duplicates."""

    entries: list[str] = []
    seen: set[str] = set()
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                seen.add(line)
                entries.append(line)
                if max_items is not None and len(entries) >= max_items:
                    break
    return entries


def slugify(value: str, *, max_length: int = 60) -> str:
    """Create a filesystem-safe slug from an arbitrary string."""

    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._-")
    slug = slug[:max_length].strip("._-")
    return slug or "target"


def truncate_text(value: str, limit: int, suffix: str = "... [truncated]") -> str:
    """Truncate long strings deterministically for terminal/report display."""

    if limit <= 0 or len(value) <= limit:
        return value
    return value[: max(0, limit - len(suffix))] + suffix


def redact_command(command: Iterable[str], secrets: Iterable[str] = ()) -> list[str]:
    """Return a command list with sensitive argument values replaced."""

    secret_values = [item for item in secrets if item]
    redacted: list[str] = []
    hide_next = False
    for argument in command:
        if hide_next:
            redacted.append("<redacted>")
            hide_next = False
            continue
        redacted.append(argument)
        if argument in {"--api-token", "-token", "--token"}:
            hide_next = True
            continue
        for secret in secret_values:
            if secret in argument:
                argument = argument.replace(secret, "<redacted>")
                redacted[-1] = argument
    return redacted


def random_label(prefix: str = "nightfall") -> str:
    """Return a DNS-safe random label used for wildcard/soft-404 probes."""

    return f"{prefix}-{secrets.token_hex(6)}"


def json_safe(value: Any) -> Any:
    """Recursively convert common Python objects into JSON-serializable values."""

    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return isoformat_z(value)
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    return str(value)
