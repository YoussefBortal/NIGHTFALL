"""Authorization scope loading and enforcement.

A scope file is mandatory before any active action. It must explicitly state
``authorized: true``, who authorized the engagement and which hosts/CIDRs may
be assessed. Exclusions always win over inclusions, port ranges are enforced
for HTTP and Nmap, and expired scopes are rejected at load time.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any, Literal

import yaml

from core.exceptions import ScopeError, ScopeViolation, ValidationError
from core.validator import ParsedUrl, Target, canonicalize_host, parse_http_url
from utils.helpers import (
    isoformat_z,
    parse_port_spec,
    port_in_ranges,
    ranges_to_spec,
    utcnow,
)

RuleKind = Literal["hostname", "wildcard", "ip", "network"]
_ALLOWED_KEYS = {
    "authorized",
    "organization",
    "engagement",
    "authorized_by",
    "expires",
    "targets",
    "exclude",
    "ports",
    "notes",
}
_MAX_SCOPE_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ScopeRule:
    """One inclusion or exclusion rule."""

    raw: str
    kind: RuleKind
    value: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None


def _parse_rule(entry: Any, *, list_name: str) -> ScopeRule:
    if not isinstance(entry, str):
        raise ScopeError(f"Every entry in '{list_name}' must be a string, got {type(entry).__name__}.")
    raw = entry.strip()
    if not raw:
        raise ScopeError(f"Empty entry in '{list_name}'.")
    if "://" in raw:
        raise ScopeError(
            f"Scope entries must be plain hostnames, IPs or CIDRs, not URLs: {entry!r}"
        )
    if raw == "*" or raw == "*.":
        raise ScopeError("A wildcard scope covering every host is not permitted.")
    if raw.startswith("*."):
        base_raw = raw[2:]
        if base_raw.startswith("*.") or "*" in base_raw:
            raise ScopeError(f"Invalid wildcard scope entry: {entry!r}")
        try:
            base = canonicalize_host(base_raw)
        except ValidationError as exc:
            raise ScopeError(f"Invalid wildcard scope entry {entry!r}: {exc}") from exc
        if _as_ip(base) is not None:
            raise ScopeError(f"Wildcard scope entries cannot be IP addresses: {entry!r}")
        return ScopeRule(raw=raw, kind="wildcard", value=base)
    if "*" in raw:
        raise ScopeError(f"Wildcards are only supported as a leading '*.' label: {entry!r}")
    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ScopeError(f"Invalid CIDR scope entry {entry!r}: {exc}") from exc
        return ScopeRule(raw=raw, kind="network", value=str(network), network=network)
    try:
        host = canonicalize_host(raw)
    except ValidationError as exc:
        raise ScopeError(f"Invalid scope entry {entry!r}: {exc}") from exc
    if _as_ip(host) is not None:
        return ScopeRule(raw=raw, kind="ip", value=host)
    return ScopeRule(raw=raw, kind="hostname", value=host)


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_expiry(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, time(23, 59, 59), tzinfo=UTC)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ScopeError("'expires' must not be empty.")
        iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        # Date-only values (quoted or unquoted in YAML) are valid through the
        # end of that day in UTC. Handle them before fromisoformat(), which
        # accepts date-only strings as midnight since Python 3.11.
        if len(text) == 10 and text[4] == "-" and text[7] == "-":
            try:
                parsed_date = date.fromisoformat(text)
            except ValueError as exc:
                raise ScopeError(
                    f"Invalid 'expires' value {value!r}; use ISO-8601, e.g. 2026-12-31T23:59:59Z."
                ) from exc
            parsed = datetime.combine(parsed_date, time(23, 59, 59), tzinfo=UTC)
        else:
            try:
                parsed = datetime.fromisoformat(iso_text)
            except ValueError as exc:
                raise ScopeError(
                    f"Invalid 'expires' value {value!r}; use ISO-8601, e.g. 2026-12-31T23:59:59Z."
                ) from exc
    else:
        raise ScopeError("'expires' must be an ISO-8601 date/datetime string.")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


class Scope:
    """Loaded authorization scope and its matching logic."""

    def __init__(
        self,
        *,
        targets: tuple[ScopeRule, ...],
        exclude: tuple[ScopeRule, ...],
        allowed_ports: tuple[tuple[int, int], ...] | None,
        authorized_by: str,
        engagement: str,
        organization: str,
        expires: datetime | None,
        notes: str,
        source: Path | None,
        raw_config: dict[str, Any],
    ) -> None:
        self.targets = targets
        self.exclude = exclude
        self.allowed_ports = allowed_ports
        self.authorized_by = authorized_by
        self.engagement = engagement
        self.organization = organization
        self.expires = expires
        self.notes = notes
        self.source = source
        self.raw_config = raw_config

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(cls, path: str | Path, *, now: datetime | None = None) -> "Scope":
        """Load and validate a YAML or JSON scope file.

        Raises:
            ScopeError: missing/unreadable/invalid/expired scope.
        """

        scope_path = Path(path).expanduser()
        if not scope_path.exists() or not scope_path.is_file():
            raise ScopeError(f"Scope file not found: {scope_path}")
        try:
            if scope_path.stat().st_size > _MAX_SCOPE_FILE_BYTES:
                raise ScopeError("Scope file is unexpectedly large (limit 2 MiB).")
            text = scope_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"Cannot read scope file {scope_path}: {exc}") from exc

        try:
            if scope_path.suffix.lower() == ".json":
                data = json.loads(text)
            else:
                data = yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            raise ScopeError(f"Cannot parse scope file {scope_path}: {exc}") from exc
        return cls.from_dict(data, now=now, source=scope_path.resolve())

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        now: datetime | None = None,
        source: Path | None = None,
    ) -> "Scope":
        if not isinstance(data, dict):
            raise ScopeError("Scope file must contain a mapping/object at the top level.")
        unknown = sorted(set(data) - _ALLOWED_KEYS)
        if unknown:
            raise ScopeError(
                "Unknown scope field(s): " + ", ".join(unknown) + ". "
                "Allowed fields: " + ", ".join(sorted(_ALLOWED_KEYS)) + "."
            )
        if data.get("authorized") is not True:
            raise ScopeError(
                "Scope file must explicitly contain 'authorized: true'. "
                "Do not scan without written authorization."
            )

        authorized_by = data.get("authorized_by")
        if not isinstance(authorized_by, str) or not authorized_by.strip():
            raise ScopeError("Scope file must name an 'authorized_by' person or role.")
        engagement = data.get("engagement")
        if not isinstance(engagement, str) or not engagement.strip():
            raise ScopeError("Scope file must include a non-empty 'engagement' identifier.")
        organization = data.get("organization", "")
        if organization is None:
            organization = ""
        if not isinstance(organization, str):
            raise ScopeError("'organization' must be a string when provided.")

        raw_targets = data.get("targets")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ScopeError("'targets' must be a non-empty list of hostnames, IPs or CIDRs.")
        targets = tuple(_parse_rule(item, list_name="targets") for item in raw_targets)

        raw_exclude = data.get("exclude")
        if raw_exclude is None:
            raw_exclude = []
        if not isinstance(raw_exclude, list):
            raise ScopeError("'exclude' must be a list when provided.")
        exclude = tuple(_parse_rule(item, list_name="exclude") for item in raw_exclude)

        allowed_ports: tuple[tuple[int, int], ...] | None = None
        raw_ports = data.get("ports")
        if raw_ports is not None:
            try:
                allowed_ports = tuple(parse_port_spec(raw_ports))
            except ValueError as exc:
                raise ScopeError(f"Invalid 'ports' in scope: {exc}") from exc

        expires = _parse_expiry(data.get("expires"))
        current_time = now or utcnow()
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=UTC)
        current_time = current_time.astimezone(UTC)
        if expires is not None and current_time > expires:
            raise ScopeError(
                f"Authorization scope expired on {isoformat_z(expires)}; refusing to scan."
            )

        notes = data.get("notes") or ""
        if not isinstance(notes, str):
            notes = str(notes)

        raw_config = dict(data)
        # Keep the in-memory copy JSON-friendly even if PyYAML parsed dates.
        raw_config["expires"] = isoformat_z(expires)
        return cls(
            targets=targets,
            exclude=exclude,
            allowed_ports=allowed_ports,
            authorized_by=authorized_by.strip(),
            engagement=engagement.strip(),
            organization=organization.strip(),
            expires=expires,
            notes=notes.strip(),
            source=source,
            raw_config=raw_config,
        )

    # ------------------------------------------------------------------ matching
    @staticmethod
    def _rule_matches(rule: ScopeRule, host: str, ip: Any | None) -> bool:
        if rule.kind == "ip":
            return host == rule.value
        if rule.kind == "network":
            return ip is not None and rule.network is not None and ip.version == rule.network.version and ip in rule.network
        if ip is not None:
            return False
        if rule.kind == "hostname":
            return host == rule.value
        # Wildcards match at least one label below the base and not the base itself.
        return host != rule.value and host.endswith("." + rule.value)

    def host_status(self, host: str) -> tuple[bool, str]:
        """Return ``(allowed, human-readable reason)`` for a host."""

        try:
            canonical = canonicalize_host(host)
        except ValidationError as exc:
            return False, f"Invalid host: {exc}"
        ip = _as_ip(canonical)
        for rule in self.exclude:
            if self._rule_matches(rule, canonical, ip):
                return False, f"host is blocked by exclusion rule '{rule.raw}'"
        for rule in self.targets:
            if self._rule_matches(rule, canonical, ip):
                return True, f"matched authorized target rule '{rule.raw}'"
        return False, "host is not covered by any authorized target rule"

    def is_host_allowed(self, host: str) -> bool:
        allowed, _ = self.host_status(host)
        return allowed

    def ensure_host_allowed(self, host: str) -> None:
        allowed, reason = self.host_status(host)
        if not allowed:
            raise ScopeViolation(
                f"Scope violation: {host!r} is not authorized ({reason}). "
                f"Engagement: {self.engagement}."
            )

    def port_allowed(self, port: int) -> bool:
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return False
        return port_in_ranges(port, self.allowed_ports)

    def ensure_port_allowed(self, port: int) -> None:
        if not self.port_allowed(port):
            raise ScopeViolation(
                f"Scope violation: port {port} is outside the authorized port ranges "
                f"({self.ports_spec()})."
            )

    def ensure_target_allowed(self, target: Target) -> None:
        """Validate host and at least one usable web port for a target."""

        self.ensure_host_allowed(target.host)
        if target.port is not None:
            self.ensure_port_allowed(target.port)
            return
        if target.scheme is not None:
            self.ensure_port_allowed(target.effective_port(target.scheme))
            return
        candidates = [
            (scheme, target.effective_port(scheme)) for scheme in target.candidate_schemes()
        ]
        if not any(self.port_allowed(port) for _, port in candidates):
            rendered = ", ".join(f"{scheme}:{port}" for scheme, port in candidates)
            raise ScopeViolation(
                "Scope violation: no candidate web port is allowed for this target "
                f"({rendered}); authorized ports: {self.ports_spec()}. "
                "Specify an explicit URL and port that is in scope."
            )

    def authorized_candidates(self, target: Target) -> list[tuple[str, str, int]]:
        """Return in-scope ``(scheme, url, port)`` base URL candidates for a target."""

        if not self.is_host_allowed(target.host):
            return []
        candidates: list[tuple[str, str, int]] = []
        for scheme, url in target.candidate_urls():
            port = target.effective_port(scheme)
            if self.port_allowed(port):
                candidates.append((scheme, url, port))
        return candidates

    def ensure_url_allowed(self, url: str) -> ParsedUrl:
        """Validate a URL for an HTTP request against host and port scope."""

        try:
            parsed = parse_http_url(url)
        except ValidationError as exc:
            raise ScopeViolation(f"Scope violation: unsafe or invalid URL {url!r} ({exc}).") from exc
        allowed, reason = self.host_status(parsed.host)
        if not allowed:
            raise ScopeViolation(
                f"Scope violation: request to {parsed.host!r} blocked ({reason})."
            )
        if not self.port_allowed(parsed.port):
            raise ScopeViolation(
                f"Scope violation: request to {parsed.host!r} on port {parsed.port} blocked; "
                f"authorized ports: {self.ports_spec()}."
            )
        return parsed

    def can_enumerate_subdomains(self, host: str) -> bool:
        """Return True only when discovered subdomains of ``host`` are in scope.

        A concrete wildcard rule (e.g. ``*.example.com``) is required, and the
        synthetic probe label must not be blocked by an exclusion.
        """

        try:
            canonical = canonicalize_host(host)
        except ValidationError:
            return False
        if _as_ip(canonical) is not None or not self.is_host_allowed(canonical):
            return False
        return self.is_host_allowed(f"nightfall-scope-probe.{canonical}")

    # ------------------------------------------------------------------ display
    def ports_spec(self) -> str:
        if self.allowed_ports is None:
            return "all ports (1-65535)"
        return ranges_to_spec(self.allowed_ports)

    def summary(self) -> dict[str, Any]:
        """JSON-serializable scope details safe to embed in reports."""

        return {
            "source": str(self.source) if self.source else None,
            "engagement": self.engagement,
            "organization": self.organization or None,
            "authorized_by": self.authorized_by,
            "authorized": True,
            "expires": isoformat_z(self.expires),
            "targets": [rule.raw for rule in self.targets],
            "exclude": [rule.raw for rule in self.exclude],
            "ports": self.ports_spec(),
            "notes": self.notes or None,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"Scope(engagement={self.engagement!r}, targets={[r.raw for r in self.targets]!r}, "
            f"exclude={[r.raw for r in self.exclude]!r}, ports={self.ports_spec()!r})"
        )
