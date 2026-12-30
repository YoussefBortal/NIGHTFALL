"""Target, hostname and URL validation and normalization.

The whole framework relies on these helpers so that the scope matcher and the
HTTP client agree on exactly what a hostname, an IP address or a URL means.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from core.exceptions import ValidationError

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
SUPPORTED_SCHEMES: tuple[str, ...] = ("http", "https")

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_TARGET_LENGTH = 2048


def _contains_control_or_space(value: str) -> bool:
    return any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)


def _contains_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def is_ip_address(value: str) -> bool:
    """Return True when ``value`` is a valid IPv4/IPv6 literal."""

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def canonicalize_host(raw_host: str) -> str:
    """Validate and canonicalize a hostname or IP literal.

    * IP addresses are compressed to their canonical form.
    * Domain names are lower-cased, IDNA-encoded and stripped of one trailing dot.
    * Wildcards, URLs, ports, credentials and whitespace are rejected.
    """

    if not isinstance(raw_host, str):
        raise ValidationError("Host must be a string.")
    if _contains_control(raw_host):
        raise ValidationError("Host contains control characters.")
    host = raw_host.strip()
    if not host:
        raise ValidationError("Host is empty.")
    if _contains_control_or_space(host) or any(char in host for char in "/\\?#@[]"):
        raise ValidationError(f"Invalid characters in host: {raw_host!r}")
    if "%" in host:
        raise ValidationError("IPv6 zone identifiers are not supported.")

    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass

    if host.endswith("."):
        host = host[:-1]
    if not host or host.endswith("."):
        raise ValidationError(f"Invalid hostname: {raw_host!r}")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError(f"Hostname cannot be IDNA-encoded: {raw_host!r}") from exc

    if len(ascii_host) > 253:
        raise ValidationError("Hostname exceeds 253 characters.")
    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 or not _LABEL_RE.match(label) for label in labels):
        raise ValidationError(f"Invalid hostname: {raw_host!r}")
    if labels[-1].isdigit():
        raise ValidationError(f"Numeric top-level domain is not a valid hostname: {raw_host!r}")
    return ascii_host


@dataclass(frozen=True, slots=True)
class ParsedUrl:
    """Normalized absolute HTTP(S) URL."""

    raw: str
    scheme: str
    host: str
    port: int
    explicit_port: int | None
    path: str
    query: str
    fragment: str

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{_format_authority(self.host, self.port, self.scheme)}"

    @property
    def without_fragment(self) -> str:
        base = f"{self.origin}{self.path}"
        return f"{base}?{self.query}" if self.query else base


def _format_authority(host: str, port: int | None, scheme: str) -> str:
    rendered_host = f"[{host}]" if ":" in host else host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        return f"{rendered_host}:{port}"
    return rendered_host


def _normalize_path(path: str) -> str:
    if "\\" in path:
        raise ValidationError("Backslashes are not allowed in URL paths.")
    segments = [segment for segment in path.split("/") if segment != ""]
    if any(segment in {".", ".."} for segment in segments):
        raise ValidationError("Dot segments are not allowed in target paths.")
    if not segments:
        return "/"
    return "/" + "/".join(segments)


def parse_http_url(url: str) -> ParsedUrl:
    """Parse and strictly validate an absolute ``http://`` or ``https://`` URL."""

    if not isinstance(url, str):
        raise ValidationError("URL must be a string.")
    if _contains_control(url):
        raise ValidationError("URL contains control characters.")
    candidate = url.strip()
    if not candidate:
        raise ValidationError("URL is empty.")
    if _contains_control_or_space(candidate):
        raise ValidationError("URL contains whitespace or control characters.")
    if "\\" in candidate:
        raise ValidationError("Backslashes are not allowed in URLs.")
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise ValidationError(f"Invalid URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValidationError(f"Unsupported URL scheme {parts.scheme!r}; only http and https are allowed.")
    if not parts.netloc:
        raise ValidationError("URL is missing a hostname.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValidationError("Credentials in URLs are not supported.")
    try:
        raw_host = parts.hostname
        explicit_port = parts.port
    except ValueError as exc:
        raise ValidationError(f"Invalid URL host or port: {exc}") from exc
    if not raw_host:
        raise ValidationError("URL is missing a hostname.")

    host = canonicalize_host(raw_host)
    port = explicit_port if explicit_port is not None else DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise ValidationError("Port must be between 1 and 65535.")
    path = _normalize_path(parts.path or "/")
    return ParsedUrl(
        raw=candidate,
        scheme=scheme,
        host=host,
        port=port,
        explicit_port=explicit_port,
        path=path,
        query=parts.query,
        fragment=parts.fragment,
    )


@dataclass(frozen=True, slots=True)
class Target:
    """Validated scan target (host, optional scheme/port and optional path)."""

    original: str
    host: str
    port: int | None
    scheme: str | None
    path: str

    @property
    def is_ip(self) -> bool:
        return is_ip_address(self.host)

    @property
    def is_domain(self) -> bool:
        return not self.is_ip

    @property
    def canonical(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = f":{self.port}" if self.port is not None else ""
        prefix = f"{self.scheme}://" if self.scheme else ""
        return f"{prefix}{host}{port}{self.path}"

    def candidate_schemes(self) -> list[str]:
        """Return the schemes to try, in order, for this target."""

        if self.scheme:
            return [self.scheme]
        if self.port == 80:
            return ["http", "https"]
        if self.port == 443:
            return ["https", "http"]
        return ["https", "http"]

    def effective_port(self, scheme: str) -> int:
        if scheme not in DEFAULT_PORTS:
            raise ValidationError(f"Unsupported scheme: {scheme!r}")
        return self.port if self.port is not None else DEFAULT_PORTS[scheme]

    def authority(self, scheme: str) -> str:
        return _format_authority(self.host, self.port, scheme)

    def url_for_scheme(self, scheme: str) -> str:
        if scheme not in DEFAULT_PORTS:
            raise ValidationError(f"Unsupported scheme: {scheme!r}")
        return f"{scheme}://{self.authority(scheme)}{self.path}"

    def candidate_urls(self) -> list[tuple[str, str]]:
        """Return ``(scheme, url)`` candidates in probing order."""

        return [(scheme, self.url_for_scheme(scheme)) for scheme in self.candidate_schemes()]


def validate_target(value: str) -> Target:
    """Validate and normalize a user-supplied target.

    Accepted forms: ``example.com``, ``example.com:8443/app``, an IP address,
    an IPv6 literal in brackets, or an absolute ``http(s)://`` URL. Query
    strings, fragments, credentials, wildcards and non-HTTP schemes are rejected.
    """

    if not isinstance(value, str):
        raise ValidationError("Target must be a string.")
    if _contains_control(value):
        raise ValidationError("Target contains control characters.")
    raw = value.strip()
    if not raw:
        raise ValidationError("Target is empty.")
    if len(raw) > _MAX_TARGET_LENGTH:
        raise ValidationError("Target exceeds the maximum supported length.")
    if _contains_control_or_space(raw):
        raise ValidationError("Target contains whitespace or control characters.")
    if "?" in raw or "#" in raw:
        raise ValidationError("Query strings and fragments are not supported in scan targets.")
    if "\\" in raw:
        raise ValidationError("Backslashes are not allowed in scan targets.")
    if "://" not in raw and "@" in raw:
        raise ValidationError("Credentials in targets are not supported.")

    scheme: str | None = None
    if "://" in raw:
        scheme_candidate, remainder = raw.split("://", 1)
        scheme = scheme_candidate.lower()
        if scheme not in SUPPORTED_SCHEMES:
            raise ValidationError(
                f"Unsupported target scheme {scheme_candidate!r}; use http, https or a bare host."
            )
        if not remainder:
            raise ValidationError("Target URL is missing a hostname.")
        parse_candidate = raw
    else:
        # A bare IPv6 literal (e.g. ``::1``) cannot be prefixed with ``//``.
        try:
            ip = ipaddress.ip_address(raw)
            return Target(original=raw, host=ip.compressed, port=None, scheme=None, path="/")
        except ValueError:
            pass
        parse_candidate = "//" + raw

    try:
        parts = urlsplit(parse_candidate)
    except ValueError as exc:
        raise ValidationError(f"Invalid target: {exc}") from exc
    if not parts.netloc:
        raise ValidationError("Target is missing a hostname.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValidationError("Credentials in targets are not supported.")
    if parts.query or parts.fragment or "?" in raw or "#" in raw:
        raise ValidationError("Query strings and fragments are not supported in scan targets.")
    try:
        raw_host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValidationError(f"Invalid target host or port: {exc}") from exc
    if not raw_host:
        raise ValidationError("Target is missing a hostname.")
    if port is not None and not 1 <= port <= 65535:
        raise ValidationError("Port must be between 1 and 65535.")

    host = canonicalize_host(raw_host)
    path = _normalize_path(parts.path or "/")
    return Target(original=raw, host=host, port=port, scheme=scheme, path=path)
