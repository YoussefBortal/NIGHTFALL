"""Scan configuration, module catalogue and intensity profiles."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from core.exceptions import ConfigError
from utils.helpers import parse_port_spec

DEFAULT_USER_AGENT = "Nightfall/1.0 (+authorized-security-assessment)"


class Intensity(str, Enum):
    """Scan intensity presets."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


ALL_MODULES: tuple[str, ...] = (
    "recon",
    "dns",
    "subdomains",
    "ports",
    "technologies",
    "headers",
    "directories",
    "vulnerabilities",
)

MODULE_DESCRIPTIONS: dict[str, str] = {
    "recon": "Reachability probe, page metadata, robots.txt and sitemap discovery",
    "dns": "DNS record enumeration (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DS, DMARC)",
    "subdomains": "DNS wordlist brute-force with wildcard filtering",
    "ports": "TCP port and service detection through Nmap",
    "technologies": "Passive HTTP technology fingerprinting from headers, cookies and HTML",
    "headers": "HTTP security header, cookie and information-disclosure analysis",
    "directories": "Wordlist-based path discovery with soft-404 and wildcard filtering",
    "vulnerabilities": "Template-based checks via Nuclei, optional Nikto and WPScan",
}

MODULE_TOOLS: dict[str, tuple[str, ...]] = {
    "recon": (),
    "dns": (),
    "subdomains": (),
    "ports": ("nmap",),
    "technologies": (),
    "headers": (),
    "directories": (),
    "vulnerabilities": ("nuclei", "nikto", "wpscan"),
}

ALL_FORMATS: tuple[str, ...] = ("json", "txt", "html")
FAIL_THRESHOLDS: tuple[str, ...] = ("none", "info", "low", "medium", "high", "critical")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")


@dataclass(frozen=True, slots=True)
class IntensityProfile:
    """Default tuning values for an intensity preset."""

    name: str
    timeout: float
    tool_timeout: float
    workers: int
    nuclei_rate_limit: int
    nuclei_concurrency: int
    nmap_timing: str
    nmap_top_ports: int | None
    description: str


PROFILES: dict[Intensity, IntensityProfile] = {
    Intensity.LOW: IntensityProfile(
        name="low",
        timeout=5.0,
        tool_timeout=180.0,
        workers=4,
        nuclei_rate_limit=10,
        nuclei_concurrency=10,
        nmap_timing="T2",
        nmap_top_ports=100,
        description="Quiet footprint: top 100 ports, 4 HTTP workers, 10 req/s Nuclei limit",
    ),
    Intensity.MEDIUM: IntensityProfile(
        name="medium",
        timeout=10.0,
        tool_timeout=300.0,
        workers=8,
        nuclei_rate_limit=30,
        nuclei_concurrency=25,
        nmap_timing="T3",
        nmap_top_ports=1000,
        description="Balanced default: top 1000 ports, 8 HTTP workers, 30 req/s Nuclei limit",
    ),
    Intensity.HIGH: IntensityProfile(
        name="high",
        timeout=15.0,
        tool_timeout=600.0,
        workers=16,
        nuclei_rate_limit=100,
        nuclei_concurrency=50,
        nmap_timing="T4",
        nmap_top_ports=None,
        description="Thorough: all 65535 TCP ports, 16 HTTP workers, 100 req/s Nuclei limit",
    ),
}


def profile_for(intensity: Intensity | str) -> IntensityProfile:
    """Return the intensity profile, raising ConfigError for unknown values."""

    try:
        key = intensity if isinstance(intensity, Intensity) else Intensity(str(intensity).lower())
    except ValueError as exc:
        raise ConfigError(f"Unknown intensity: {intensity!r}. Choose low, medium or high.") from exc
    return PROFILES[key]


def default_wordlist(name: str) -> Path:
    """Resolve a bundled wordlist both from a checkout and an installed wheel."""

    try:
        import wordlists as wordlists_package

        package_candidate = Path(wordlists_package.__file__).resolve().parent / name
        if package_candidate.is_file():
            return package_candidate
    except (ImportError, AttributeError, TypeError):
        pass
    return Path(__file__).resolve().parent.parent / "wordlists" / name


def parse_modules(value: str | Iterable[str] | None) -> tuple[str, ...]:
    """Parse ``"recon,headers"`` / ``"all"`` into canonical module order."""

    if value is None:
        return ALL_MODULES
    if isinstance(value, str):
        tokens = [token.strip().lower() for token in value.replace(" ", ",").split(",") if token.strip()]
    else:
        tokens = [str(token).strip().lower() for token in value if str(token).strip()]
    if not tokens:
        raise ConfigError("No modules selected. Use 'all' or a comma-separated module list.")
    unique = tuple(dict.fromkeys(tokens))
    if "all" in unique:
        if len(unique) > 1:
            raise ConfigError("Use either 'all' or an explicit module list, not both.")
        return ALL_MODULES
    unknown = sorted(set(unique) - set(ALL_MODULES))
    if unknown:
        raise ConfigError(
            f"Unknown module(s): {', '.join(unknown)}. Available: {', '.join(ALL_MODULES)}."
        )
    return tuple(module for module in ALL_MODULES if module in unique)


def parse_formats(value: str | Iterable[str]) -> tuple[str, ...]:
    """Parse report formats, supporting 'all' and comma-separated values."""

    if isinstance(value, str):
        tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
    else:
        tokens = [str(token).strip().lower() for token in value if str(token).strip()]
    if not tokens:
        raise ConfigError("At least one report format is required (json, txt, html).")
    unique = tuple(dict.fromkeys(tokens))
    if "all" in unique:
        if len(unique) > 1:
            raise ConfigError("Use either 'all' or an explicit format list, not both.")
        return ALL_FORMATS
    unknown = sorted(set(unique) - set(ALL_FORMATS))
    if unknown:
        raise ConfigError(
            f"Unknown report format(s): {', '.join(unknown)}. Available: {', '.join(ALL_FORMATS)}."
        )
    return tuple(fmt for fmt in ALL_FORMATS if fmt in unique)


def parse_tags(value: str | Iterable[str] | None) -> tuple[str, ...]:
    """Parse optional Nuclei tags into a validated, de-duplicated tuple."""

    if value is None:
        return ()
    if isinstance(value, str):
        tokens = [token.strip().lower() for token in re.split(r"[,\s]+", value) if token.strip()]
    else:
        tokens = [str(token).strip().lower() for token in value if str(token).strip()]
    invalid = [token for token in tokens if not _TAG_RE.match(token)]
    if invalid:
        raise ConfigError(f"Invalid Nuclei tag(s): {', '.join(invalid)}.")
    return tuple(dict.fromkeys(tokens))


@dataclass(slots=True)
class ScanConfig:
    """Resolved, validated configuration for a single NIGHTFALL run."""

    target: str
    scope_path: Path
    intensity: Intensity = Intensity.MEDIUM
    timeout: float = 10.0
    tool_timeout: float = 300.0
    workers: int = 8
    modules: tuple[str, ...] = ALL_MODULES
    formats: tuple[str, ...] = ALL_FORMATS
    ports: str | None = None
    dir_wordlist: Path | None = None
    subdomain_wordlist: Path | None = None
    output_dir: Path = Path("results")
    nuclei_tags: tuple[str, ...] = ()
    nuclei_templates: Path | None = None
    nuclei_rate_limit: int = 30
    nuclei_concurrency: int = 25
    enable_nikto: bool = False
    enable_wpscan: bool = False
    wpscan_token: str | None = field(default=None, repr=False)
    verify_tls: bool = True
    user_agent: str = DEFAULT_USER_AGENT
    max_redirects: int = 5
    max_body_bytes: int = 2_000_000
    quiet: bool = False

    def validate(self) -> None:
        """Validate all values, raising ConfigError on the first problem."""

        if not isinstance(self.target, str) or not self.target.strip():
            raise ConfigError("Target must be a non-empty string.")
        profile = profile_for(self.intensity)

        if not isinstance(self.timeout, (int, float)) or isinstance(self.timeout, bool):
            raise ConfigError("timeout must be a number.")
        if not math.isfinite(self.timeout) or not 0.1 <= float(self.timeout) <= 600:
            raise ConfigError("timeout must be between 0.1 and 600 seconds.")
        if not isinstance(self.tool_timeout, (int, float)) or isinstance(self.tool_timeout, bool):
            raise ConfigError("tool_timeout must be a number.")
        if not math.isfinite(self.tool_timeout) or not 5 <= float(self.tool_timeout) <= 7200:
            raise ConfigError("tool_timeout must be between 5 and 7200 seconds.")
        if not isinstance(self.workers, int) or isinstance(self.workers, bool) or not 1 <= self.workers <= 64:
            raise ConfigError("workers must be an integer between 1 and 64.")
        if (
            not isinstance(self.nuclei_rate_limit, int)
            or isinstance(self.nuclei_rate_limit, bool)
            or not 1 <= self.nuclei_rate_limit <= 1000
        ):
            raise ConfigError("nuclei_rate_limit must be an integer between 1 and 1000.")
        if (
            not isinstance(self.nuclei_concurrency, int)
            or isinstance(self.nuclei_concurrency, bool)
            or not 1 <= self.nuclei_concurrency <= 200
        ):
            raise ConfigError("nuclei_concurrency must be an integer between 1 and 200.")
        if not self.modules:
            raise ConfigError("At least one module must be selected.")
        unknown_modules = sorted(set(self.modules) - set(ALL_MODULES))
        if unknown_modules:
            raise ConfigError(f"Unknown module(s): {', '.join(unknown_modules)}.")
        if not self.formats:
            raise ConfigError("At least one report format must be selected.")
        unknown_formats = sorted(set(self.formats) - set(ALL_FORMATS))
        if unknown_formats:
            raise ConfigError(f"Unknown report format(s): {', '.join(unknown_formats)}.")
        if self.ports is not None:
            try:
                parse_port_spec(self.ports)
            except ValueError as exc:
                raise ConfigError(f"Invalid --ports value: {exc}") from exc
        if self.nuclei_tags:
            invalid = [tag for tag in self.nuclei_tags if not _TAG_RE.match(tag)]
            if invalid:
                raise ConfigError(f"Invalid Nuclei tag(s): {', '.join(invalid)}.")

        for label, path_value in (
            ("dir_wordlist", self.dir_wordlist),
            ("subdomain_wordlist", self.subdomain_wordlist),
        ):
            if path_value is not None:
                path = Path(path_value).expanduser()
                if not path.is_file():
                    raise ConfigError(f"{label} file not found: {path}")
        if self.nuclei_templates is not None and not Path(self.nuclei_templates).expanduser().exists():
            raise ConfigError(f"nuclei_templates path not found: {self.nuclei_templates}")

        if not isinstance(self.user_agent, str) or not self.user_agent.strip():
            raise ConfigError("user_agent must be a non-empty string.")
        if (
            not isinstance(self.max_redirects, int)
            or isinstance(self.max_redirects, bool)
            or not 0 <= self.max_redirects <= 20
        ):
            raise ConfigError("max_redirects must be between 0 and 20.")
        if (
            not isinstance(self.max_body_bytes, int)
            or isinstance(self.max_body_bytes, bool)
            or self.max_body_bytes < 1024
        ):
            raise ConfigError("max_body_bytes must be at least 1024.")
        if self.output_dir is None:
            raise ConfigError("output_dir must be set.")
        # Normalize accidental string intensity values supplied through the API.
        self.intensity = Intensity(profile.name)
