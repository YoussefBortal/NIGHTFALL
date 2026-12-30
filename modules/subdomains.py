"""Subdomain enumeration via DNS wordlist brute-force and wildcard filtering."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from core.config import default_wordlist
from core.exceptions import ConfigError, ValidationError
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from core.validator import canonicalize_host
from utils.helpers import load_wordlist, random_label, truncate_text, utcnow

try:
    import dns.exception
    import dns.resolver

    _DNS_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without the dependency
    dns = None  # type: ignore[assignment]
    _DNS_AVAILABLE = False


def resolve_host_ips(host: str, *, timeout: float = 5.0) -> tuple[list[str], str | None]:
    """Resolve A and (when needed) AAAA records for a candidate host."""

    if not _DNS_AVAILABLE:
        raise ConfigError("dnspython is required for subdomain enumeration (pip install dnspython).")
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = max(0.5, float(timeout))
    resolver.lifetime = max(1.0, float(timeout))
    ips: list[str] = []
    errors: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, rdtype, raise_on_no_answer=False, lifetime=resolver.lifetime)
        except dns.resolver.NXDOMAIN:
            # The name itself does not exist; an AAAA query cannot succeed.
            break
        except dns.resolver.NoAnswer:
            # The name exists but has no record of this type; try the next type.
            continue
        except dns.resolver.NoNameservers:
            errors.append("no nameservers")
            break
        except dns.exception.Timeout:
            errors.append("timeout")
            break
        except dns.exception.DNSException as exc:
            errors.append(type(exc).__name__)
            break
        if answer.rrset is not None:
            for rdata in answer:
                value = str(rdata)
                if value not in ips:
                    ips.append(value)
        if rdtype == "A" and ips:
            # Hosts with IPv4 answers rarely need a second query for this module.
            break
    return ips, ("; ".join(errors) if errors and not ips else None)


class SubdomainModule(BaseModule):
    """DNS brute-force subdomain discovery under explicitly scoped wildcards."""

    name = "subdomains"
    description = "DNS wordlist brute-force with wildcard filtering"

    def _skipped(self, reason: str, summary: str) -> ModuleResult:
        return ModuleResult(
            module=self.name,
            status="skipped",
            summary=summary,
            reason=reason,
            started_at=utcnow(),
        )

    def run(self, ctx: ScanContext) -> ModuleResult:
        host = ctx.target.host
        if ctx.target.is_ip:
            return self._skipped(
                "Subdomain enumeration requires a domain name; the target is an IP address.",
                "Skipped: target is an IP address",
            )
        if not ctx.scope.can_enumerate_subdomains(host):
            return self._skipped(
                "Subdomain enumeration is not authorized by the scope. Add a wildcard target such as "
                f"'*.{host}' (or a broader wildcard covering it) and ensure the probe label is not excluded.",
                "Skipped: wildcard scope for subdomain enumeration not granted",
            )
        if not _DNS_AVAILABLE:
            raise ConfigError(
                "The 'dnspython' package is required for subdomain enumeration. Install it with: pip install dnspython"
            )

        result = ModuleResult(module=self.name, started_at=utcnow())
        logger = ctx.module_logger(self.name)
        wordlist_path = (
            Path(ctx.config.subdomain_wordlist).expanduser()
            if ctx.config.subdomain_wordlist
            else default_wordlist("subdomains.txt")
        )
        if not wordlist_path.is_file():
            raise ConfigError(f"Subdomain wordlist not found: {wordlist_path}")
        raw_labels = load_wordlist(wordlist_path)
        if not raw_labels:
            raise ConfigError(f"Subdomain wordlist is empty: {wordlist_path}")

        labels: list[str] = []
        seen_labels: set[str] = set()
        invalid_entries = 0
        for raw_label in raw_labels:
            label = raw_label.strip().lower().rstrip(".")
            if not label or label.startswith("#") or "*" in label or "://" in label or "/" in label:
                invalid_entries += 1
                continue
            if label not in seen_labels:
                seen_labels.add(label)
                labels.append(label)

        # --- Wildcard DNS baseline (three random labels, never reported) ---
        wildcard_ips: set[str] = set()
        wildcard_errors: list[str] = []
        for _ in range(3):
            probe = f"{random_label('nightfall-wildcard')}.{host}"
            if not ctx.scope.is_host_allowed(probe):
                continue
            probe_ips, probe_error = resolve_host_ips(probe, timeout=ctx.config.timeout)
            wildcard_ips.update(probe_ips)
            if probe_error:
                wildcard_errors.append(probe_error)
        wildcard_detected = bool(wildcard_ips)

        # --- Validate/scope candidate labels before launching queries ---
        candidates: list[tuple[str, str]] = []
        scope_filtered = 0
        for label in labels:
            try:
                candidate = canonicalize_host(f"{label}.{host}")
            except ValidationError:
                invalid_entries += 1
                continue
            if not ctx.scope.is_host_allowed(candidate):
                scope_filtered += 1
                continue
            candidates.append((label, candidate))

        discovered: list[dict[str, object]] = []
        errors: list[str] = []
        wildcard_filtered = 0

        def worker(candidate: str) -> tuple[str, list[str], str | None]:
            ips, error = resolve_host_ips(candidate, timeout=ctx.config.timeout)
            return candidate, ips, error

        max_workers = max(1, min(ctx.workers * 2, 50))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_map = {
                executor.submit(worker, candidate): (label, candidate)
                for label, candidate in candidates
            }
            for future in as_completed(future_map):
                label, candidate = future_map[future]
                try:
                    _, ips, error = future.result()
                except Exception as exc:  # one bad lookup must not abort the batch
                    ips, error = [], f"{type(exc).__name__}: {exc}"
                if error:
                    errors.append(f"{candidate}: {error}")
                if not ips:
                    continue
                ip_set = set(ips)
                wildcard_overlap = bool(wildcard_ips) and ip_set.issubset(wildcard_ips)
                if wildcard_overlap:
                    wildcard_filtered += 1
                    logger.debug("Filtered wildcard match %s -> %s", candidate, ips)
                    continue
                discovered.append(
                    {
                        "label": label,
                        "subdomain": candidate,
                        "ips": sorted(ip_set),
                        "wildcard_overlap": bool(wildcard_ips) and bool(ip_set & wildcard_ips),
                    }
                )

        discovered.sort(key=lambda entry: str(entry["subdomain"]))
        for entry in discovered:
            subdomain = str(entry["subdomain"])
            ips = list(entry["ips"])
            result.add_finding(
                title=f"Subdomain discovered: {subdomain}",
                severity="info",
                description=(
                    f"The subdomain {subdomain} resolves to {', '.join(ips)}. "
                    "Subdomains expand the attack surface and should be inventoried and reviewed."
                ),
                recommendation="Confirm this asset is owned by the organization, included in the engagement scope, and patched/monitored.",
                evidence="Resolved addresses: " + ", ".join(ips),
                target=subdomain,
                metadata=entry,
            )
        if wildcard_detected:
            result.add_finding(
                title=f"Wildcard DNS detected for *.{host}",
                severity="info",
                description=(
                    f"Random probe labels resolved to {', '.join(sorted(wildcard_ips))}, indicating a "
                    "wildcard DNS record. Candidates resolving only to wildcard addresses were filtered "
                    "to avoid false positives."
                ),
                recommendation="Confirm the wildcard record is intentional; it can inflate asset inventories and enable subdomain takeover if pointed at unclaimed services.",
                evidence="Wildcard addresses: " + ", ".join(sorted(wildcard_ips)),
                target=host,
                metadata={"wildcard_ips": sorted(wildcard_ips)},
            )

        result.data = {
            "domain": host,
            "wordlist": str(wordlist_path),
            "wordlist_entries": len(raw_labels),
            "candidates": len(candidates),
            "resolved_subdomains": len(discovered),
            "subdomains": discovered,
            "wildcard_detected": wildcard_detected,
            "wildcard_ips": sorted(wildcard_ips),
            "wildcard_filtered": wildcard_filtered,
            "scope_filtered": scope_filtered,
            "invalid_entries": invalid_entries,
            "errors": errors[:25],
            "wildcard_probe_errors": wildcard_errors[:5],
        }
        summary_parts = [
            f"Found {len(discovered)} subdomain(s) from {len(candidates)} candidate(s)",
        ]
        if wildcard_detected:
            summary_parts.append(
                f"wildcard DNS {', '.join(sorted(wildcard_ips))} (filtered {wildcard_filtered})"
            )
        if scope_filtered:
            summary_parts.append(f"scope-filtered: {scope_filtered}")
        if errors:
            summary_parts.append(f"lookup errors: {len(errors)}")
        result.summary = " | ".join(summary_parts)
        return result
