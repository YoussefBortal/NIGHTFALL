"""DNS record enumeration and email/DNS hygiene findings."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from core.exceptions import ConfigError
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from utils.helpers import truncate_text, utcnow

try:  # Keep the CLI usable for non-DNS modules if dnspython is absent.
    import dns.exception
    import dns.resolver

    _DNS_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without the dependency
    dns = None  # type: ignore[assignment]
    _DNS_AVAILABLE = False


@dataclass(frozen=True, slots=True)
class _QuerySpec:
    key: str
    qname_template: str
    rdtype: str
    description: str


_QUERY_SPECS: tuple[_QuerySpec, ...] = (
    _QuerySpec("a", "{host}", "A", "IPv4 address"),
    _QuerySpec("aaaa", "{host}", "AAAA", "IPv6 address"),
    _QuerySpec("cname", "{host}", "CNAME", "canonical name"),
    _QuerySpec("mx", "{host}", "MX", "mail exchanger"),
    _QuerySpec("ns", "{host}", "NS", "name server"),
    _QuerySpec("txt", "{host}", "TXT", "text record"),
    _QuerySpec("soa", "{host}", "SOA", "start of authority"),
    _QuerySpec("caa", "{host}", "CAA", "certification authority authorization"),
    _QuerySpec("ds", "{host}", "DS", "DNSSEC delegation signer"),
    _QuerySpec("dmarc", "_dmarc.{host}", "TXT", "DMARC policy"),
)


def _format_rdata(rdata: object, rdtype: str) -> str:
    if rdtype == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings is not None:
            try:
                return b"".join(strings).decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - defensive
                pass
        return str(getattr(rdata, "to_text", lambda: rdata)()).strip('"')
    if rdtype == "MX":
        return f"{getattr(rdata, 'preference', '')} {str(getattr(rdata, 'exchange', '')).rstrip('.')}".strip()
    if rdtype in {"NS", "CNAME", "PTR"}:
        return str(rdata).rstrip(".")
    if rdtype == "SOA":
        mname = str(getattr(rdata, "mname", "")).rstrip(".")
        rname = str(getattr(rdata, "rname", "")).rstrip(".")
        serial = getattr(rdata, "serial", "")
        return f"{mname} {rname} serial={serial}".strip()
    if hasattr(rdata, "to_text"):
        return str(rdata.to_text())
    return str(rdata)


def query_record(qname: str, rdtype: str, *, timeout: float = 10.0) -> tuple[list[str], str | None]:
    """Resolve one DNS record set.

    Returns ``(values, error)`` where ``error`` is None for successful or
    negative-but-valid answers (NXDOMAIN / no answer) and a short description
    for timeouts or resolver failures.
    """

    if not _DNS_AVAILABLE:
        raise ConfigError("dnspython is required for DNS enumeration (pip install dnspython).")
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = max(0.5, float(timeout))
    resolver.lifetime = max(1.0, float(timeout))
    try:
        answer = resolver.resolve(qname, rdtype, raise_on_no_answer=False, lifetime=resolver.lifetime)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except dns.resolver.NoNameservers:
        return [], "no nameservers available"
    except dns.exception.Timeout:
        return [], "timeout"
    except dns.exception.DNSException as exc:
        return [], f"{type(exc).__name__}: {exc}"
    if answer.rrset is None:
        return [], None
    values: list[str] = []
    for rdata in answer:
        rendered = _format_rdata(rdata, rdtype)
        if rendered not in values:
            values.append(rendered)
    return values, None


def _system_nameservers() -> list[str]:
    if not _DNS_AVAILABLE:
        return []
    try:
        resolver = dns.resolver.Resolver(configure=True)
        return [str(server) for server in resolver.nameservers]
    except Exception:  # pragma: no cover - depends on host configuration
        return []


def _parse_dmarc_policy(records: list[str]) -> str:
    for record in records:
        lowered = record.lower()
        if lowered.startswith("v=dmarc1"):
            for part in record.split(";"):
                key, _, value = part.strip().partition("=")
                if key.strip().lower() == "p":
                    return value.strip().lower()
    return ""


class DnsModule(BaseModule):
    """Enumerate common DNS records for the target domain."""

    name = "dns"
    description = "DNS record enumeration (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DS, DMARC)"

    def run(self, ctx: ScanContext) -> ModuleResult:
        result = ModuleResult(module=self.name, started_at=utcnow())
        if ctx.target.is_ip:
            result.status = "skipped"
            result.reason = "DNS enumeration requires a domain name; the target is an IP address."
            result.summary = "Skipped: target is an IP address"
            return result
        if not _DNS_AVAILABLE:
            raise ConfigError(
                "The 'dnspython' package is required for DNS enumeration. Install it with: pip install dnspython"
            )

        host = ctx.target.host
        logger = ctx.module_logger(self.name)
        records: dict[str, list[str]] = {spec.key: [] for spec in _QUERY_SPECS}
        errors: dict[str, str] = {}

        with ThreadPoolExecutor(max_workers=min(6, len(_QUERY_SPECS))) as executor:
            futures = {
                executor.submit(
                    query_record,
                    spec.qname_template.format(host=host),
                    spec.rdtype,
                    timeout=ctx.config.timeout,
                ): spec
                for spec in _QUERY_SPECS
            }
            for future in as_completed(futures):
                spec = futures[future]
                try:
                    values, error = future.result()
                except Exception as exc:  # defensive: a single query must not kill the module
                    values, error = [], f"{type(exc).__name__}: {exc}"
                records[spec.key] = values
                if error:
                    errors[spec.key] = error
                if values:
                    logger.debug("DNS %s %s -> %s", spec.qname_template.format(host=host), spec.rdtype, values)
                elif error:
                    logger.debug("DNS %s %s failed: %s", spec.qname_template.format(host=host), spec.rdtype, error)

        total_records = sum(len(values) for values in records.values())
        if total_records == 0 and len(errors) == len(_QUERY_SPECS):
            detail = "; ".join(f"{key}: {value}" for key, value in sorted(errors.items()))
            result.status = "error"
            result.error = f"All DNS queries failed ({truncate_text(detail, 500)})."
            result.summary = "DNS enumeration failed"
            result.data = {"domain": host, "records": records, "errors": errors}
            return result

        emails_detected = bool(records["mx"] or records["txt"] or records["dmarc"])
        txt_records = records["txt"]
        spf_records = [record for record in txt_records if record.lower().startswith("v=spf1")]

        if total_records == 0:
            result.add_finding(
                title="No DNS records returned for target",
                severity="low",
                description=(
                    f"Resolver queries for {host} returned no A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, "
                    "DS or DMARC records. The name may not exist publicly or may be internal-only."
                ),
                recommendation="Confirm that the target hostname is correct and publicly resolvable.",
                target=host,
                metadata={"errors": errors},
            )

        if total_records > 0 and not spf_records:
            result.add_finding(
                title="No SPF record found",
                severity="low",
                description=(
                    "No SPF (Sender Policy Framework) TXT record was found. Without SPF, receivers "
                    "have no explicit list of hosts authorized to send mail for this domain, which "
                    "makes sender spoofing easier."
                ),
                recommendation="Publish a single SPF TXT record (v=spf1 ...) listing only authorized senders and ending in -all or ~all.",
                target=host,
                evidence="TXT records: " + ("; ".join(txt_records[:5]) if txt_records else "(none)"),
                metadata={"has_mx": bool(records["mx"])},
            )
        elif len(spf_records) > 1:
            result.add_finding(
                title="Multiple SPF records found",
                severity="medium",
                description=(
                    f"{len(spf_records)} SPF TXT records were found. RFC 7208 permits only one SPF "
                    "record per domain; multiple records cause a permanent SPF error."
                ),
                recommendation="Merge the SPF mechanisms into a single v=spf1 TXT record.",
                target=host,
                evidence="\n".join(spf_records[:5]),
                metadata={"spf_count": len(spf_records)},
            )

        dmarc_records = records["dmarc"]
        dmarc_policy = _parse_dmarc_policy(dmarc_records)
        if total_records > 0 and not dmarc_records:
            result.add_finding(
                title="No DMARC record found",
                severity="low",
                description=(
                    "No DMARC TXT record was found at _dmarc." + host + ". DMARC tells receiving mail "
                    "servers how to handle mail that fails SPF/DKIM alignment and provides reporting."
                ),
                recommendation=f"Publish a DMARC record at _dmarc.{host}, starting with monitoring (p=none) and moving to p=quarantine or p=reject.",
                target=f"_dmarc.{host}",
                evidence="No TXT record returned",
                metadata={},
            )
        elif dmarc_records and dmarc_policy not in {"quarantine", "reject"}:
            result.add_finding(
                title="DMARC policy does not enforce rejection",
                severity="low" if dmarc_policy == "none" else "info",
                description=(
                    f"DMARC is published with policy '{dmarc_policy or 'missing'}'. "
                    "A policy of none only monitors; quarantine or reject actively protects the domain."
                ),
                recommendation="After validating mail flows, move the DMARC policy to p=quarantine or p=reject.",
                target=f"_dmarc.{host}",
                evidence="\n".join(dmarc_records[:3]),
                metadata={"policy": dmarc_policy or None, "has_mx": bool(records["mx"])},
            )

        if total_records > 0 and not records["caa"]:
            result.add_finding(
                title="No CAA record found",
                severity="info",
                description=(
                    "No Certification Authority Authorization (CAA) record was found. CAA lets a "
                    "domain owner restrict which certificate authorities may issue certificates."
                ),
                recommendation="Publish CAA records for the certificate authorities you actually use.",
                target=host,
                metadata={},
            )
        if total_records > 0 and not records["ds"]:
            result.add_finding(
                title="No DS record found (DNSSEC not delegated)",
                severity="info",
                description="No DS record was returned, so DNSSEC is not delegated for this domain from its parent zone.",
                recommendation="Consider signing the zone and publishing DS records if DNSSEC is part of your security baseline.",
                target=host,
                metadata={},
            )

        result.data = {
            "domain": host,
            "records": records,
            "errors": errors,
            "resolver_nameservers": _system_nameservers(),
            "spf_records": spf_records,
            "dmarc_policy": dmarc_policy or None,
            "emails_detected": emails_detected,
        }

        populated = [f"{spec.key.upper()}={len(records[spec.key])}" for spec in _QUERY_SPECS if records[spec.key]]
        summary = "Records: " + (", ".join(populated) if populated else "none")
        if errors:
            summary += f" | query errors: {len(errors)}"
        summary += f" | findings: {len(result.findings)}"
        result.summary = summary
        return result
