"""Port scanning module backed by Nmap, constrained by scope port ranges."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from core.config import Intensity, profile_for
from core.exceptions import ConfigError, ToolNotFoundError
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from core.scope import Scope
from scanners.nmap import NmapPort, NmapScanner
from utils.helpers import (
    complement_ranges,
    intersect_ranges,
    parse_port_spec,
    ranges_count,
    ranges_to_spec,
    utcnow,
)

_SENSITIVE_SERVICES = {
    "ftp",
    "ssh",
    "telnet",
    "microsoft-ds",
    "netbios-ssn",
    "ms-wbt-server",
    "vnc",
    "redis",
    "mongodb",
    "elasticsearch",
    "memcached",
    "mysql",
    "postgresql",
    "ms-sql-s",
    "oracle-tns",
    "rlogin",
    "rexec",
}


@dataclass(slots=True)
class PortPlan:
    """Nmap port-selection arguments plus a human-readable explanation."""

    args: list[str]
    description: str
    authorized_ports: str
    reason: str = ""

    @property
    def is_empty(self) -> bool:
        return not self.args

    def to_dict(self) -> dict[str, object]:
        return {
            "args": list(self.args),
            "description": self.description,
            "authorized_ports": self.authorized_ports,
            "reason": self.reason or None,
        }


def build_port_plan(
    scope: Scope,
    *,
    intensity: Intensity | str,
    explicit_ports: str | None = None,
) -> PortPlan:
    """Choose Nmap port arguments that never exceed the authorized port scope.

    * Explicit ports are intersected with authorized ranges.
    * Without scope restrictions, intensity selects top-100/top-1000/all ports.
    * With scope restrictions, Nmap's ``--top-ports`` is paired with
      ``--exclude-ports`` covering the complement of the authorized ranges.
    """

    profile = profile_for(intensity)
    top_n = profile.nmap_top_ports
    allowed = list(scope.allowed_ports) if scope.allowed_ports is not None else None
    scope_spec = scope.ports_spec()

    if explicit_ports:
        try:
            requested = parse_port_spec(explicit_ports)
        except ValueError as exc:
            raise ConfigError(f"Invalid --ports value: {exc}") from exc
        if allowed is not None:
            selected = intersect_ranges(requested, allowed)
            if not selected:
                return PortPlan(
                    args=[],
                    description="No requested ports are within the authorized scope port ranges",
                    authorized_ports=scope_spec,
                    reason=(
                        "None of the ports requested with --ports fall inside the authorized port "
                        f"ranges ({scope_spec}); port scan not performed."
                    ),
                )
            return PortPlan(
                args=["-p", ranges_to_spec(selected)],
                description=f"custom ports {ranges_to_spec(selected)} (intersected with scope)",
                authorized_ports=scope_spec,
            )
        return PortPlan(
            args=["-p", ranges_to_spec(requested)],
            description=f"custom ports {ranges_to_spec(requested)}",
            authorized_ports=scope_spec,
        )

    if allowed is None:
        if top_n is None:
            return PortPlan(
                args=["-p", "1-65535"],
                description=f"all 65535 TCP ports ({profile.name} intensity)",
                authorized_ports=scope_spec,
            )
        return PortPlan(
            args=["--top-ports", str(top_n)],
            description=f"top {top_n} TCP ports ({profile.name} intensity)",
            authorized_ports=scope_spec,
        )

    allowed_count = ranges_count(allowed)
    if top_n is None:
        return PortPlan(
            args=["-p", ranges_to_spec(allowed)],
            description=f"all {allowed_count} scope-authorized TCP port(s)",
            authorized_ports=scope_spec,
        )
    if allowed_count <= top_n:
        return PortPlan(
            args=["-p", ranges_to_spec(allowed)],
            description=(
                f"all {allowed_count} scope-authorized TCP port(s) "
                f"(within the {profile.name}-intensity top-{top_n} budget)"
            ),
            authorized_ports=scope_spec,
        )
    excluded = complement_ranges(allowed)
    args = ["--top-ports", str(top_n)]
    if excluded:
        args.extend(["--exclude-ports", ranges_to_spec(excluded)])
    return PortPlan(
        args=args,
        description=(
            f"top {top_n} TCP ports excluding ports outside the authorized scope "
            f"({scope_spec})"
        ),
        authorized_ports=scope_spec,
    )


class PortsModule(BaseModule):
    """TCP port and service discovery using Nmap."""

    name = "ports"
    description = "TCP port and service detection through Nmap"
    external_tools = ("nmap",)

    def run(self, ctx: ScanContext) -> ModuleResult:
        result = ModuleResult(module=self.name, started_at=utcnow())
        profile = profile_for(ctx.config.intensity)
        plan = build_port_plan(
            ctx.scope,
            intensity=ctx.config.intensity,
            explicit_ports=ctx.config.ports,
        )
        if plan.is_empty:
            result.status = "skipped"
            result.reason = plan.reason
            result.summary = "Skipped: no requested ports are authorized"
            result.data = {"port_plan": plan.to_dict()}
            return result

        scanner = NmapScanner()
        try:
            scan = scanner.scan(
                ctx.target.host,
                port_args=plan.args,
                timing=profile.nmap_timing,
                tool_timeout=ctx.config.tool_timeout,
                service_detection=True,
                ipv6=":" in ctx.target.host,
            )
        except ToolNotFoundError as exc:
            result.status = "skipped"
            result.reason = str(exc)
            result.summary = "Skipped: nmap is not installed"
            result.data = {"port_plan": plan.to_dict()}
            return result

        open_ports = [port for port in scan.ports if port.state == "open"]
        filtered_ports = [port for port in scan.ports if port.state not in {"open", "closed"}]
        closed_count = sum(1 for port in scan.ports if port.state == "closed")

        for port in sorted(open_ports, key=lambda item: item.port):
            label = port.service or "unknown service"
            detail = " ".join(part for part in (port.product, port.version) if part).strip()
            risky = port.service.lower() in _SENSITIVE_SERVICES
            title = f"Open port {port.port}/{port.protocol} ({label})"
            if risky:
                title = f"Potentially sensitive service exposed: {title}"
            evidence_lines = [
                f"State: {port.state} ({port.reason})" if port.reason else f"State: {port.state}",
                f"Service: {port.service or 'unknown'}",
            ]
            if detail:
                evidence_lines.append(f"Product: {detail}")
            if port.extrainfo:
                evidence_lines.append(f"Extra info: {port.extrainfo}")
            if port.cpe:
                evidence_lines.append("CPE: " + ", ".join(port.cpe))
            description = (
                f"Nmap identified an open {port.protocol} port {port.port} on {ctx.target.host}"
                + (f" running {detail}." if detail else f" ({label}).")
            )
            if risky:
                description += (
                    " This service is commonly sensitive when exposed and warrants review of "
                    "authentication, encryption and network exposure."
                )
            result.add_finding(
                title=title,
                severity="medium" if risky else "info",
                description=description,
                recommendation=(
                    "Confirm the service is required and restrict access with firewall rules, "
                    "network segmentation, strong authentication and current patches."
                ),
                evidence="\n".join(evidence_lines),
                target=f"{ctx.target.host}:{port.port}",
                metadata=asdict(port),
            )

        result.data = {
            "host": ctx.target.host,
            "host_state": scan.state,
            "addresses": scan.addresses,
            "hostnames": scan.hostnames,
            "port_plan": plan.to_dict(),
            "command": scan.command,
            "returncode": scan.returncode,
            "warning": scan.warning or None,
            "open_port_count": len(open_ports),
            "closed_port_count": closed_count,
            "filtered_or_other_count": len(filtered_ports),
            "open_ports": [asdict(port) for port in open_ports],
            "filtered_or_other_ports": [asdict(port) for port in filtered_ports],
        }

        if open_ports:
            rendered = ", ".join(
                f"{port.port}/{port.service or 'unknown'}"
                for port in sorted(open_ports, key=lambda item: item.port)[:8]
            )
            if len(open_ports) > 8:
                rendered += f", +{len(open_ports) - 8} more"
            summary = f"Host {scan.state} | {len(open_ports)} open port(s): {rendered}"
            if closed_count:
                summary += f" | {closed_count} closed"
        else:
            summary = f"Host {scan.state} | no open ports found ({plan.description})"
            if closed_count:
                summary += f" | {closed_count} closed"
        if filtered_ports:
            summary += f" | {len(filtered_ports)} filtered/other"
        result.summary = summary
        return result
