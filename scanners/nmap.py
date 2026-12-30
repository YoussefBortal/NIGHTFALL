"""Nmap integration: command construction, execution and XML parsing."""

from __future__ import annotations

import shutil
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from typing import Any

from core.exceptions import ScannerError
from scanners.base import CommandResult, run_command
from utils.helpers import truncate_text


@dataclass(slots=True)
class NmapPort:
    """One TCP port entry from Nmap XML."""

    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    reason: str = ""
    cpe: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class NmapScanResult:
    """Structured result of an Nmap run."""

    host: str
    state: str
    addresses: list[dict[str, str]]
    hostnames: list[str]
    ports: list[NmapPort]
    command: list[str]
    returncode: int
    duration_seconds: float
    warning: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "state": self.state,
            "addresses": self.addresses,
            "hostnames": self.hostnames,
            "ports": [port.to_dict() for port in self.ports],
            "command": self.command,
            "returncode": self.returncode,
            "duration_seconds": round(self.duration_seconds, 3),
            "warning": self.warning or None,
        }


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Parse Nmap ``-oX`` output into plain Python data.

    Returns a dict with ``state``, ``addresses``, ``hostnames`` and ``ports``.
    Raises ScannerError for malformed or empty XML.
    """

    if not xml_text or not xml_text.strip():
        raise ScannerError("Nmap produced no XML output.")
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        raise ScannerError(f"Nmap produced invalid XML output: {exc}") from exc

    hosts = root.findall("host")
    if not hosts:
        raise ScannerError("Nmap XML contained no host records.")

    selected = hosts[0]
    for host_element in hosts:
        status = host_element.find("status")
        if status is not None and status.get("state") == "up":
            selected = host_element
            break

    status = selected.find("status")
    state = status.get("state", "unknown") if status is not None else "unknown"

    addresses: list[dict[str, str]] = []
    for address in selected.findall("address"):
        entry = {"addr": address.get("addr", ""), "type": address.get("addrtype", "")}
        if address.get("vendor"):
            entry["vendor"] = address.get("vendor", "")
        addresses.append(entry)

    hostnames: list[str] = []
    hostnames_element = selected.find("hostnames")
    if hostnames_element is not None:
        for hostname in hostnames_element.findall("hostname"):
            name = hostname.get("name")
            if name and name not in hostnames:
                hostnames.append(name)

    ports: list[NmapPort] = []
    ports_element = selected.find("ports")
    if ports_element is not None:
        for port_element in ports_element.findall("port"):
            try:
                port_number = int(port_element.get("portid", "0"))
            except ValueError:
                continue
            protocol = port_element.get("protocol", "tcp")
            state_element = port_element.find("state")
            service_element = port_element.find("service")
            service = service_element.get("name", "") if service_element is not None else ""
            if service_element is not None:
                cpes = [
                    cpe.text.strip()
                    for cpe in service_element.findall("cpe")
                    if cpe.text and cpe.text.strip()
                ]
                ports.append(
                    NmapPort(
                        port=port_number,
                        protocol=protocol,
                        state=state_element.get("state", "unknown") if state_element is not None else "unknown",
                        service=service,
                        product=service_element.get("product", ""),
                        version=service_element.get("version", ""),
                        extrainfo=service_element.get("extrainfo", ""),
                        reason=state_element.get("reason", "") if state_element is not None else "",
                        cpe=cpes,
                    )
                )
            else:
                ports.append(
                    NmapPort(
                        port=port_number,
                        protocol=protocol,
                        state=state_element.get("state", "unknown") if state_element is not None else "unknown",
                        reason=state_element.get("reason", "") if state_element is not None else "",
                    )
                )

    return {
        "state": state,
        "addresses": addresses,
        "hostnames": hostnames,
        "ports": ports,
    }


class NmapScanner:
    """Thin, testable wrapper around the ``nmap`` binary."""

    name = "nmap"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("nmap") is not None

    def build_command(
        self,
        host: str,
        *,
        port_args: list[str],
        timing: str = "T3",
        tool_timeout: float = 300.0,
        service_detection: bool = True,
        ipv6: bool = False,
    ) -> list[str]:
        """Build the Nmap argument vector (without executing it)."""

        if timing not in {"T0", "T1", "T2", "T3", "T4", "T5"}:
            raise ScannerError(f"Invalid Nmap timing template: {timing!r}")
        command = ["nmap", "-Pn", "-sT", "--reason"]
        if ipv6:
            command.append("-6")
        if service_detection:
            command.extend(["-sV", "--version-light"])
        command.append(f"-{timing}")
        command.extend(["--host-timeout", f"{max(5, int(tool_timeout))}s"])
        command.extend(port_args)
        command.extend(["-oX", "-", host])
        return command

    def scan(
        self,
        host: str,
        *,
        port_args: list[str],
        timing: str = "T3",
        tool_timeout: float = 300.0,
        service_detection: bool = True,
        ipv6: bool = False,
    ) -> NmapScanResult:
        """Run Nmap and return parsed results.

        Raises:
            ToolNotFoundError: if ``nmap`` is not installed.
            ScannerError: on timeout, execution failure or invalid output.
        """

        command = self.build_command(
            host,
            port_args=port_args,
            timing=timing,
            tool_timeout=tool_timeout,
            service_detection=service_detection,
            ipv6=ipv6,
        )
        completed: CommandResult = run_command(
            command,
            timeout=float(tool_timeout) + 15.0,
        )
        warning = ""
        parsed: dict[str, Any] | None = None
        try:
            parsed = parse_nmap_xml(completed.stdout)
        except ScannerError:
            if completed.returncode == 0:
                raise
        if parsed is None:
            stderr = truncate_text(completed.stderr.strip(), 600)
            raise ScannerError(
                f"Nmap failed with exit code {completed.returncode}"
                + (f": {stderr}" if stderr else " and produced no XML output.")
            )
        if completed.returncode != 0:
            warning = truncate_text(completed.stderr.strip() or f"exit code {completed.returncode}", 400)
        return NmapScanResult(
            host=host,
            state=parsed["state"],
            addresses=parsed["addresses"],
            hostnames=parsed["hostnames"],
            ports=parsed["ports"],
            command=completed.command,
            returncode=completed.returncode,
            duration_seconds=completed.duration_seconds,
            warning=warning,
        )
