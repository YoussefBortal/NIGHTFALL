"""Assessment modules and their canonical registry."""

from __future__ import annotations

from core.module import BaseModule
from modules.directories import DirectoryModule
from modules.dns import DnsModule
from modules.headers import HeadersModule
from modules.ports import PortsModule
from modules.recon import ReconModule
from modules.subdomains import SubdomainModule
from modules.technologies import TechnologiesModule
from modules.vulnerabilities import VulnerabilityModule

MODULE_CLASSES: tuple[type[BaseModule], ...] = (
    ReconModule,
    DnsModule,
    SubdomainModule,
    PortsModule,
    TechnologiesModule,
    HeadersModule,
    DirectoryModule,
    VulnerabilityModule,
)


def default_modules() -> list[BaseModule]:
    """Instantiate all modules in canonical execution order."""

    return [module_class() for module_class in MODULE_CLASSES]


__all__ = [
    "DirectoryModule",
    "DnsModule",
    "HeadersModule",
    "MODULE_CLASSES",
    "PortsModule",
    "ReconModule",
    "SubdomainModule",
    "TechnologiesModule",
    "VulnerabilityModule",
    "default_modules",
]
