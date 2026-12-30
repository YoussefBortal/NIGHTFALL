"""Module protocol and shared execution context."""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console

from core.config import ScanConfig
from core.exceptions import NightfallError
from core.http import HttpResponse, ScopedHttpClient, discover_base_url, normalize_base_url
from core.models import ModuleResult
from core.scope import Scope
from core.validator import Target


class BaseModule(ABC):
    """Contract implemented by every assessment module."""

    name: str = "base"
    description: str = ""
    external_tools: tuple[str, ...] = ()

    def preflight(self, ctx: "ScanContext") -> str | None:
        """Optional early check. Return a skip reason or None to continue."""

        return None

    @abstractmethod
    def run(self, ctx: "ScanContext") -> ModuleResult:
        """Execute the module and return a serializable result."""


@dataclass(slots=True)
class ScanContext:
    """Everything a module needs for one scan session."""

    config: ScanConfig
    target: Target
    scope: Scope
    http: ScopedHttpClient
    logger: logging.Logger
    console: Console
    session_dir: Path
    _base_response: HttpResponse | None = None
    _base_error: Exception | None = None
    _base_lock: threading.Lock = field(default_factory=threading.Lock)

    def ensure_base_url(self) -> HttpResponse:
        """Discover and cache the reachable in-scope base URL response."""

        if self._base_response is not None:
            return self._base_response
        if self._base_error is not None:
            raise self._base_error
        with self._base_lock:
            if self._base_response is not None:
                return self._base_response
            if self._base_error is not None:
                raise self._base_error
            try:
                self._base_response = discover_base_url(
                    self.http, self.target, self.scope, self.logger
                )
            except NightfallError as exc:  # cache failures for later HTTP modules
                self._base_error = exc
                raise
        return self._base_response

    @property
    def base_url(self) -> str:
        """Normalized origin + path of the discovered base URL."""

        return normalize_base_url(self.ensure_base_url().url)

    def join_url(self, path: str = "") -> str:
        """Join a path below the discovered base URL."""

        base = self.base_url.rstrip("/")
        clean = path.lstrip("/")
        if not clean:
            return base + "/"
        return f"{base}/{clean}"

    def module_logger(self, name: str) -> logging.Logger:
        return self.logger.getChild(name)

    @property
    def workers(self) -> int:
        return int(self.config.workers)
