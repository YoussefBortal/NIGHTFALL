"""Scope-enforcing HTTP client used by every built-in HTTP module.

Redirects are followed manually so that every hop is validated against the
authorization scope before a request is sent. Response bodies are bounded in
size to keep memory usage predictable.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests
from requests.structures import CaseInsensitiveDict

from core.exceptions import HttpError, ScopeViolation, ValidationError
from core.scope import Scope
from core.validator import Target, parse_http_url

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"


@dataclass(slots=True)
class HttpResponse:
    """Immutable-ish snapshot of a completed scoped HTTP exchange."""

    requested_url: str
    url: str
    status_code: int
    reason: str
    headers: CaseInsensitiveDict
    text: str
    content: bytes
    history: list[tuple[int, str]] = field(default_factory=list)
    set_cookies: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    truncated: bool = False

    def header(self, name: str, default: str = "") -> str:
        """Case-insensitive header lookup."""

        value = self.headers.get(name)
        return default if value is None else str(value)

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    @property
    def is_redirect(self) -> bool:
        return self.status_code in _REDIRECT_STATUSES

    @property
    def content_length(self) -> int:
        return len(self.content)


def _decode_body(content: bytes, encoding: str | None) -> str:
    if encoding:
        try:
            return content.decode(encoding, errors="replace")
        except LookupError:
            pass
    return content.decode("utf-8", errors="replace")


def _extract_set_cookies(response: requests.Response) -> list[str]:
    raw_headers = getattr(response.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        try:
            return list(raw_headers.getlist("Set-Cookie"))
        except Exception:  # pragma: no cover - depends on urllib3 version
            pass
    single = response.headers.get("Set-Cookie")
    return [single] if single else []


def normalize_base_url(url: str) -> str:
    """Return an origin + path URL without query string or fragment."""

    parsed = parse_http_url(url)
    return f"{parsed.origin}{parsed.path}"


class ScopedHttpClient:
    """Thread-safe HTTP client that validates every request and redirect."""

    def __init__(
        self,
        scope: Scope,
        *,
        timeout: float = 10.0,
        verify: bool = True,
        user_agent: str = "Nightfall/1.0",
        max_redirects: int = 5,
        max_body_bytes: int = 2_000_000,
        logger: logging.Logger | None = None,
    ) -> None:
        self.scope = scope
        self.timeout = float(timeout)
        self.verify = bool(verify)
        self.max_redirects = int(max_redirects)
        self.max_body_bytes = int(max_body_bytes)
        self.logger = logger or logging.getLogger("nightfall.http")
        self.user_agent = user_agent
        self._local = threading.local()
        self._sessions: list[requests.Session] = []
        self._sessions_lock = threading.Lock()

    def _session(self) -> requests.Session:
        session: requests.Session | None = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update(
                {
                    "User-Agent": self.user_agent,
                    "Accept": _DEFAULT_ACCEPT,
                    "Accept-Language": "en-US,en;q=0.9",
                    "Connection": "keep-alive",
                }
            )
            self._local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    @property
    def user_agent(self) -> str:
        return getattr(self, "_user_agent", "Nightfall/1.0")

    @user_agent.setter
    def user_agent(self, value: str) -> None:
        self._user_agent = value

    def close(self) -> None:
        """Close all thread-local sessions created by this client."""

        with self._sessions_lock:
            sessions = list(self._sessions)
            self._sessions.clear()
        for session in sessions:
            try:
                session.close()
            except Exception:  # pragma: no cover - defensive cleanup
                pass

    def get(self, url: str, **kwargs: object) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def head(self, url: str, **kwargs: object) -> HttpResponse:
        return self.request("HEAD", url, **kwargs)

    def request(
        self,
        method: str,
        url: str,
        *,
        allow_redirects: bool = True,
        **kwargs: object,
    ) -> HttpResponse:
        """Perform an HTTP request, enforcing scope on every redirect hop.

        Raises:
            ScopeViolation: if the URL or any redirect target is out of scope.
            HttpError: on transport failure or excessive redirects.
        """

        method = method.upper()
        parsed = self.scope.ensure_url_allowed(url)
        current_url = parsed.without_fragment
        requested_url = current_url
        history: list[tuple[int, str]] = []
        request_kwargs = dict(kwargs)

        for _ in range(self.max_redirects + 1):
            session = self._session()
            self.logger.debug("HTTP %s %s", method, current_url)
            try:
                response = session.request(
                    method,
                    current_url,
                    allow_redirects=False,
                    timeout=self.timeout,
                    verify=self.verify,
                    stream=True,
                    **request_kwargs,
                )
            except requests.RequestException as exc:
                raise HttpError(f"{method} {current_url} failed: {exc}") from exc

            try:
                location = response.headers.get("Location")
                if allow_redirects and response.status_code in _REDIRECT_STATUSES and location:
                    if len(history) >= self.max_redirects:
                        chain = " -> ".join(target for _, target in history)
                        raise HttpError(
                            f"Exceeded maximum redirects ({self.max_redirects}) for {requested_url}"
                            + (f": {chain}" if chain else "")
                        )
                    next_url = urljoin(current_url, location.strip())
                    # Validate before recording/following; this is the critical
                    # guard that prevents redirect-based scope escapes.
                    next_parsed = self.scope.ensure_url_allowed(next_url)
                    history.append((response.status_code, current_url))
                    self.logger.debug("HTTP %s redirect -> %s", response.status_code, next_url)
                    if response.status_code == 303 and method != "HEAD":
                        method = "GET"
                    elif response.status_code in {301, 302} and method == "POST":
                        method = "GET"
                    if method == "GET":
                        request_kwargs.pop("data", None)
                        request_kwargs.pop("json", None)
                        request_kwargs.pop("files", None)
                        request_kwargs.pop("params", None)
                    current_url = next_parsed.without_fragment
                    continue

                set_cookies = _extract_set_cookies(response)
                headers = CaseInsensitiveDict(response.headers)
                content = b""
                truncated = False
                if method != "HEAD":
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in response.iter_content(chunk_size=16384):
                        if not chunk:
                            continue
                        remaining = self.max_body_bytes - total
                        if remaining <= 0:
                            truncated = True
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    content = b"".join(chunks)

                return HttpResponse(
                    requested_url=requested_url,
                    url=current_url,
                    status_code=response.status_code,
                    reason=str(response.reason or ""),
                    headers=headers,
                    text=_decode_body(content, response.encoding),
                    content=content,
                    history=history,
                    set_cookies=set_cookies,
                    elapsed_seconds=float(response.elapsed.total_seconds()),
                    truncated=truncated,
                )
            except requests.RequestException as exc:
                raise HttpError(f"Failed reading response from {current_url}: {exc}") from exc
            finally:
                response.close()

        # The loop always returns or raises; this is a defensive fallback.
        raise HttpError(f"Exceeded maximum redirects ({self.max_redirects}) for {requested_url}")


def discover_base_url(
    client: ScopedHttpClient,
    target: Target,
    scope: Scope,
    logger: logging.Logger | None = None,
) -> HttpResponse:
    """Probe authorized base URL candidates and return the first HTTP response.

    A response with any HTTP status code counts as reachable; only transport
    failures move on to the next candidate (for example HTTPS -> HTTP).
    """

    log = logger or logging.getLogger("nightfall.http")
    candidates = scope.authorized_candidates(target)
    if not candidates:
        raise ScopeViolation(
            "Scope violation: no authorized HTTP(S) URL/port candidate exists for the target."
        )

    failures: list[str] = []
    for scheme, url, port in candidates:
        log.debug("Probing base URL candidate %s (port %s)", url, port)
        try:
            response = client.get(url)
        except ScopeViolation:
            raise
        except HttpError as exc:
            failures.append(f"{url}: {exc}")
            continue
        log.info("Connected to %s (HTTP %s)", response.url, response.status_code)
        return response

    raise HttpError(
        "Unable to establish an HTTP connection to the target. Tried: " + "; ".join(failures)
    )
