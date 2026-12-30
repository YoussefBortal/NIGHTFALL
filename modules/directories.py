"""Directory and file path discovery with soft-404 and wildcard filtering."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from core.config import default_wordlist
from core.exceptions import ConfigError, HttpError, ScopeViolation
from core.http import HttpResponse
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from utils.helpers import load_wordlist, random_label, truncate_text, utcnow

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
REPORTABLE_STATUS_CODES = frozenset(range(200, 300)) | REDIRECT_CODES | {401, 403, 405}

_HIGH_SENSITIVE_MARKERS = (
    ".env",
    ".git/config",
    ".git/head",
    "id_rsa",
    "id_dsa",
    ".aws/credentials",
    ".npmrc",
    ".htpasswd",
    "wp-config.php.bak",
    "backup.sql",
    "database.sql",
    "credentials",
    "secrets",
)
_MEDIUM_SENSITIVE_MARKERS = (
    ".git",
    ".svn",
    ".hg",
    ".ds_store",
    "phpinfo.php",
    "server-status",
    "server-info",
    "actuator",
    "swagger",
    "api-docs",
    ".bak",
    ".old",
    ".sql",
    ".zip",
    ".tar.gz",
    "backup",
    "dump",
    "debug",
    "console",
    "web.config",
    "composer.lock",
    "package.json",
)
_PATH_SAFE_CHARS = "/-._~%!$&'()*+,;=:@?"


def _compare_url(base_url: str, location: str) -> str:
    """Normalize a redirect location to an absolute URL for comparisons."""

    try:
        absolute = urljoin(base_url, location)
        parts = urlsplit(absolute)
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))
    except Exception:
        return location


def is_soft_404(candidate: HttpResponse, baseline: HttpResponse) -> bool:
    """Return True when a candidate response looks like the baseline catch-all.

    Catches soft-404s (HTTP 200 error pages), WAF catch-all 403 pages and
    redirect-to-login behavior. Uses bounded body similarity to tolerate small
    dynamic differences such as request IDs or timestamps.
    """

    if candidate.status_code != baseline.status_code:
        return False
    if candidate.status_code not in REPORTABLE_STATUS_CODES and candidate.status_code != 404:
        return False

    if candidate.status_code in REDIRECT_CODES:
        candidate_location = _compare_url(candidate.url, candidate.header("Location"))
        baseline_location = _compare_url(baseline.url, baseline.header("Location"))
        # The client normally follows redirects; this branch supports direct
        # use of this helper with allow_redirects=False responses.
        return candidate_location == baseline_location

    candidate_length = len(candidate.content)
    baseline_length = len(baseline.content)
    tolerance = max(32, int(0.04 * max(baseline_length, 1)))
    if abs(candidate_length - baseline_length) > tolerance:
        return False
    candidate_sample = candidate.text[:8192]
    baseline_sample = baseline.text[:8192]
    if not candidate_sample and not baseline_sample:
        return True
    ratio = SequenceMatcher(None, candidate_sample, baseline_sample, autojunk=False).ratio()
    return ratio >= 0.90


def classify_exposure(path: str, status_code: int) -> str:
    """Return severity for a discovered path based on its name and status."""

    if not 200 <= status_code < 300:
        return "info"
    lowered = path.lower().strip("/")
    if any(marker in lowered for marker in _HIGH_SENSITIVE_MARKERS):
        return "high"
    if any(marker in lowered for marker in _MEDIUM_SENSITIVE_MARKERS):
        return "medium"
    return "info"


def _normalize_entry(raw_entry: str) -> str | None:
    entry = raw_entry.strip()
    if not entry or entry.startswith("#"):
        return None
    if any(char.isspace() or ord(char) < 32 for char in entry):
        return None
    if entry.startswith(("http://", "https://", "//")) or "://" in entry or "\\" in entry or "#" in entry:
        return None
    entry = entry.lstrip("/")
    segments = entry.split("/")
    if any(segment in {".", ".."} for segment in segments):
        return None
    if not entry:
        return None
    return quote(entry, safe=_PATH_SAFE_CHARS)


class DirectoryModule(BaseModule):
    """Wordlist-based discovery of files and directories on the web target."""

    name = "directories"
    description = "Wordlist-based path discovery with soft-404 and wildcard filtering"

    def run(self, ctx: ScanContext) -> ModuleResult:
        result = ModuleResult(module=self.name, started_at=utcnow())
        logger = ctx.module_logger(self.name)
        ctx.ensure_base_url()
        base_url = ctx.base_url

        wordlist_path = (
            Path(ctx.config.dir_wordlist).expanduser()
            if ctx.config.dir_wordlist
            else default_wordlist("directories.txt")
        )
        if not wordlist_path.is_file():
            raise ConfigError(f"Directory wordlist not found: {wordlist_path}")
        raw_entries = load_wordlist(wordlist_path)
        if not raw_entries:
            raise ConfigError(f"Directory wordlist is empty: {wordlist_path}")

        paths: list[str] = []
        seen: set[str] = set()
        for raw_entry in raw_entries:
            normalized = _normalize_entry(raw_entry)
            if normalized and normalized not in seen:
                seen.add(normalized)
                paths.append(normalized)
        if not paths:
            raise ConfigError(f"Directory wordlist contains no usable paths: {wordlist_path}")

        # Random-path baseline catches soft-404 pages and wildcard catch-alls.
        baseline_path = random_label("nightfall-baseline")
        baseline_url = ctx.join_url(baseline_path)
        try:
            baseline = ctx.http.get(baseline_url)
        except ScopeViolation:
            raise
        except HttpError as exc:
            raise HttpError(f"Could not establish directory-discovery baseline at {baseline_url}: {exc}") from exc
        logger.debug(
            "Directory baseline %s -> HTTP %s (%s bytes)",
            baseline_url,
            baseline.status_code,
            len(baseline.content),
        )

        def probe(path: str) -> tuple[str, str, HttpResponse]:
            url = ctx.join_url(path)
            return path, url, ctx.http.get(url)

        responses: dict[str, tuple[str, HttpResponse]] = {}
        errors: list[str] = []
        blocked_redirects: list[str] = []

        with ThreadPoolExecutor(max_workers=max(1, ctx.workers)) as executor:
            future_map = {executor.submit(probe, path): path for path in paths}
            for future in as_completed(future_map):
                path = future_map[future]
                try:
                    _, url, response = future.result()
                except ScopeViolation as exc:
                    blocked_redirects.append(f"/{path}: {truncate_text(str(exc), 200)}")
                    logger.warning("Blocked out-of-scope request/redirect for /%s: %s", path, exc)
                    continue
                except HttpError as exc:
                    errors.append(f"/{path}: {truncate_text(str(exc), 180)}")
                    continue
                except Exception as exc:  # defensive: isolate worker failures
                    errors.append(f"/{path}: {type(exc).__name__}: {truncate_text(str(exc), 160)}")
                    continue
                responses[path] = (url, response)

        discovered: list[dict[str, object]] = []
        ignored_status = 0
        ignored_soft_404 = 0

        for path in paths:
            if path not in responses:
                continue
            url, response = responses[path]
            if response.status_code not in REPORTABLE_STATUS_CODES:
                ignored_status += 1
                continue
            if is_soft_404(response, baseline):
                ignored_soft_404 += 1
                logger.debug("Filtered soft-404 candidate /%s (HTTP %s)", path, response.status_code)
                continue

            display_path = f"/{path}"
            severity = classify_exposure(display_path, response.status_code)
            content_type = response.header("Content-Type")
            redirects = [{"status": code, "from": from_url} for code, from_url in response.history]
            entry: dict[str, object] = {
                "path": display_path,
                "url": url,
                "final_url": response.url,
                "status_code": response.status_code,
                "severity": severity,
                "content_type": content_type or None,
                "length": len(response.content),
                "redirects": redirects,
            }
            discovered.append(entry)

            evidence_lines = [
                f"Requested URL: {url}",
                f"HTTP status: {response.status_code} {response.reason}".rstrip(),
                f"Final URL: {response.url}",
                f"Content-Type: {content_type or '(not provided)'}",
                f"Content-Length (captured): {len(response.content)} bytes",
            ]
            if redirects:
                evidence_lines.append(
                    "Redirect chain: " + " -> ".join([item["from"] for item in redirects] + [response.url])
                )
            evidence = "\n".join(evidence_lines)
            metadata = dict(entry)
            if severity in {"high", "medium"}:
                title = f"{'Sensitive' if severity == 'high' else 'Potentially sensitive'} path accessible: {display_path}"
                description = (
                    f"The path {display_path} responded with HTTP {response.status_code} and appears "
                    "to be publicly accessible. Its name is commonly associated with exposed "
                    "configuration, credentials, backups or diagnostic data. NIGHTFALL did not "
                    "download or exploit any further content."
                )
                recommendation = (
                    "Remove the file from the web root, rotate any secrets it may contain, and enforce "
                    "authentication/network restrictions."
                    if severity == "high"
                    else "Confirm this path is intended to be public and remove or restrict it if not."
                )
            elif response.status_code in {401, 403}:
                title = f"Restricted path discovered: {display_path} (HTTP {response.status_code})"
                description = (
                    f"The path {display_path} exists and is protected by an authorization or access "
                    "control response. The path itself is disclosed even though access was denied."
                )
                recommendation = "Review whether the resource should be discoverable and ensure its access controls are intentional."
            elif response.status_code in REDIRECT_CODES:
                title = f"Redirecting path discovered: {display_path} (HTTP {response.status_code})"
                description = (
                    f"The path {display_path} redirects to {response.header('Location') or 'another location'}. "
                    "Redirects can reveal protected areas, login flows or URL normalization behavior."
                )
                recommendation = "Confirm the redirect target is intended to be public and does not expose internal paths."
            else:
                title = f"Path discovered: {display_path} (HTTP {response.status_code})"
                description = (
                    f"The path {display_path} responded with HTTP {response.status_code} and differs from "
                    "the random-path baseline, indicating that it likely exists."
                )
                recommendation = "Review the discovered path and remove it if it is not intended to be public."
            result.add_finding(
                title=title,
                severity=severity,
                description=description,
                recommendation=recommendation,
                evidence=evidence,
                target=url,
                metadata=metadata,
            )

        result.data = {
            "base_url": base_url,
            "wordlist": str(wordlist_path),
            "wordlist_entries": len(raw_entries),
            "candidates": len(paths),
            "baseline": {
                "path": f"/{baseline_path}",
                "url": baseline_url,
                "status_code": baseline.status_code,
                "length": len(baseline.content),
                "content_type": baseline.header("Content-Type") or None,
                "final_url": baseline.url,
            },
            "discovered": discovered,
            "discovered_count": len(discovered),
            "ignored_non_reportable": ignored_status,
            "ignored_soft_404": ignored_soft_404,
            "blocked_out_of_scope_redirects": len(blocked_redirects),
            "blocked_redirect_examples": blocked_redirects[:10],
            "request_errors": len(errors),
            "errors": errors[:25],
        }
        summary = f"Discovered {len(discovered)} path(s) from {len(paths)} candidate(s)"
        details: list[str] = []
        if ignored_soft_404:
            details.append(f"soft-404/wildcard filtered: {ignored_soft_404}")
        if blocked_redirects:
            details.append(f"blocked out-of-scope redirects: {len(blocked_redirects)}")
        if errors:
            details.append(f"request errors: {len(errors)}")
        if details:
            summary += " | " + " | ".join(details)
        result.summary = summary
        return result
