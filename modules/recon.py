"""Initial reachability, metadata, robots.txt and sitemap reconnaissance."""

from __future__ import annotations

import socket
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from core.exceptions import HttpError, ScopeViolation
from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from core.validator import parse_http_url
from utils.helpers import truncate_text, utcnow

_MAX_SITEMAPS = 3
_MAX_LOCATIONS = 50


class _TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._inside_title = False
        self._parts: list[str] = []
        self.title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "title" and not self.title:
            self._inside_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title" and self._inside_title:
            self._inside_title = False
            self.title = " ".join("".join(self._parts).split())[:300]

    def handle_data(self, data: str) -> None:
        if self._inside_title and not self.title:
            self._parts.append(data)


def extract_title(html: str) -> str:
    """Extract and normalize the first HTML ``<title>`` value."""

    if not html:
        return ""
    parser = _TitleParser()
    try:
        parser.feed(html[:200_000])
        parser.close()
    except Exception:
        return parser.title
    if not parser.title:
        parser.title = " ".join("".join(parser._parts).split())[:300]  # noqa: SLF001
    return parser.title


def parse_robots_txt(text: str) -> tuple[list[str], list[str]]:
    """Return ``(disallowed_paths, sitemap_urls)`` from robots.txt content."""

    disallowed: list[str] = []
    sitemaps: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()
        if not value:
            continue
        if field == "disallow":
            if value not in disallowed:
                disallowed.append(value)
        elif field == "sitemap":
            if value not in sitemaps:
                sitemaps.append(value)
    return disallowed[:_MAX_LOCATIONS], sitemaps[:_MAX_SITEMAPS]


def parse_sitemap(text: str) -> list[str]:
    """Extract ``<loc>`` locations from XML or plain-text sitemaps."""

    stripped = text.strip()
    if not stripped:
        return []
    locations: list[str] = []
    try:
        root = ET.fromstring(stripped[:1_000_000])
    except ET.ParseError:
        root = None
    if root is not None:
        for element in root.iter():
            tag = element.tag.rsplit("}", 1)[-1].lower()
            if tag == "loc" and element.text and element.text.strip():
                value = element.text.strip()
                if value not in locations:
                    locations.append(value)
    else:
        for line in stripped.splitlines():
            value = line.strip()
            if value.startswith(("http://", "https://")) and value not in locations:
                locations.append(value)
    return locations[:_MAX_LOCATIONS]


class ReconModule(BaseModule):
    """Passive-leaning initial reconnaissance of the web target."""

    name = "recon"
    description = "Reachability probe, page metadata, robots.txt and sitemap discovery"

    def run(self, ctx: ScanContext) -> ModuleResult:
        logger = ctx.module_logger(self.name)
        result = ModuleResult(module=self.name, started_at=utcnow())
        response = ctx.ensure_base_url()
        base_url = ctx.base_url
        title = extract_title(response.text)

        ip_addresses: list[str] = []
        reverse_dns = ""
        if ctx.target.is_ip:
            ip_addresses = [ctx.target.host]
            try:
                reverse_dns = socket.gethostbyaddr(ctx.target.host)[0]
            except OSError:
                reverse_dns = ""
        else:
            try:
                addresses = socket.getaddrinfo(ctx.target.host, None, type=socket.SOCK_STREAM)
                ip_addresses = sorted({entry[4][0] for entry in addresses})
            except OSError as exc:
                logger.debug("Could not resolve %s locally: %s", ctx.target.host, exc)

        base_parsed = parse_http_url(base_url)
        robots_url = f"{base_parsed.origin}/robots.txt"
        robots_data: dict[str, object] = {"url": robots_url, "fetched": False}
        sitemap_records: list[dict[str, object]] = []
        blocked_redirects = 0

        robots_text = ""
        try:
            robots_response = ctx.http.get(robots_url)
            robots_data.update(
                {
                    "fetched": True,
                    "status_code": robots_response.status_code,
                    "content_type": robots_response.header("Content-Type"),
                }
            )
            if robots_response.status_code == 200 and robots_response.text.strip():
                robots_text = robots_response.text
                disallowed, sitemap_urls = parse_robots_txt(robots_text)
                robots_data.update({"disallowed": disallowed, "sitemaps": sitemap_urls})
                if disallowed:
                    result.add_finding(
                        title="robots.txt discloses paths",
                        severity="info",
                        description=(
                            "The robots.txt file is publicly accessible and lists "
                            f"{len(disallowed)} Disallow path(s). These paths are not necessarily "
                            "sensitive, but they are useful leads for manual review and should not "
                            "be treated as access control."
                        ),
                        recommendation=(
                            "Avoid listing sensitive locations in robots.txt; protect them with "
                            "authentication and authorization instead."
                        ),
                        evidence="Disallow: " + ", ".join(disallowed[:20]),
                        target=robots_url,
                        metadata={"disallowed": disallowed, "sitemaps": sitemap_urls},
                    )
                elif robots_response.text.strip():
                    result.add_finding(
                        title="robots.txt is publicly accessible",
                        severity="info",
                        description="The robots.txt file is publicly accessible but lists no disallowed paths.",
                        recommendation="Ensure robots.txt does not reveal sensitive paths.",
                        evidence=truncate_text(robots_text.strip(), 300),
                        target=robots_url,
                        metadata={},
                    )
        except ScopeViolation as exc:
            blocked_redirects += 1
            logger.warning("Blocked out-of-scope robots.txt redirect: %s", exc)
            robots_data["blocked"] = str(exc)
        except HttpError as exc:
            robots_data["error"] = str(exc)
            logger.debug("robots.txt probe failed: %s", exc)

        # Determine sitemap candidates: robots.txt Sitemap directives plus /sitemap.xml.
        sitemap_candidates: list[str] = []
        for candidate in [*list(robots_data.get("sitemaps", []) or []), urljoin(f"{base_parsed.origin}/", "sitemap.xml")]:
            absolute = urljoin(f"{base_parsed.origin}/", str(candidate))
            if absolute not in sitemap_candidates:
                sitemap_candidates.append(absolute)

        accessible_sitemap_locations: list[str] = []
        for sitemap_url in sitemap_candidates[:_MAX_SITEMAPS]:
            record: dict[str, object] = {"url": sitemap_url, "fetched": False}
            try:
                sitemap_response = ctx.http.get(sitemap_url)
                record.update(
                    {
                        "fetched": True,
                        "status_code": sitemap_response.status_code,
                        "content_type": sitemap_response.header("Content-Type"),
                    }
                )
                if sitemap_response.status_code == 200 and sitemap_response.text.strip():
                    locations = parse_sitemap(sitemap_response.text)
                    record["locations"] = locations
                    if locations:
                        accessible_sitemap_locations.extend(
                            location for location in locations if location not in accessible_sitemap_locations
                        )
            except ScopeViolation as exc:
                blocked_redirects += 1
                logger.warning("Blocked out-of-scope sitemap redirect: %s", exc)
                record["blocked"] = str(exc)
            except HttpError as exc:
                record["error"] = str(exc)
                logger.debug("Sitemap probe failed for %s: %s", sitemap_url, exc)
            sitemap_records.append(record)

        if accessible_sitemap_locations:
            result.add_finding(
                title="XML sitemap is publicly accessible",
                severity="info",
                description=(
                    f"A sitemap exposes {len(accessible_sitemap_locations)} URL(s). "
                    "Sitemaps help map application content and should be reviewed for unintended entries."
                ),
                recommendation="Confirm that every URL listed in the sitemap is intended to be public.",
                evidence="\n".join(accessible_sitemap_locations[:15]),
                target=base_url,
                metadata={"locations": accessible_sitemap_locations[:_MAX_LOCATIONS]},
            )

        result.data = {
            "requested_url": response.requested_url,
            "base_url": base_url,
            "final_url": response.url,
            "status_code": response.status_code,
            "reason": response.reason,
            "title": title,
            "server": response.header("Server"),
            "powered_by": response.header("X-Powered-By"),
            "content_type": response.header("Content-Type"),
            "content_length": response.content_length,
            "truncated": response.truncated,
            "response_time_seconds": round(response.elapsed_seconds, 3),
            "redirects": [{"status": code, "from": url} for code, url in response.history],
            "ip_addresses": ip_addresses,
            "reverse_dns": reverse_dns or None,
            "robots": robots_data,
            "sitemaps": sitemap_records,
            "blocked_out_of_scope_requests": blocked_redirects,
        }

        parts = [f"Reachable at {base_url} (HTTP {response.status_code})"]
        if title:
            parts.append(f"title: {truncate_text(title, 60)}")
        if ip_addresses:
            parts.append(f"IPs: {', '.join(ip_addresses[:3])}")
        if robots_data.get("fetched") and robots_data.get("status_code") == 200:
            disallowed_count = len(list(robots_data.get("disallowed", []) or []))
            parts.append(f"robots.txt: {disallowed_count} disallowed path(s)")
        if accessible_sitemap_locations:
            parts.append(f"sitemap URLs: {len(accessible_sitemap_locations)}")
        if blocked_redirects:
            parts.append(f"blocked out-of-scope redirects: {blocked_redirects}")
        result.summary = " | ".join(parts)
        return result
