"""Passive HTTP technology fingerprinting from headers, cookies and HTML."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass

from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from utils.helpers import truncate_text, utcnow

_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}

_SERVER_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("nginx", "Web server", re.compile(r"\bnginx(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("OpenResty", "Web server", re.compile(r"\bopenresty(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("Apache HTTP Server", "Web server", re.compile(r"\bApache(?:/(?P<version>[\w.\-]+))?(?:\s|$)", re.I)),
    ("Microsoft IIS", "Web server", re.compile(r"\bMicrosoft-IIS/(?P<version>[\w.\-]+)", re.I)),
    ("LiteSpeed", "Web server", re.compile(r"\bLiteSpeed(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("Caddy", "Web server", re.compile(r"\bCaddy(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("Apache Tomcat", "Application server", re.compile(r"\b(?:Apache-Coyote|Apache Tomcat)/(?P<version>[\w.\-]+)", re.I)),
    ("Jetty", "Application server", re.compile(r"\bJetty(?:\((?P<version>[\w.\-]+)\)|/(?P<version2>[\w.\-]+))?", re.I)),
    ("Werkzeug", "Development server", re.compile(r"\bWerkzeug/(?P<version>[\w.\-]+)", re.I)),
    ("Gunicorn", "Application server", re.compile(r"\bgunicorn(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("Uvicorn", "Application server", re.compile(r"\buvicorn(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("Kestrel", "Application server", re.compile(r"\bKestrel", re.I)),
    ("Google Frontend", "Web server", re.compile(r"\bGoogle Frontend\b", re.I)),
    ("cloudflare", "CDN / WAF", re.compile(r"\bcloudflare\b", re.I)),
)

_X_POWERED_BY_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("PHP", "Programming language", re.compile(r"\bPHP(?:/(?P<version>[\w.\-]+))?", re.I)),
    ("ASP.NET", "Web framework", re.compile(r"\bASP\.NET\b", re.I)),
    ("Express", "Web framework", re.compile(r"\bExpress\b", re.I)),
    ("Next.js", "Web framework", re.compile(r"\bNext\.js\s*(?P<version>[\w.\-]+)?", re.I)),
    ("Nuxt", "Web framework", re.compile(r"\bNuxt(?:\.js)?\s*(?P<version>[\w.\-]+)?", re.I)),
    ("Java Servlet", "Application server", re.compile(r"\bServlet/(?P<version>[\w.\-]+)", re.I)),
    ("Phusion Passenger", "Application server", re.compile(r"\bPhusion Passenger\b", re.I)),
    ("Plesk", "Control panel", re.compile(r"\bPlesk", re.I)),
)

_BODY_SIGNATURES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "WordPress",
        "CMS",
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*(?P<version>[\d.]+)?', re.I),
        "high",
    ),
    ("WordPress", "CMS", re.compile(r"/wp-(?:content|includes)/", re.I), "high"),
    (
        "Drupal",
        "CMS",
        re.compile(r'<meta[^>]+name=["\']Generator["\'][^>]+content=["\']Drupal\s*(?P<version>[\d.]+)?', re.I),
        "high",
    ),
    ("Drupal", "CMS", re.compile(r"(?:Drupal\.settings|data-drupal-|/sites/default/files/)", re.I), "medium"),
    (
        "Joomla",
        "CMS",
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla!?\s*(?P<version>[\d.]+)?', re.I),
        "high",
    ),
    ("Joomla", "CMS", re.compile(r"(?:/media/jui/|option=com_[a-z0-9_]+)", re.I), "medium"),
    ("Magento", "E-commerce", re.compile(r"(?:/skin/frontend/|Magento_[A-Za-z]+|mage/cookies|magento-customer)", re.I), "medium"),
    ("Shopify", "E-commerce", re.compile(r"(?:cdn\.shopify\.com|Shopify\.theme|myshopify\.com)", re.I), "high"),
    (
        "PrestaShop",
        "E-commerce",
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']PrestaShop', re.I),
        "high",
    ),
    (
        "Ghost",
        "CMS",
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Ghost\s*(?P<version>[\d.]+)?', re.I),
        "high",
    ),
    ("Next.js", "Web framework", re.compile(r"(?:/_next/static/|__NEXT_DATA__)", re.I), "high"),
    ("Nuxt", "Web framework", re.compile(r"(?:__NUXT__|/_nuxt/)", re.I), "high"),
    ("Gatsby", "Web framework", re.compile(r"(?:___gatsby|gatsby-image)", re.I), "high"),
    ("SvelteKit", "Web framework", re.compile(r"(?:__sveltekit|data-sveltekit-)", re.I), "medium"),
    ("Angular", "JavaScript framework", re.compile(r'ng-version=["\'](?P<version>[\d.]+)["\']', re.I), "high"),
    ("Angular", "JavaScript framework", re.compile(r"(?:ng-app=|angular(?:\.min)?\.js)", re.I), "medium"),
    ("React", "JavaScript library", re.compile(r"(?:data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom(?:\.production)?(?:\.min)?\.js)", re.I), "medium"),
    ("Vue.js", "JavaScript framework", re.compile(r"(?:data-v-[0-9a-f]{6,}|__VUE__|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js)", re.I), "medium"),
    (
        "jQuery",
        "JavaScript library",
        re.compile(r"jquery(?:[-.](?P<version>[\d.]+))?(?:\.min)?\.js", re.I),
        "high",
    ),
    (
        "Bootstrap",
        "UI framework",
        re.compile(r"bootstrap(?:@|/)(?P<version>[\d.]+)(?:/|/)?(?:bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js))?", re.I),
        "medium",
    ),
    (
        "Bootstrap",
        "UI framework",
        re.compile(r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)", re.I),
        "medium",
    ),
    ("Font Awesome", "UI framework", re.compile(r"font-?awesome(?:\.min)?\.(?:css|js)", re.I), "medium"),
    ("ASP.NET", "Web framework", re.compile(r"(?:__VIEWSTATE|__EVENTVALIDATION|__VIEWSTATEGENERATOR)", re.I), "high"),
    ("Cloudflare", "CDN / WAF", re.compile(r"/cdn-cgi/(?:scripts|email-protection|challenge-platform)", re.I), "medium"),
)

_COOKIE_SIGNATURES: dict[str, tuple[str, str, str]] = {
    "phpsessid": ("PHP", "Programming language", "Set-Cookie PHPSESSID"),
    "jsessionid": ("Java", "Programming language", "Set-Cookie JSESSIONID"),
    "asp.net_sessionid": ("ASP.NET", "Web framework", "Set-Cookie ASP.NET_SessionId"),
    "wordpress_": ("WordPress", "CMS", "WordPress cookie"),
    "wp-settings-": ("WordPress", "CMS", "WordPress cookie"),
    "laravel_session": ("Laravel", "Web framework", "Set-Cookie laravel_session"),
    "csrftoken": ("Django", "Web framework", "Set-Cookie csrftoken"),
    "ci_session": ("CodeIgniter", "Web framework", "Set-Cookie ci_session"),
    "connect.sid": ("Express", "Web framework", "Set-Cookie connect.sid"),
    "_rails_session": ("Ruby on Rails", "Web framework", "Set-Cookie _rails_session"),
    "bigipserver": ("F5 BIG-IP", "Load balancer", "Set-Cookie BIGIPServer"),
    "incap_ses_": ("Imperva", "CDN / WAF", "Set-Cookie Incapsula session"),
    "__cf_bm": ("Cloudflare", "CDN / WAF", "Set-Cookie __cf_bm"),
    "__cfduid": ("Cloudflare", "CDN / WAF", "Set-Cookie __cfduid"),
}


@dataclass(frozen=True, slots=True)
class TechMatch:
    """One passive technology fingerprint."""

    name: str
    category: str
    version: str
    evidence: str
    confidence: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _cookie_names(set_cookies: Sequence[str], headers: Mapping[str, str]) -> list[str]:
    raw_cookies = list(set_cookies)
    if not raw_cookies:
        header_cookie = headers.get("set-cookie", "")
        if header_cookie:
            raw_cookies = [header_cookie]
    names: list[str] = []
    for raw in raw_cookies:
        for part in str(raw).split("\n"):
            first = part.split(";", 1)[0].strip()
            if "=" in first:
                name = first.split("=", 1)[0].strip().lower()
                if name:
                    names.append(name)
    return names


def detect_technologies(
    headers: Mapping[str, str],
    body: str,
    set_cookies: Sequence[str] = (),
) -> list[TechMatch]:
    """Fingerprint technologies from already-fetched HTTP response data."""

    lowered_headers = {str(key).lower(): str(value) for key, value in headers.items()}
    matches: dict[str, TechMatch] = {}

    def add(name: str, category: str, *, version: str = "", evidence: str, confidence: str = "medium") -> None:
        key = name.lower()
        candidate = TechMatch(
            name=name,
            category=category,
            version=(version or "").strip(),
            evidence=evidence,
            confidence=confidence if confidence in _CONFIDENCE_RANK else "medium",
        )
        existing = matches.get(key)
        if existing is None:
            matches[key] = candidate
            return
        # Prefer the version and the strongest evidence when the same product
        # is identified through multiple independent signals.
        if (not existing.version and candidate.version) or (
            _CONFIDENCE_RANK[candidate.confidence] > _CONFIDENCE_RANK[existing.confidence]
        ):
            matches[key] = TechMatch(
                name=existing.name,
                category=existing.category,
                version=existing.version or candidate.version,
                evidence=candidate.evidence if _CONFIDENCE_RANK[candidate.confidence] >= _CONFIDENCE_RANK[existing.confidence] else existing.evidence,
                confidence=candidate.confidence if _CONFIDENCE_RANK[candidate.confidence] > _CONFIDENCE_RANK[existing.confidence] else existing.confidence,
            )

    server = lowered_headers.get("server", "")
    if server:
        for name, category, pattern in _SERVER_PATTERNS:
            match = pattern.search(server)
            if match:
                version = match.groupdict().get("version") or match.groupdict().get("version2") or ""
                add(name, category, version=version or "", evidence=f"Header Server: {truncate_text(server, 120)}", confidence="high")

    powered_by = lowered_headers.get("x-powered-by", "")
    if powered_by:
        for name, category, pattern in _X_POWERED_BY_PATTERNS:
            match = pattern.search(powered_by)
            if match:
                version = match.groupdict().get("version") or ""
                add(name, category, version=version or "", evidence=f"Header X-Powered-By: {truncate_text(powered_by, 120)}", confidence="high")

    generator = lowered_headers.get("x-generator", "")
    if generator:
        for name, category, pattern, _confidence in _BODY_SIGNATURES:
            if name in {"WordPress", "Drupal", "Joomla", "Ghost", "PrestaShop"} and category == "CMS":
                match = pattern.search(f'<meta name="generator" content="{generator}">')
                if match:
                    version = match.groupdict().get("version") or ""
                    add(name, category, version=version or "", evidence=f"Header X-Generator: {truncate_text(generator, 100)}", confidence="high")
        if "drupal" in generator.lower():
            add("Drupal", "CMS", evidence=f"Header X-Generator: {truncate_text(generator, 100)}", confidence="high")

    # CDN / proxy / platform hints from headers.
    if "cf-ray" in lowered_headers or "cf-cache-status" in lowered_headers:
        add("Cloudflare", "CDN / WAF", evidence="Header CF-Ray / CF-Cache-Status", confidence="high")
    if "x-amz-cf-id" in lowered_headers or "cloudfront" in lowered_headers.get("via", "").lower():
        add("Amazon CloudFront", "CDN", evidence="Header X-Amz-Cf-Id / Via CloudFront", confidence="high")
    if any(key.startswith("x-fastly-") or key == "fastly-debug-digest" for key in lowered_headers):
        add("Fastly", "CDN", evidence="Header X-Fastly-*", confidence="high")
    if any(key.startswith("x-akamai-") for key in lowered_headers):
        add("Akamai", "CDN", evidence="Header X-Akamai-*", confidence="high")
    if "x-varnish" in lowered_headers:
        add("Varnish", "Reverse proxy / cache", evidence="Header X-Varnish", confidence="high")
    if any(key.startswith("x-shopify-") for key in lowered_headers):
        add("Shopify", "E-commerce", evidence="Header X-Shopify-*", confidence="high")
    if "x-drupal-cache" in lowered_headers or "x-drupal-dynamic-cache" in lowered_headers:
        add("Drupal", "CMS", evidence="Header X-Drupal-Cache", confidence="high")
    if "x-jenkins" in lowered_headers:
        add("Jenkins", "CI / automation", evidence="Header X-Jenkins", confidence="high")
    if "x-github-request-id" in lowered_headers:
        add("GitHub Pages", "Hosting", evidence="Header X-GitHub-Request-Id", confidence="medium")

    for cookie_name in _cookie_names(set_cookies, lowered_headers):
        for prefix, (name, category, evidence) in _COOKIE_SIGNATURES.items():
            if cookie_name == prefix or cookie_name.startswith(prefix):
                add(name, category, evidence=f"{evidence}: {truncate_text(cookie_name, 60)}", confidence="medium")
                break

    sample = body[:500_000] if body else ""
    if sample:
        for name, category, pattern, confidence in _BODY_SIGNATURES:
            match = pattern.search(sample)
            if match:
                groups = match.groupdict()
                version = groups.get("version") or ""
                snippet = match.group(0).strip().replace("\n", " ")[:120]
                add(name, category, version=version, evidence=f"HTML marker: {snippet}", confidence=confidence)

    return sorted(matches.values(), key=lambda item: (item.category.lower(), item.name.lower()))


class TechnologiesModule(BaseModule):
    """Identify web technologies without active fingerprinting payloads."""

    name = "technologies"
    description = "Passive HTTP technology fingerprinting from headers, cookies and HTML"

    def run(self, ctx: ScanContext) -> ModuleResult:
        result = ModuleResult(module=self.name, started_at=utcnow())
        response = ctx.ensure_base_url()
        matches = detect_technologies(response.headers, response.text, response.set_cookies)
        base_url = ctx.base_url
        for match in matches:
            label = f"{match.name} {match.version}".strip()
            result.add_finding(
                title=f"Technology detected: {label}",
                severity="info",
                description=(
                    f"{match.name} ({match.category})"
                    + (f" version {match.version}" if match.version else "")
                    + f" was identified with {match.confidence} confidence."
                ),
                recommendation=(
                    "Maintain the component on a supported version and remove unnecessary version "
                    "banners where practical. Confirm the version manually before vulnerability research."
                ),
                evidence=match.evidence,
                target=base_url,
                metadata=match.to_dict(),
            )
        result.data = {
            "url": base_url,
            "status_code": response.status_code,
            "server": response.header("Server") or None,
            "powered_by": response.header("X-Powered-By") or None,
            "technologies": [match.to_dict() for match in matches],
            "count": len(matches),
        }
        if matches:
            names = [f"{match.name}{' ' + match.version if match.version else ''}" for match in matches]
            result.summary = f"Detected {len(matches)} technology signal(s): " + truncate_text(", ".join(names), 160)
        else:
            result.summary = "No known technologies fingerprinted from the base response"
        return result
