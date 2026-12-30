"""HTTP security header, cookie and information-disclosure analysis."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from core.models import ModuleResult
from core.module import BaseModule, ScanContext
from utils.helpers import truncate_text, utcnow

_SESSION_COOKIE_RE = re.compile(r"(sess|auth|token|jwt|sid|login|remember|csrf|xsrf)", re.I)
_VERSION_RE = re.compile(r"\d+\.\d+")
_HSTS_MIN_MAX_AGE = 15_552_000  # 180 days
_REDACTED_HEADERS = {"set-cookie", "cookie", "authorization", "proxy-authorization"}

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
)


def _finding(
    title: str,
    severity: str,
    description: str,
    recommendation: str,
    *,
    evidence: str = "",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "evidence": evidence,
        "metadata": metadata or {},
    }


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse a CSP string into a lowercase directive -> source-list mapping."""

    directives: dict[str, list[str]] = {}
    for raw_directive in policy.split(";"):
        parts = raw_directive.strip().split()
        if not parts:
            continue
        name = parts[0].strip().lower()
        values = [value.strip() for value in parts[1:] if value.strip()]
        if name in directives:
            directives[name].extend(values)
        else:
            directives[name] = values
    return directives


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str], set[str]]:
    """Parse a Set-Cookie header without retaining its value.

    Returns ``(name, attributes, flags)`` where flags are lower-case attribute
    names without values (e.g. ``secure``, ``httponly``).
    """

    parts = [part.strip() for part in raw.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return "", {}, set()
    name = parts[0].split("=", 1)[0].strip()
    attributes: dict[str, str] = {}
    flags: set[str] = set()
    for attribute in parts[1:]:
        if "=" in attribute:
            key, value = attribute.split("=", 1)
            key = key.strip().lower()
            attributes[key] = value.strip()
        else:
            flags.add(attribute.strip().lower())
    return name, attributes, flags


def _cookie_summary(name: str, attributes: dict[str, str], flags: set[str]) -> dict[str, Any]:
    return {
        "name": name,
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": attributes.get("samesite", "") or None,
        "path": attributes.get("path", "") or None,
        "domain": attributes.get("domain", "") or None,
    }


def _cookie_evidence(name: str, attributes: dict[str, str], flags: set[str]) -> str:
    tokens = [f"Set-Cookie: {name}"]
    if "secure" in flags:
        tokens.append("Secure")
    if "httponly" in flags:
        tokens.append("HttpOnly")
    if attributes.get("samesite"):
        tokens.append(f"SameSite={attributes['samesite']}")
    if attributes.get("path"):
        tokens.append(f"Path={attributes['path']}")
    if attributes.get("domain"):
        tokens.append(f"Domain={attributes['domain']}")
    return "; ".join(tokens)


def _analyze_cookies(
    set_cookies: Sequence[str],
    *,
    is_https: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    emitted = 0
    for raw_cookie in set_cookies:
        name, attributes, flags = parse_set_cookie(str(raw_cookie))
        if not name:
            continue
        lowered_name = name.lower()
        if lowered_name in seen_names:
            continue
        seen_names.add(lowered_name)
        summaries.append(_cookie_summary(name, attributes, flags))
        if emitted >= 20:
            continue

        secure = "secure" in flags
        httponly = "httponly" in flags
        samesite = attributes.get("samesite", "").lower()
        path = attributes.get("path", "")
        evidence = _cookie_evidence(name, attributes, flags)
        meta = {"cookie": name, "secure": secure, "httponly": httponly, "samesite": samesite or None}

        def add(title: str, severity: str, description: str, recommendation: str) -> None:
            nonlocal emitted
            if emitted >= 20:
                return
            emitted += 1
            findings.append(
                _finding(
                    title,
                    severity,
                    description,
                    recommendation,
                    evidence=evidence,
                    metadata=meta,
                )
            )

        lowered = name.lower()
        if lowered.startswith("__host-"):
            if not (secure and path == "/" and "domain" not in attributes):
                add(
                    f"Cookie '{name}' does not meet __Host- prefix requirements",
                    "medium",
                    "Cookies prefixed with __Host- must be set with Secure, Path=/ and without a Domain attribute. "
                    "Browsers reject non-compliant cookies, which can break authentication flows.",
                    "Set __Host- cookies with Secure; Path=/ and no Domain attribute.",
                )
        elif lowered.startswith("__secure-") and not secure:
            add(
                f"Cookie '{name}' does not meet __Secure- prefix requirements",
                "medium",
                "Cookies prefixed with __Secure- must include the Secure attribute or browsers will reject them.",
                "Add the Secure attribute to this cookie.",
            )

        if not secure:
            add(
                f"Cookie '{name}' is missing the Secure flag",
                "low",
                (
                    "The cookie can be sent over unencrypted HTTP, exposing it to network interception."
                    if is_https
                    else "The cookie is issued over unencrypted HTTP and has no Secure flag."
                ),
                "Add the Secure attribute so the cookie is only sent over HTTPS.",
            )
        if not httponly and _SESSION_COOKIE_RE.search(name):
            add(
                f"Session-like cookie '{name}' is missing the HttpOnly flag",
                "low",
                "Client-side scripts can read this cookie. If it carries session state, XSS can lead to account compromise.",
                "Add the HttpOnly attribute to session and authentication cookies.",
            )
        if samesite not in {"strict", "lax", "none"}:
            add(
                f"Cookie '{name}' has no explicit SameSite attribute",
                "low",
                "The cookie does not declare SameSite behavior explicitly; browser defaults vary and may not match the intended policy.",
                "Set SameSite=Lax or SameSite=Strict explicitly, using SameSite=None; Secure only where cross-site use is required.",
            )
        elif samesite == "none" and not secure:
            add(
                f"Cookie '{name}' uses SameSite=None without Secure",
                "medium",
                "Browsers reject SameSite=None cookies that lack the Secure attribute.",
                "Add the Secure attribute or change SameSite to Lax/Strict.",
            )
    return findings, summaries


def analyze_security_headers(
    headers: Mapping[str, str],
    set_cookies: Sequence[str] = (),
    *,
    is_https: bool = True,
    final_url: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Analyze response headers and cookies.

    Returns ``(findings, data)``. Findings are dicts compatible with
    :meth:`ModuleResult.add_finding`; cookie values are never returned.
    """

    lowered = {str(key).lower(): str(value) for key, value in headers.items()}
    findings: list[dict[str, Any]] = []

    def header(name: str) -> str:
        return lowered.get(name.lower(), "")

    # --- Transport security -------------------------------------------------
    if not is_https:
        findings.append(
            _finding(
                "Target is served over unencrypted HTTP",
                "medium",
                "The base URL responded over plain HTTP without an in-scope HTTPS upgrade. "
                "Traffic can be read or modified by an attacker on the network path.",
                "Serve the application exclusively over HTTPS and redirect all HTTP requests to HTTPS with HSTS.",
                evidence=f"Final URL: {final_url or '(unknown)'}",
                metadata={"header": "transport"},
            )
        )

    hsts = header("Strict-Transport-Security").strip()
    if is_https:
        if not hsts:
            findings.append(
                _finding(
                    "Missing Strict-Transport-Security header",
                    "medium",
                    "The HTTPS response does not set HSTS, so browsers may still attempt plain HTTP "
                    "and remain exposed to SSL-stripping attacks.",
                    "Add Strict-Transport-Security with a max-age of at least 15552000 and includeSubDomains once all subdomains support HTTPS.",
                    metadata={"header": "Strict-Transport-Security"},
                )
            )
        else:
            max_age_match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.I)
            tokens = {token.strip().lower() for token in re.split(r"[;\s]+", hsts) if token.strip()}
            if max_age_match is None:
                findings.append(
                    _finding(
                        "HSTS header is missing a valid max-age",
                        "medium",
                        "The Strict-Transport-Security header does not contain a valid max-age directive and is ignored by browsers.",
                        "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                        evidence=f"Strict-Transport-Security: {truncate_text(hsts, 200)}",
                        metadata={"header": "Strict-Transport-Security"},
                    )
                )
            else:
                max_age = int(max_age_match.group(1))
                if max_age == 0:
                    findings.append(
                        _finding(
                            "HSTS is explicitly disabled (max-age=0)",
                            "medium",
                            "A max-age of zero tells browsers to forget the HSTS policy for this host.",
                            "Set a positive max-age (for example 31536000) once HTTPS is confirmed stable.",
                            evidence=f"Strict-Transport-Security: {truncate_text(hsts, 200)}",
                            metadata={"header": "Strict-Transport-Security", "max_age": max_age},
                        )
                    )
                elif max_age < _HSTS_MIN_MAX_AGE:
                    findings.append(
                        _finding(
                            "HSTS max-age is shorter than 180 days",
                            "low",
                            f"The HSTS max-age is {max_age} seconds; a shorter lifetime reduces protection and may prevent browser preload eligibility.",
                            "Increase max-age to at least 15552000 seconds (ideally 31536000).",
                            evidence=f"Strict-Transport-Security: {truncate_text(hsts, 200)}",
                            metadata={"header": "Strict-Transport-Security", "max_age": max_age},
                        )
                    )
                if "includesubdomains" not in tokens:
                    findings.append(
                        _finding(
                            "HSTS policy does not include subdomains",
                            "info",
                            "The includeSubDomains directive is absent, so subdomains are not covered by this HSTS policy.",
                            "Add includeSubDomains after confirming every subdomain supports HTTPS.",
                            evidence=f"Strict-Transport-Security: {truncate_text(hsts, 200)}",
                            metadata={"header": "Strict-Transport-Security"},
                        )
                    )

    # --- Content Security Policy -------------------------------------------
    csp = header("Content-Security-Policy").strip()
    csp_report_only = header("Content-Security-Policy-Report-Only").strip()
    csp_directives: dict[str, list[str]] = {}
    if not csp:
        findings.append(
            _finding(
                "Missing Content-Security-Policy header",
                "medium",
                "No enforced Content-Security-Policy is set. CSP is a defense-in-depth control that "
                "restricts which scripts and resources the browser may load."
                + (" A report-only policy is present but does not block anything." if csp_report_only else ""),
                "Define an enforced Content-Security-Policy, starting with default-src 'self' and narrow script-src/object-src allowlists.",
                evidence=(
                    f"Content-Security-Policy-Report-Only: {truncate_text(csp_report_only, 200)}"
                    if csp_report_only
                    else ""
                ),
                metadata={"header": "Content-Security-Policy", "report_only_present": bool(csp_report_only)},
            )
        )
    else:
        csp_directives = parse_csp(csp)
        active = csp_directives.get("script-src") or csp_directives.get("default-src")
        if active is None:
            findings.append(
                _finding(
                    "CSP does not restrict scripts with default-src or script-src",
                    "low",
                    "The Content-Security-Policy defines neither default-src nor script-src, leaving script loading unrestricted by the policy.",
                    "Add a default-src 'self' baseline and a restrictive script-src directive.",
                    evidence=f"Content-Security-Policy: {truncate_text(csp, 300)}",
                    metadata={"header": "Content-Security-Policy"},
                )
            )
        else:
            # CSP keywords are written in single quotes (e.g. 'unsafe-inline');
            # compare without the surrounding quotes so both forms are caught.
            active_lower = [source.lower().strip("'\"") for source in active]
            if "unsafe-inline" in active_lower:
                findings.append(
                    _finding(
                        "CSP allows 'unsafe-inline' scripts",
                        "low",
                        "The script policy permits inline JavaScript, significantly weakening CSP protection against cross-site scripting.",
                        "Remove 'unsafe-inline' and use nonces or hashes for legitimate inline scripts.",
                        evidence=f"Policy sources: {' '.join(active)}",
                        metadata={"header": "Content-Security-Policy", "issue": "unsafe-inline"},
                    )
                )
            if "unsafe-eval" in active_lower:
                findings.append(
                    _finding(
                        "CSP allows 'unsafe-eval'",
                        "low",
                        "The script policy permits dynamic code evaluation (eval, new Function), weakening CSP.",
                        "Remove 'unsafe-eval' and refactor code that depends on dynamic evaluation.",
                        evidence=f"Policy sources: {' '.join(active)}",
                        metadata={"header": "Content-Security-Policy", "issue": "unsafe-eval"},
                    )
                )
            if "*" in active_lower:
                findings.append(
                    _finding(
                        "CSP script policy allows any source (*)",
                        "medium",
                        "The script-src or default-src directive contains '*', allowing scripts from arbitrary origins.",
                        "Replace '*' with explicit trusted origins.",
                        evidence=f"Policy sources: {' '.join(active)}",
                        metadata={"header": "Content-Security-Policy", "issue": "wildcard"},
                    )
                )

    # --- Framing, sniffing, referrer, permissions, cross-origin ------------
    x_frame_options = header("X-Frame-Options").strip()
    frame_ancestors = "frame-ancestors" in csp_directives
    if not x_frame_options and not frame_ancestors:
        findings.append(
            _finding(
                "Missing clickjacking protection",
                "medium",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive restricts how the page "
                "may be embedded in frames, leaving clickjacking defenses to browser defaults.",
                "Set CSP frame-ancestors 'none' (or 'self') and optionally X-Frame-Options: DENY for legacy browsers.",
                metadata={"header": "X-Frame-Options"},
            )
        )
    elif x_frame_options and x_frame_options.lower() not in {"deny", "sameorigin"}:
        findings.append(
            _finding(
                "Weak or obsolete X-Frame-Options value",
                "low",
                "X-Frame-Options only reliably supports DENY and SAMEORIGIN; other values such as ALLOW-FROM are obsolete or ignored.",
                "Use X-Frame-Options: DENY or SAMEORIGIN and migrate to CSP frame-ancestors.",
                evidence=f"X-Frame-Options: {truncate_text(x_frame_options, 120)}",
                metadata={"header": "X-Frame-Options"},
            )
        )

    x_content_type_options = header("X-Content-Type-Options").strip()
    if not x_content_type_options:
        findings.append(
            _finding(
                "Missing X-Content-Type-Options header",
                "low",
                "Without 'X-Content-Type-Options: nosniff', browsers may MIME-sniff responses and execute content in an unintended context.",
                "Add X-Content-Type-Options: nosniff to all responses.",
                metadata={"header": "X-Content-Type-Options"},
            )
        )
    elif x_content_type_options.lower() != "nosniff":
        findings.append(
            _finding(
                "X-Content-Type-Options has an unexpected value",
                "low",
                "The only meaningful value for X-Content-Type-Options is 'nosniff'.",
                "Set X-Content-Type-Options: nosniff.",
                evidence=f"X-Content-Type-Options: {truncate_text(x_content_type_options, 120)}",
                metadata={"header": "X-Content-Type-Options"},
            )
        )

    referrer_policy = header("Referrer-Policy").strip()
    if not referrer_policy:
        findings.append(
            _finding(
                "Missing Referrer-Policy header",
                "low",
                "Without a Referrer-Policy, browsers may send full URLs (including sensitive query parameters) to other origins in the Referer header.",
                "Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer where appropriate).",
                metadata={"header": "Referrer-Policy"},
            )
        )
    else:
        tokens = {token.strip().lower() for token in referrer_policy.split(",") if token.strip()}
        if tokens & {"unsafe-url", "no-referrer-when-downgrade"}:
            findings.append(
                _finding(
                    "Weak Referrer-Policy value",
                    "low",
                    "The Referrer-Policy permits full URL leakage to other origins or over downgraded connections.",
                    "Use strict-origin-when-cross-origin, same-origin, or no-referrer.",
                    evidence=f"Referrer-Policy: {truncate_text(referrer_policy, 160)}",
                    metadata={"header": "Referrer-Policy"},
                )
            )

    permissions_policy = header("Permissions-Policy").strip()
    if not permissions_policy:
        findings.append(
            _finding(
                "Missing Permissions-Policy header",
                "low",
                "No Permissions-Policy restricts access to browser features such as camera, microphone or geolocation.",
                "Add a Permissions-Policy that disables unused browser features for the origin and its iframes.",
                metadata={"header": "Permissions-Policy"},
            )
        )

    if not header("Cross-Origin-Opener-Policy").strip():
        findings.append(
            _finding(
                "Missing Cross-Origin-Opener-Policy header",
                "info",
                "Cross-Origin-Opener-Policy isolates the browsing context from cross-origin windows, mitigating XS-Leak style attacks.",
                "Set Cross-Origin-Opener-Policy: same-origin where pop-up/OAuth flows allow it.",
                metadata={"header": "Cross-Origin-Opener-Policy"},
            )
        )
    if not header("Cross-Origin-Resource-Policy").strip():
        findings.append(
            _finding(
                "Missing Cross-Origin-Resource-Policy header",
                "info",
                "Cross-Origin-Resource-Policy controls which origins may embed this resource, complementing CORS.",
                "Set Cross-Origin-Resource-Policy: same-origin or same-site according to how the resource is consumed.",
                metadata={"header": "Cross-Origin-Resource-Policy"},
            )
        )

    x_xss_protection = header("X-XSS-Protection").strip()
    if x_xss_protection and x_xss_protection.lower() != "0":
        findings.append(
            _finding(
                "Legacy X-XSS-Protection header is enabled",
                "info",
                "X-XSS-Protection is deprecated and its legacy auditor can introduce side-channel risks. The recommended value is '0' or omitting the header.",
                "Set X-XSS-Protection: 0 and rely on a strong Content-Security-Policy instead.",
                evidence=f"X-XSS-Protection: {truncate_text(x_xss_protection, 80)}",
                metadata={"header": "X-XSS-Protection"},
            )
        )

    # --- Information disclosure --------------------------------------------
    powered_by = header("X-Powered-By").strip()
    if powered_by:
        findings.append(
            _finding(
                "Technology disclosure via X-Powered-By",
                "low",
                "The X-Powered-By response header reveals application stack details that help attackers target version-specific weaknesses.",
                "Remove or genericize the X-Powered-By header at the application server or framework level.",
                evidence=f"X-Powered-By: {truncate_text(powered_by, 160)}",
                metadata={"header": "X-Powered-By"},
            )
        )
    server = header("Server").strip()
    if server and _VERSION_RE.search(server):
        findings.append(
            _finding(
                "Web server version disclosed via Server header",
                "low",
                "The Server header includes version information that helps attackers map the target to known vulnerabilities.",
                "Suppress or genericize server version tokens (for example server_tokens off in nginx or ServerTokens Prod in Apache).",
                evidence=f"Server: {truncate_text(server, 160)}",
                metadata={"header": "Server"},
            )
        )
    for disclosure_header in ("X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        value = header(disclosure_header).strip()
        if value:
            findings.append(
                _finding(
                    f"Technology disclosure via {disclosure_header}",
                    "low",
                    f"The {disclosure_header} response header exposes implementation details that are useful for fingerprinting.",
                    f"Remove or suppress the {disclosure_header} header in production.",
                    evidence=f"{disclosure_header}: {truncate_text(value, 160)}",
                    metadata={"header": disclosure_header},
                )
            )

    # --- CORS ---------------------------------------------------------------
    acao = header("Access-Control-Allow-Origin").strip()
    acac = header("Access-Control-Allow-Credentials").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            _finding(
                "CORS policy allows any origin with credentials",
                "medium",
                "Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is 'true'. "
                "This is an unsafe combination; browsers normally reject it, but proxies or custom clients may not, and it indicates a permissive CORS design.",
                "Reflect only explicitly trusted origins from an allowlist and never combine wildcard origins with credentials.",
                evidence="Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
                metadata={"header": "Access-Control-Allow-Origin"},
            )
        )
    elif acao == "*":
        findings.append(
            _finding(
                "Wildcard CORS policy allows any origin",
                "info",
                "Access-Control-Allow-Origin is '*', so any website can read non-credentialed responses from this endpoint.",
                "Confirm that all responses are intended to be public; otherwise restrict origins to an allowlist.",
                evidence="Access-Control-Allow-Origin: *",
                metadata={"header": "Access-Control-Allow-Origin"},
            )
        )

    # --- Cookies ------------------------------------------------------------
    cookie_findings, cookie_summaries = _analyze_cookies(set_cookies, is_https=is_https)
    findings.extend(cookie_findings)

    sanitized_headers = {
        key: value for key, value in lowered.items() if key not in _REDACTED_HEADERS
    }
    present_headers = {
        canonical: lowered[canonical.lower()]
        for canonical in SECURITY_HEADERS
        if canonical.lower() in lowered
    }
    missing_headers = [canonical for canonical in SECURITY_HEADERS if canonical.lower() not in lowered]
    if not is_https and "Strict-Transport-Security" in missing_headers:
        # HSTS is only meaningful over HTTPS; keep it listed as missing for
        # completeness but the module's transport finding carries the risk.
        pass

    data: dict[str, Any] = {
        "url": final_url or None,
        "is_https": is_https,
        "response_headers": sanitized_headers,
        "present_security_headers": present_headers,
        "missing_security_headers": missing_headers,
        "csp_directives": csp_directives,
        "cookies": cookie_summaries,
        "finding_count": len(findings),
        "hsts_analyzed": is_https,
    }
    return findings, data


class HeadersModule(BaseModule):
    """Analyze HTTP security headers and cookies for the base response."""

    name = "headers"
    description = "HTTP security header, cookie and information-disclosure analysis"

    def run(self, ctx: ScanContext) -> ModuleResult:
        result = ModuleResult(module=self.name, started_at=utcnow())
        response = ctx.ensure_base_url()
        base_url = ctx.base_url
        is_https = base_url.lower().startswith("https://")
        analysis, data = analyze_security_headers(
            response.headers,
            response.set_cookies,
            is_https=is_https,
            final_url=base_url,
        )
        data["status_code"] = response.status_code
        for item in analysis:
            result.add_finding(
                title=item["title"],
                severity=item["severity"],
                description=item["description"],
                recommendation=item.get("recommendation", ""),
                evidence=item.get("evidence", ""),
                target=base_url,
                metadata=item.get("metadata", {}),
            )
        data["finding_count"] = len(result.findings)
        result.data = data
        counts: dict[str, int] = {}
        for finding in result.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        severity_text = ", ".join(f"{severity}: {counts[severity]}" for severity in ("critical", "high", "medium", "low", "info") if counts.get(severity))
        result.summary = (
            f"{len(result.findings)} finding(s) across {len(data['present_security_headers'])} present / "
            f"{len(data['missing_security_headers'])} absent security headers"
            + (f" ({severity_text})" if severity_text else "")
        )
        return result
