"""Tests for HTTP security header, CSP, CORS and cookie analysis."""

from __future__ import annotations

import json
from typing import Any

import pytest

from modules.headers import (
    SECURITY_HEADERS,
    analyze_security_headers,
    parse_csp,
    parse_set_cookie,
)


def strong_headers() -> dict[str, str]:
    """Headers for an HTTPS response that should yield zero findings."""

    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }


def titles(findings: list[dict[str, Any]]) -> list[str]:
    return [finding["title"] for finding in findings]


def find(findings: list[dict[str, Any]], title: str) -> dict[str, Any]:
    for finding in findings:
        if finding["title"] == title:
            return finding
    raise AssertionError(f"Title not found: {title!r}; have {titles(findings)!r}")


class TestParsers:
    def test_parse_csp(self) -> None:
        directives = parse_csp(
            " DEFAULT-SRC 'self'; script-src 'self' https://cdn.example.com ; "
            "upgrade-insecure-requests; script-src 'unsafe-inline' ;; "
        )
        assert directives["default-src"] == ["'self'"]
        assert directives["script-src"] == ["'self'", "https://cdn.example.com", "'unsafe-inline'"]
        assert directives["upgrade-insecure-requests"] == []
        assert parse_csp("") == {}

    def test_parse_set_cookie_drops_value_and_lowercases_attributes(self) -> None:
        name, attributes, flags = parse_set_cookie("SessionID=super-secret; Path=/; HttpOnly; Secure; SameSite=Lax")
        assert name == "SessionID"
        assert attributes == {"path": "/", "samesite": "Lax"}
        assert flags == {"httponly", "secure"}
        assert "super-secret" not in repr((name, attributes, flags))

    def test_parse_set_cookie_handles_malformed(self) -> None:
        assert parse_set_cookie("not-a-cookie") == ("", {}, set())
        assert parse_set_cookie("=value; Secure") == ("", {}, {"secure"})
        assert parse_set_cookie("") == ("", {}, set())
        assert parse_set_cookie("name=; Secure") == ("name", {}, {"secure"})


class TestBaseline:
    def test_strong_https_response_has_no_findings(self) -> None:
        findings, data = analyze_security_headers(
            strong_headers(), ["pref=1; Secure; HttpOnly; SameSite=Strict"], is_https=True, final_url="https://app.example.com/"
        )
        assert findings == []
        assert data["is_https"] is True
        assert data["hsts_analyzed"] is True
        assert data["url"] == "https://app.example.com/"
        assert data["finding_count"] == 0
        assert data["cookies"] == [
            {
                "name": "pref",
                "secure": True,
                "httponly": True,
                "samesite": "Strict",
                "path": None,
                "domain": None,
            }
        ]
        assert set(data["present_security_headers"]) == set(SECURITY_HEADERS) - {"X-Frame-Options"}
        assert data["missing_security_headers"] == ["X-Frame-Options"]
        assert data["csp_directives"] == {"default-src": ["'self'"], "frame-ancestors": ["'none'"]}

    def test_bare_http_response_reports_expected_findings(self) -> None:
        findings, data = analyze_security_headers({}, [], is_https=False, final_url="http://app.example.com/")
        assert set(titles(findings)) == {
            "Target is served over unencrypted HTTP",
            "Missing Content-Security-Policy header",
            "Missing clickjacking protection",
            "Missing X-Content-Type-Options header",
            "Missing Referrer-Policy header",
            "Missing Permissions-Policy header",
            "Missing Cross-Origin-Opener-Policy header",
            "Missing Cross-Origin-Resource-Policy header",
        }
        assert data["is_https"] is False
        assert data["hsts_analyzed"] is False
        assert data["present_security_headers"] == {}
        assert data["missing_security_headers"] == list(SECURITY_HEADERS)
        assert find(findings, "Target is served over unencrypted HTTP")["severity"] == "medium"
        assert "http://app.example.com/" in find(findings, "Target is served over unencrypted HTTP")["evidence"]
        # HSTS is not reported as missing over plain HTTP (transport finding covers it).
        assert "Missing Strict-Transport-Security header" not in titles(findings)

    def test_header_lookup_is_case_insensitive_and_redacts_sensitive_headers(self) -> None:
        headers = {key.upper(): value for key, value in strong_headers().items()}
        headers["SET-COOKIE"] = "sid=supersecret; Secure; HttpOnly; SameSite=Lax"
        headers["Authorization"] = "Bearer supersecret-token"
        findings, data = analyze_security_headers(headers, ["sid=supersecret; Secure; HttpOnly; SameSite=Lax"], is_https=True)
        assert findings == []
        assert "set-cookie" not in data["response_headers"]
        assert "authorization" not in data["response_headers"]
        assert "x-content-type-options" in data["response_headers"]
        assert set(data["present_security_headers"]) == set(SECURITY_HEADERS) - {"X-Frame-Options"}
        assert "supersecret" not in json.dumps(data)


class TestHsts:
    def test_missing_hsts_over_https(self) -> None:
        headers = strong_headers()
        del headers["Strict-Transport-Security"]
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing Strict-Transport-Security header"]
        assert findings[0]["severity"] == "medium"

    def test_hsts_max_age_zero_is_disabled(self) -> None:
        headers = strong_headers()
        headers["Strict-Transport-Security"] = "max-age=0; includeSubDomains"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["HSTS is explicitly disabled (max-age=0)"]
        assert findings[0]["severity"] == "medium"
        assert findings[0]["metadata"]["max_age"] == 0

    def test_hsts_short_max_age(self) -> None:
        headers = strong_headers()
        headers["Strict-Transport-Security"] = "max-age=3600; includeSubDomains"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["HSTS max-age is shorter than 180 days"]
        assert findings[0]["severity"] == "low"
        assert findings[0]["metadata"]["max_age"] == 3600

    def test_hsts_without_valid_max_age(self) -> None:
        headers = strong_headers()
        headers["Strict-Transport-Security"] = "includeSubDomains"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["HSTS header is missing a valid max-age"]
        assert findings[0]["severity"] == "medium"

    def test_hsts_missing_include_subdomains(self) -> None:
        headers = strong_headers()
        headers["Strict-Transport-Security"] = "max-age=31536000"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["HSTS policy does not include subdomains"]
        assert findings[0]["severity"] == "info"

    @pytest.mark.parametrize(
        "value",
        [
            "max-age=31536000; includeSubDomains",
            "max-age=15552000; includeSubdomains; preload",
            "MAX-AGE=15552000; INCLUDESUBDOMAINS",
        ],
    )
    def test_hsts_strong_values_accepted(self, value: str) -> None:
        headers = strong_headers()
        headers["Strict-Transport-Security"] = value
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []

    def test_hsts_ignored_for_plain_http(self) -> None:
        headers = {key: value for key, value in strong_headers().items() if key != "Content-Security-Policy"}
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        headers["Strict-Transport-Security"] = "max-age=0"
        findings, data = analyze_security_headers(headers, [], is_https=False)
        assert titles(findings) == ["Target is served over unencrypted HTTP"]
        assert data["hsts_analyzed"] is False


class TestContentSecurityPolicy:
    def test_without_enforced_csp_but_with_report_only(self) -> None:
        headers = strong_headers()
        del headers["Content-Security-Policy"]
        headers["X-Frame-Options"] = "DENY"  # isolate CSP from clickjacking coverage
        headers["Content-Security-Policy-Report-Only"] = "default-src 'self'; report-uri /csp"
        findings, data = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing Content-Security-Policy header"]
        finding = findings[0]
        assert finding["severity"] == "medium"
        assert "report-only policy is present" in finding["description"]
        assert "Content-Security-Policy-Report-Only" in finding["evidence"]
        assert finding["metadata"]["report_only_present"] is True
        assert data["csp_directives"] == {}

    def test_csp_without_script_or_default_directive(self) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = "img-src 'self'; frame-ancestors 'none'"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["CSP does not restrict scripts with default-src or script-src"]
        assert findings[0]["severity"] == "low"

    def test_csp_weak_sources(self) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = (
            "default-src 'self' 'unsafe-inline' 'unsafe-eval' *; frame-ancestors 'none'"
        )
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        by_title = {finding["title"]: finding for finding in findings}
        assert set(by_title) == {
            "CSP allows 'unsafe-inline' scripts",
            "CSP allows 'unsafe-eval'",
            "CSP script policy allows any source (*)",
        }
        assert by_title["CSP allows 'unsafe-inline' scripts"]["severity"] == "low"
        assert by_title["CSP allows 'unsafe-eval'"]["severity"] == "low"
        assert by_title["CSP script policy allows any source (*)"]["severity"] == "medium"
        assert by_title["CSP allows 'unsafe-inline' scripts"]["metadata"]["issue"] == "unsafe-inline"
        assert by_title["CSP allows 'unsafe-eval'"]["metadata"]["issue"] == "unsafe-eval"
        assert by_title["CSP script policy allows any source (*)"]["metadata"]["issue"] == "wildcard"

    def test_csp_script_src_takes_precedence_over_default_src(self) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = (
            "default-src 'self' 'unsafe-inline'; script-src 'self' https://cdn.example.com; frame-ancestors 'self'"
        )
        findings, data = analyze_security_headers(headers, [], is_https=True)
        assert findings == []
        assert data["csp_directives"]["script-src"] == ["'self'", "https://cdn.example.com"]

    def test_frame_ancestors_removes_clickjacking_finding(self) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'self'"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []


class TestOtherHeaders:
    def test_clickjacking_missing_without_csp_frame_ancestors(self) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = "default-src 'self'"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing clickjacking protection"]
        assert findings[0]["severity"] == "medium"

    @pytest.mark.parametrize("value", ["DENY", "SAMEORIGIN", "sameorigin"])
    def test_x_frame_options_valid(self, value: str) -> None:
        headers = strong_headers()
        headers["Content-Security-Policy"] = "default-src 'self'"
        headers["X-Frame-Options"] = value
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []

    def test_x_frame_options_obsolete_value(self) -> None:
        headers = strong_headers()
        headers["X-Frame-Options"] = "ALLOW-FROM https://example.com"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Weak or obsolete X-Frame-Options value"]
        assert findings[0]["severity"] == "low"
        assert findings[0]["evidence"] == "X-Frame-Options: ALLOW-FROM https://example.com"

    def test_x_content_type_options_variants(self) -> None:
        headers = strong_headers()
        del headers["X-Content-Type-Options"]
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing X-Content-Type-Options header"]
        assert findings[0]["severity"] == "low"

        headers["X-Content-Type-Options"] = "sniff"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["X-Content-Type-Options has an unexpected value"]
        assert findings[0]["severity"] == "low"

    def test_referrer_policy_variants(self) -> None:
        headers = strong_headers()
        del headers["Referrer-Policy"]
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing Referrer-Policy header"]

        for weak in ("unsafe-url", "no-referrer-when-downgrade", "strict-origin, unsafe-url"):
            headers["Referrer-Policy"] = weak
            findings, _ = analyze_security_headers(headers, [], is_https=True)
            assert titles(findings) == ["Weak Referrer-Policy value"], weak
            assert findings[0]["severity"] == "low"

        for strong in ("strict-origin-when-cross-origin", "same-origin", "no-referrer"):
            headers["Referrer-Policy"] = strong
            findings, _ = analyze_security_headers(headers, [], is_https=True)
            assert findings == [], strong

    def test_permissions_policy_missing(self) -> None:
        headers = strong_headers()
        del headers["Permissions-Policy"]
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Missing Permissions-Policy header"]
        assert findings[0]["severity"] == "low"

    def test_coop_and_corp_missing(self) -> None:
        headers = strong_headers()
        del headers["Cross-Origin-Opener-Policy"]
        del headers["Cross-Origin-Resource-Policy"]
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        by_title = {finding["title"]: finding for finding in findings}
        assert set(by_title) == {
            "Missing Cross-Origin-Opener-Policy header",
            "Missing Cross-Origin-Resource-Policy header",
        }
        assert all(finding["severity"] == "info" for finding in findings)

    def test_legacy_x_xss_protection(self) -> None:
        headers = strong_headers()
        headers["X-XSS-Protection"] = "1; mode=block"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Legacy X-XSS-Protection header is enabled"]
        assert findings[0]["severity"] == "info"
        assert findings[0]["evidence"] == "X-XSS-Protection: 1; mode=block"

        headers["X-XSS-Protection"] = "0"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []


class TestInformationDisclosureAndCors:
    def test_disclosure_headers(self) -> None:
        headers = strong_headers()
        headers.update(
            {
                "X-Powered-By": "PHP/8.2.1",
                "Server": "nginx/1.24.0",
                "X-AspNet-Version": "4.0.30319",
                "X-AspNetMvc-Version": "5.2",
                "X-Generator": "Drupal 10",
            }
        )
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert set(titles(findings)) == {
            "Technology disclosure via X-Powered-By",
            "Web server version disclosed via Server header",
            "Technology disclosure via X-AspNet-Version",
            "Technology disclosure via X-AspNetMvc-Version",
            "Technology disclosure via X-Generator",
        }
        assert all(finding["severity"] == "low" for finding in findings)
        assert find(findings, "Technology disclosure via X-Powered-By")["evidence"] == "X-Powered-By: PHP/8.2.1"

    def test_server_without_version_is_not_flagged(self) -> None:
        headers = strong_headers()
        headers["Server"] = "cloudflare"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []

    def test_cors_wildcard_with_credentials(self) -> None:
        headers = strong_headers()
        headers["Access-Control-Allow-Origin"] = "*"
        headers["Access-Control-Allow-Credentials"] = "true"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["CORS policy allows any origin with credentials"]
        assert findings[0]["severity"] == "medium"
        assert findings[0]["metadata"]["header"] == "Access-Control-Allow-Origin"

    def test_cors_wildcard_without_credentials(self) -> None:
        headers = strong_headers()
        headers["Access-Control-Allow-Origin"] = "*"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert titles(findings) == ["Wildcard CORS policy allows any origin"]
        assert findings[0]["severity"] == "info"

    def test_specific_cors_origin_is_not_flagged(self) -> None:
        headers = strong_headers()
        headers["Access-Control-Allow-Origin"] = "https://app.example.com"
        headers["Access-Control-Allow-Credentials"] = "true"
        findings, _ = analyze_security_headers(headers, [], is_https=True)
        assert findings == []


class TestCookies:
    @staticmethod
    def _analyze(cookies: list[str], *, is_https: bool = True) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        return analyze_security_headers(strong_headers(), cookies, is_https=is_https)

    def test_secure_session_cookie_has_no_findings(self) -> None:
        findings, data = self._analyze(["session=abc; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=app.example.com"])
        assert findings == []
        assert data["cookies"] == [
            {
                "name": "session",
                "secure": True,
                "httponly": True,
                "samesite": "Lax",
                "path": "/",
                "domain": "app.example.com",
            }
        ]

    def test_insecure_session_cookie_reports_multiple_issues(self) -> None:
        findings, data = self._analyze(["session=TopSecretValue123; Path=/"])
        assert set(titles(findings)) == {
            "Cookie 'session' is missing the Secure flag",
            "Session-like cookie 'session' is missing the HttpOnly flag",
            "Cookie 'session' has no explicit SameSite attribute",
        }
        assert all(finding["severity"] == "low" for finding in findings)
        for finding in findings:
            assert "Set-Cookie: session" in finding["evidence"]
            assert finding["evidence"].startswith("Set-Cookie: session; Path=/")
            assert finding["metadata"]["cookie"] == "session"
            assert finding["metadata"]["secure"] is False
        # The cookie value must never be retained in evidence, findings or data.
        serialized = json.dumps({"findings": findings, "data": data})
        assert "TopSecretValue123" not in serialized

    def test_nonsecure_nonsession_cookie(self) -> None:
        findings, _ = self._analyze(["theme=dark; HttpOnly; SameSite=Lax"], is_https=False)
        assert set(titles(findings)) == {
            "Target is served over unencrypted HTTP",
            "Cookie 'theme' is missing the Secure flag",
        }
        cookie_finding = find(findings, "Cookie 'theme' is missing the Secure flag")
        assert "over unencrypted HTTP" in cookie_finding["description"]
        # HttpOnly is not required for this non-session cookie.
        assert not any("HttpOnly" in title for title in titles(findings))

    def test_session_cookie_name_patterns(self) -> None:
        for name in ("PHPSESSID", "auth_token", "jwt", "sid", "login", "remember_me", "csrf_token"):
            findings, _ = self._analyze([f"{name}=v; Secure; SameSite=Lax"])
            assert titles(findings) == [f"Session-like cookie '{name}' is missing the HttpOnly flag"], name

    def test_samesite_none_without_secure(self) -> None:
        findings, _ = self._analyze(["prefs=compact; SameSite=None; HttpOnly"])
        assert set(titles(findings)) == {
            "Cookie 'prefs' is missing the Secure flag",
            "Cookie 'prefs' uses SameSite=None without Secure",
        }
        by_title = {finding["title"]: finding for finding in findings}
        assert by_title["Cookie 'prefs' uses SameSite=None without Secure"]["severity"] == "medium"

    def test_unknown_samesite_value_is_reported_as_missing_explicit(self) -> None:
        findings, _ = self._analyze(["prefs=compact; Secure; HttpOnly; SameSite=Maybe"])
        assert titles(findings) == ["Cookie 'prefs' has no explicit SameSite attribute"]

    def test_duplicate_cookie_names_are_analysed_once(self) -> None:
        findings, data = self._analyze(
            [
                "prefs=one; Secure; HttpOnly; SameSite=Lax",
                "prefs=two; Secure; HttpOnly; SameSite=Lax",
                "display=dark; HttpOnly; SameSite=Lax",
            ]
        )
        assert [cookie["name"] for cookie in data["cookies"]] == ["prefs", "display"]
        assert titles(findings) == ["Cookie 'display' is missing the Secure flag"]

    def test_malformed_and_empty_cookies_are_ignored(self) -> None:
        findings, data = self._analyze(["garbage", "=nameless; Secure", ""])
        assert findings == []
        assert data["cookies"] == []

    def test_host_prefix_valid(self) -> None:
        findings, _ = self._analyze(["__Host-pref=1; Secure; Path=/; SameSite=Lax"])
        assert findings == []

    def test_host_prefix_violations(self) -> None:
        # Missing Path=/ and a Domain attribute both violate the prefix contract.
        findings, _ = self._analyze(["__Host-pref=1; Secure; Domain=example.com; SameSite=Lax"])
        assert titles(findings) == ["Cookie '__Host-pref' does not meet __Host- prefix requirements"]
        assert findings[0]["severity"] == "medium"

        findings, _ = self._analyze(["__Host-pref=1; Secure; Path=/admin; SameSite=Lax"])
        assert titles(findings) == ["Cookie '__Host-pref' does not meet __Host- prefix requirements"]

        findings, _ = self._analyze(["__Host-pref=1; Path=/; SameSite=Lax"])
        assert set(titles(findings)) == {
            "Cookie '__Host-pref' does not meet __Host- prefix requirements",
            "Cookie '__Host-pref' is missing the Secure flag",
        }

    def test_secure_prefix(self) -> None:
        findings, _ = self._analyze(["__Secure-pref=1; Secure; HttpOnly; SameSite=Lax"])
        assert findings == []
        findings, _ = self._analyze(["__Secure-pref=1; HttpOnly; SameSite=Lax"])
        assert set(titles(findings)) == {
            "Cookie '__Secure-pref' does not meet __Secure- prefix requirements",
            "Cookie '__Secure-pref' is missing the Secure flag",
        }

    def test_cookie_findings_are_capped(self) -> None:
        cookies = [f"pref{i}=v; Path=/" for i in range(30)]
        findings, data = self._analyze(cookies)
        # 20 cookies * 3 findings = 60 issued, but cookie findings are capped at 20.
        assert len(findings) == 20
        assert len(data["cookies"]) == 30
