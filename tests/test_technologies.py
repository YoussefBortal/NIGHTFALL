"""Tests for passive technology fingerprinting."""

from __future__ import annotations

import logging

from core.http import HttpResponse
from modules.technologies import (
    TechnologiesModule,
    TechMatch,
    detect_technologies,
)


def by_name(matches: list[TechMatch]) -> dict[str, TechMatch]:
    return {match.name: match for match in matches}


def names(matches: list[TechMatch]) -> list[str]:
    return [match.name for match in matches]


class TestHeadersAndCookies:
    def test_no_signals(self) -> None:
        assert detect_technologies({}, "<html><body>plain</body></html>") == []

    def test_server_headers(self) -> None:
        cases = [
            ("nginx/1.24.0", "nginx", "1.24.0", "Web server"),
            ("Apache/2.4.58 (Ubuntu)", "Apache HTTP Server", "2.4.58", "Web server"),
            ("Microsoft-IIS/10.0", "Microsoft IIS", "10.0", "Web server"),
            ("Apache-Coyote/1.1", "Apache Tomcat", "1.1", "Application server"),
            ("Jetty(11.0.15)", "Jetty", "11.0.15", "Application server"),
            ("Werkzeug/3.0.1 Python/3.12", "Werkzeug", "3.0.1", "Development server"),
            ("gunicorn/21.2.0", "Gunicorn", "21.2.0", "Application server"),
            ("uvicorn", "Uvicorn", "", "Application server"),
            ("OpenResty/1.21.4.1", "OpenResty", "1.21.4.1", "Web server"),
        ]
        for value, expected_name, version, category in cases:
            matches = detect_technologies({"Server": value}, "")
            match = by_name(matches)[expected_name]
            assert match.version == version, value
            assert match.category == category, value
            assert match.confidence == "high"
            assert match.evidence == f"Header Server: {value}"

    def test_server_without_version_is_detected(self) -> None:
        matches = detect_technologies({"Server": "nginx"}, "")
        assert names(matches) == ["nginx"]
        assert matches[0].version == ""
        assert matches[0].confidence == "high"

    def test_unknown_server_is_ignored(self) -> None:
        assert detect_technologies({"Server": "AcmeCustomServer"}, "") == []

    def test_x_powered_by_headers(self) -> None:
        cases = [
            ("PHP/8.2.1", "PHP", "8.2.1", "Programming language"),
            ("ASP.NET", "ASP.NET", "", "Web framework"),
            ("Express", "Express", "", "Web framework"),
            ("Next.js 13.4.1", "Next.js", "13.4.1", "Web framework"),
            ("Servlet/4.0", "Java Servlet", "4.0", "Application server"),
            ("Plesk", "Plesk", "", "Control panel"),
        ]
        for value, expected_name, version, category in cases:
            matches = detect_technologies({"X-Powered-By": value}, "")
            match = by_name(matches)[expected_name]
            assert match.version == version, value
            assert match.category == category, value
            assert match.evidence == f"Header X-Powered-By: {value}"

    def test_headers_are_case_insensitive(self) -> None:
        matches = detect_technologies({"SERVER": "Apache/2.4.58", "X-POWERED-BY": "PHP/8.2"}, "")
        assert set(names(matches)) == {"Apache HTTP Server", "PHP"}

    def test_generator_header(self) -> None:
        matches = detect_technologies({"X-Generator": "WordPress 6.5"}, "")
        wordpress = by_name(matches)["WordPress"]
        assert wordpress.version == "6.5"
        assert wordpress.evidence == "Header X-Generator: WordPress 6.5"
        assert wordpress.confidence == "high"

        drupal_matches = by_name(detect_technologies({"X-Generator": "Drupal 10"}, ""))
        assert drupal_matches["Drupal"].confidence == "high"
        assert drupal_matches["Drupal"].evidence == "Header X-Generator: Drupal 10"

    def test_cdn_and_platform_headers(self) -> None:
        cases = [
            ({"CF-Ray": "abc123"}, "Cloudflare", "CDN / WAF"),
            ({"CF-Cache-Status": "HIT"}, "Cloudflare", "CDN / WAF"),
            ({"X-Amz-Cf-Id": "abc"}, "Amazon CloudFront", "CDN"),
            ({"Via": "1.1 abc.cloudfront.net (CloudFront)"}, "Amazon CloudFront", "CDN"),
            ({"X-Fastly-Request-ID": "abc"}, "Fastly", "CDN"),
            ({"X-Akamai-Request-ID": "abc"}, "Akamai", "CDN"),
            ({"X-Varnish": "12345"}, "Varnish", "Reverse proxy / cache"),
            ({"X-Shopify-Stage": "production"}, "Shopify", "E-commerce"),
            ({"X-Drupal-Cache": "HIT"}, "Drupal", "CMS"),
            ({"X-Jenkins": "2.440"}, "Jenkins", "CI / automation"),
            ({"X-GitHub-Request-Id": "abc"}, "GitHub Pages", "Hosting"),
        ]
        for headers, expected_name, category in cases:
            matches = by_name(detect_technologies(headers, ""))
            assert expected_name in matches, headers
            assert matches[expected_name].category == category
            assert matches[expected_name].confidence == "high" if expected_name != "GitHub Pages" else "medium"

    def test_cookie_signatures(self) -> None:
        cases = {
            "PHPSESSID=abc123; path=/": ("PHP", "Programming language"),
            "JSESSIONID=abc123; Path=/": ("Java", "Programming language"),
            "ASP.NET_SessionId=abc; Path=/": ("ASP.NET", "Web framework"),
            "laravel_session=abc; Path=/": ("Laravel", "Web framework"),
            "csrftoken=abc; Path=/": ("Django", "Web framework"),
            "ci_session=abc; Path=/": ("CodeIgniter", "Web framework"),
            "connect.sid=abc; Path=/": ("Express", "Web framework"),
            "_rails_session=abc; Path=/": ("Ruby on Rails", "Web framework"),
            "BIGIPServerpool=abc; Path=/": ("F5 BIG-IP", "Load balancer"),
            "incap_ses_123=abc; Path=/": ("Imperva", "CDN / WAF"),
            "__cf_bm=abc; Path=/": ("Cloudflare", "CDN / WAF"),
            "wordpress_test_cookie=abc; Path=/": ("WordPress", "CMS"),
            "wp-settings-1=abc; Path=/": ("WordPress", "CMS"),
        }
        for cookie, (expected_name, category) in cases.items():
            matches = by_name(detect_technologies({}, "", set_cookies=[cookie]))
            assert expected_name in matches, cookie
            assert matches[expected_name].category == category
            assert matches[expected_name].confidence == "medium"

    def test_cookies_from_set_cookie_header_fallback(self) -> None:
        matches = by_name(detect_technologies({"Set-Cookie": "PHPSESSID=secret; Path=/"}, ""))
        assert "PHP" in matches

    def test_cookie_values_are_not_retained_in_evidence(self) -> None:
        matches = detect_technologies({}, "", set_cookies=["PHPSESSID=super-secret-value; Path=/"])
        assert "super-secret-value" not in matches[0].evidence


class TestBodySignatures:
    def test_wordpress_with_version(self) -> None:
        body = (
            '<html><head><meta name="generator" content="WordPress 6.4.2"></head>'
            '<body><link rel="stylesheet" href="/wp-content/themes/demo/style.css"></body></html>'
        )
        matches = detect_technologies({}, body)
        assert names(matches) == ["WordPress"]
        assert matches[0].version == "6.4.2"
        assert matches[0].category == "CMS"
        assert matches[0].confidence == "high"
        assert matches[0].evidence.startswith("HTML marker: <meta")
        assert "WordPress 6.4.2" in matches[0].evidence

    def test_wordpress_without_meta_uses_asset_marker(self) -> None:
        matches = detect_technologies({}, '<script src="/wp-includes/js/jquery/jquery.min.js"></script>')
        detected = by_name(matches)
        assert "WordPress" in detected
        assert detected["WordPress"].version == ""
        assert detected["WordPress"].evidence == "HTML marker: /wp-includes/"

    def test_cms_generators(self) -> None:
        cases = [
            ('<meta name="Generator" content="Drupal 10 (https://www.drupal.org)">', "Drupal", "10", "CMS"),
            ('<meta name="generator" content="Joomla! 4.4.0">', "Joomla", "4.4.0", "CMS"),
            ('<meta name="generator" content="Ghost 5.75">', "Ghost", "5.75", "CMS"),
            ('<meta name="generator" content="PrestaShop">', "PrestaShop", "", "E-commerce"),
        ]
        for body, expected_name, version, category in cases:
            match = by_name(detect_technologies({}, body))[expected_name]
            assert match.version == version, body
            assert match.category == category
            assert match.confidence == "high"

    def test_javascript_frameworks(self) -> None:
        cases = [
            ("<script src='/_next/static/chunks/main.js'></script>", "Next.js", "", "high"),
            ('<script id="__NEXT_DATA__" type="application/json">{}</script>', "Next.js", "", "high"),
            ("<div id='__NUXT__'></div>", "Nuxt", "", "high"),
            ("<div data-sveltekit-preload-data></div>", "SvelteKit", "", "medium"),
            ('<app-root ng-version="17.1.0"></app-root>', "Angular", "17.1.0", "high"),
            ("<div ng-app='demo'></div>", "Angular", "", "medium"),
            ("<div data-reactroot></div>", "React", "", "medium"),
            ("<div data-v-1a2b3c4d></div>", "Vue.js", "", "medium"),
            ("<div id='__VUE__'></div>", "Vue.js", "", "medium"),
            ("<script src='/js/jquery-3.7.1.min.js'></script>", "jQuery", "3.7.1", "high"),
            ("<link href='/css/bootstrap@5.3.2/dist/css/bootstrap.min.css' rel='stylesheet'>", "Bootstrap", "5.3.2", "medium"),
            ("<link href='/css/bootstrap.min.css' rel='stylesheet'>", "Bootstrap", "", "medium"),
            ("<link href='/css/font-awesome.min.css' rel='stylesheet'>", "Font Awesome", "", "medium"),
            ('<input type="hidden" name="__VIEWSTATE" value="x">', "ASP.NET", "", "high"),
            ('<script src="/cdn-cgi/scripts/5c5dd728/cloudflare-static/email-decode.min.js"></script>', "Cloudflare", "", "medium"),
            ("<div data-drupal-selector='x'></div>", "Drupal", "", "medium"),
            ("<body class='magento-customer'></body>", "Magento", "", "medium"),
        ]
        for body, expected_name, version, confidence in cases:
            match = by_name(detect_technologies({}, body))[expected_name]
            assert match.version == version, body
            assert match.confidence == confidence, body
            assert match.evidence.startswith("HTML marker:")

    def test_wordpress_cookie_and_body_merge(self) -> None:
        matches = detect_technologies(
            {},
            '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body>/wp-content/</body></html>',
            set_cookies=["wordpress_test_cookie=1; Path=/", "wp-settings-1=1; Path=/"],
        )
        assert names(matches) == ["WordPress"]
        wordpress = matches[0]
        assert wordpress.version == "6.4.2"
        assert wordpress.confidence == "high"
        assert wordpress.evidence.startswith("HTML marker:")

    def test_multiple_matches_sorted_by_category_then_name(self) -> None:
        matches = detect_technologies(
            {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"},
            "<script src='/js/jquery-3.7.1.min.js'></script>",
        )
        assert names(matches) == ["jQuery", "PHP", "nginx"]
        assert [match.category for match in matches] == [
            "JavaScript library",
            "Programming language",
            "Web server",
        ]

    def test_body_is_bounded(self) -> None:
        # Markers beyond the 500 KB sample window are ignored to bound CPU use.
        body = ("x" * 600_000) + "<script src='/_next/static/chunks/main.js'></script>"
        assert detect_technologies({}, body) == []
        # A marker inside the window is still found.
        near_start = "<script src='/_next/static/chunks/main.js'></script>" + ("x" * 600_000)
        assert names(detect_technologies({}, near_start)) == ["Next.js"]

    def test_tech_match_to_dict(self) -> None:
        match = TechMatch(name="nginx", category="Web server", version="1.24.0", evidence="Header Server: nginx/1.24.0", confidence="high")
        assert match.to_dict() == {
            "name": "nginx",
            "category": "Web server",
            "version": "1.24.0",
            "evidence": "Header Server: nginx/1.24.0",
            "confidence": "high",
        }


class _StubResponse:
    def __init__(self, headers: dict[str, str], text: str, set_cookies: list[str] | None = None) -> None:
        self.headers = headers
        self.text = text
        self.set_cookies = set_cookies or []
        self.status_code = 200

    def header(self, name: str, default: str = "") -> str:
        for key, value in self.headers.items():
            if key.lower() == name.lower():
                return value
        return default


class _StubContext:
    def __init__(self, response: _StubResponse) -> None:
        self._response = response
        self.base_url = "https://app.example.com/"

    def ensure_base_url(self) -> _StubResponse:
        return self._response

    def module_logger(self, name: str) -> logging.Logger:
        return logging.getLogger(f"test.{name}")


class TestTechnologiesModule:
    def test_module_records_findings_and_data(self) -> None:
        response = _StubResponse(
            {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"},
            "<html><body>hello</body></html>",
            ["PHPSESSID=abc; Path=/"],
        )
        result = TechnologiesModule().run(_StubContext(response))  # type: ignore[arg-type]
        assert result.status == "success"
        # PHP is reported once even though both the header and cookie match it.
        assert result.finding_count == 2
        titles = [finding.title for finding in result.findings]
        assert "Technology detected: nginx 1.24.0" in titles
        assert titles.count("Technology detected: PHP 8.2.1") == 1
        assert all(finding.severity == "info" for finding in result.findings)
        assert result.data["count"] == 2
        assert result.data["url"] == "https://app.example.com/"
        assert result.data["server"] == "nginx/1.24.0"
        assert result.data["powered_by"] == "PHP/8.2.1"
        assert [tech["name"] for tech in result.data["technologies"]] == ["PHP", "nginx"]
        assert "Detected 2 technology signal(s)" in result.summary
        assert "nginx 1.24.0" in result.summary

    def test_module_with_no_matches(self) -> None:
        response = _StubResponse({"Server": "AcmeServer"}, "<html><body>plain</body></html>")
        result = TechnologiesModule().run(_StubContext(response))  # type: ignore[arg-type]
        assert result.status == "success"
        assert result.finding_count == 0
        assert result.data["count"] == 0
        assert result.data["server"] == "AcmeServer"
        assert result.data["powered_by"] is None
        assert result.summary == "No known technologies fingerprinted from the base response"
