"""Tests for the reconnaissance module and its parsers."""

from __future__ import annotations

from conftest import LocalTestServer, make_context

from modules.recon import (
    ReconModule,
    extract_title,
    parse_robots_txt,
    parse_sitemap,
)


class TestTitleExtraction:
    def test_basic_title_is_normalized(self) -> None:
        html = "<html><head><title>  My\n  Test &amp; App  </title></head></html>"
        assert extract_title(html) == "My Test & App"

    def test_only_first_title_is_used(self) -> None:
        assert extract_title("<title>First</title><title>Second</title>") == "First"

    def test_missing_title_returns_empty(self) -> None:
        assert extract_title("<html><body>No title</body></html>") == ""
        assert extract_title("") == ""

    def test_unclosed_title_uses_collected_text(self) -> None:
        assert extract_title("<title>Unclosed title") == "Unclosed title"

    def test_long_title_is_truncated(self) -> None:
        title = extract_title(f"<title>{'a' * 500}</title>")
        assert len(title) == 300

    def test_script_style_and_other_tags_are_ignored(self) -> None:
        html = "<script>var x = '<title>fake</title>';</script><title>Real</title>"
        # HTMLParser treats the script content as data, not a real title tag.
        assert extract_title(html) == "Real"


class TestRobotsParser:
    def test_parses_disallow_and_sitemap_with_comments_and_dedupe(self) -> None:
        text = (
            "# robots.txt\n"
            "User-agent: *\n"
            "Disallow: /admin # inline comment\n"
            "disallow: /internal\n"
            "DISALLOW: /admin\n"
            "Allow: /public\n"
            "Sitemap: https://app.example.com/sitemap.xml\n"
            "Sitemap: https://app.example.com/sitemap.xml\n"
            "Sitemap: /sitemap-news.xml\n"
            "Disallow:\n"
            "malformed line\n"
        )
        disallowed, sitemaps = parse_robots_txt(text)
        assert disallowed == ["/admin", "/internal"]
        assert sitemaps == [
            "https://app.example.com/sitemap.xml",
            "/sitemap-news.xml",
        ]

    def test_empty_or_weird_input(self) -> None:
        assert parse_robots_txt("") == ([], [])
        assert parse_robots_txt(":\n::\nUser-agent: *\n") == ([], [])

    def test_limits_are_applied(self) -> None:
        text = "\n".join(f"Disallow: /path{i}" for i in range(80)) + "\n" + "\n".join(
            f"Sitemap: /sm{i}.xml" for i in range(10)
        )
        disallowed, sitemaps = parse_robots_txt(text)
        assert len(disallowed) == 50
        assert len(sitemaps) == 3


class TestSitemapParser:
    def test_xml_sitemap_with_namespace(self) -> None:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<url><loc>https://app.example.com/</loc></url>"
            "<url><loc> https://app.example.com/about </loc></url>"
            "<url><loc>https://app.example.com/</loc></url>"
            "<url><loc></loc></url>"
            "</urlset>"
        )
        assert parse_sitemap(xml) == [
            "https://app.example.com/",
            "https://app.example.com/about",
        ]

    def test_sitemap_index_is_supported(self) -> None:
        xml = (
            '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            "<sitemap><loc>https://app.example.com/sitemap-1.xml</loc></sitemap>"
            "</sitemapindex>"
        )
        assert parse_sitemap(xml) == ["https://app.example.com/sitemap-1.xml"]

    def test_plain_text_sitemap_fallback(self) -> None:
        text = "https://app.example.com/one\nnot-a-url\n https://app.example.com/two \nhttps://app.example.com/one\n"
        assert parse_sitemap(text) == [
            "https://app.example.com/one",
            "https://app.example.com/two",
        ]

    def test_empty_and_invalid_xml_content(self) -> None:
        assert parse_sitemap("") == []
        assert parse_sitemap("   ") == []
        assert parse_sitemap("<broken") == []
        assert parse_sitemap("<urlset><url><loc>relative</loc></url></urlset>") == ["relative"]


class TestReconModule:
    def test_against_local_server(self, local_server: LocalTestServer, tmp_path) -> None:
        ctx = make_context(local_server, tmp_path)
        try:
            result = ReconModule().run(ctx)
        finally:
            ctx.http.close()

        assert result.status == "success"
        assert result.error is None
        data = result.data
        assert data["base_url"] == f"{local_server.url}/"
        assert data["final_url"] == f"{local_server.url}/"
        assert data["status_code"] == 200
        assert data["reason"] == "OK"
        assert data["title"] == "Nightfall Test App"
        assert data["server"] == "nginx/1.24.0"
        assert data["powered_by"] == "PHP/8.2.1"
        assert data["content_type"] == "text/html; charset=utf-8"
        assert data["content_length"] > 0
        assert data["truncated"] is False
        assert data["redirects"] == []
        assert data["ip_addresses"] == ["127.0.0.1"]
        assert data["redirects"] == []
        assert data["blocked_out_of_scope_requests"] == 0

        robots = data["robots"]
        assert robots["url"] == f"{local_server.url}/robots.txt"
        assert robots["fetched"] is True
        assert robots["status_code"] == 200
        assert robots["disallowed"] == ["/admin", "/internal"]
        assert robots["sitemaps"] == [f"{local_server.url}/sitemap.xml"]

        # The sitemap URL from robots.txt and the default /sitemap.xml are the
        # same URL, so it is probed only once.
        assert len(data["sitemaps"]) == 1
        assert data["sitemaps"][0]["status_code"] == 200
        assert data["sitemaps"][0]["locations"] == [
            f"{local_server.url}/about",
            f"{local_server.url}/blog",
        ]

        titles = [finding.title for finding in result.findings]
        assert "robots.txt discloses paths" in titles
        assert "XML sitemap is publicly accessible" in titles
        assert all(finding.severity == "info" for finding in result.findings)
        robots_finding = next(f for f in result.findings if f.title == "robots.txt discloses paths")
        assert robots_finding.target == f"{local_server.url}/robots.txt"
        assert "Disallow: /admin, /internal" in robots_finding.evidence
        sitemap_finding = next(f for f in result.findings if f.title == "XML sitemap is publicly accessible")
        assert "https://" not in sitemap_finding.evidence  # only local URLs
        assert f"{local_server.url}/about" in sitemap_finding.evidence

        assert result.summary.startswith(f"Reachable at {local_server.url}/ (HTTP 200)")
        assert "title: Nightfall Test App" in result.summary
        assert "IPs: 127.0.0.1" in result.summary
        assert "robots.txt: 2 disallowed path(s)" in result.summary
        assert "sitemap URLs: 2" in result.summary

        # robots.txt, sitemap.xml, then base discovery again from cache (no
        # duplicate base request) — inspect the paths the server actually saw.
        paths = local_server.request_paths()
        assert paths.count("/robots.txt") == 1
        assert paths.count("/sitemap.xml") == 1
        assert paths.count("/") == 1

    def test_redirect_to_root_is_recorded(self, local_server: LocalTestServer, tmp_path) -> None:
        # The base response is fetched with redirects followed; /go-home -> /
        # gives the recon module a real redirect history to report.
        ctx = make_context(local_server, tmp_path, target=f"{local_server.url}/go-home")
        try:
            result = ReconModule().run(ctx)
        finally:
            ctx.http.close()
        data = result.data
        assert data["requested_url"] == f"{local_server.url}/go-home"
        assert data["final_url"] == f"{local_server.url}/"
        assert data["redirects"] == [{"status": 302, "from": f"{local_server.url}/go-home"}]
        assert data["base_url"] == f"{local_server.url}/"
