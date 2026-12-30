"""Tests for target, hostname and URL validation in ``core.validator``."""

from __future__ import annotations

import pytest

from core.exceptions import ValidationError
from core.validator import (
    canonicalize_host,
    is_ip_address,
    parse_http_url,
    validate_target,
)


class TestCanonicalizeHost:
    def test_ip_addresses_are_compressed(self) -> None:
        assert canonicalize_host("2001:0db8:0000:0000:0000:0000:0000:0001") == "2001:db8::1"
        assert canonicalize_host("127.0.0.1") == "127.0.0.1"

    def test_hostnames_are_lowercased_and_trailing_dot_removed(self) -> None:
        assert canonicalize_host("App.Example.COM.") == "app.example.com"
        assert canonicalize_host("  localhost ") == "localhost"
        assert canonicalize_host("xn--bcher-kva.example") == "xn--bcher-kva.example"

    def test_unicode_hostname_is_idna_encoded(self) -> None:
        assert canonicalize_host("bücher.example") == "xn--bcher-kva.example"

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "   ",
            "*.example.com",
            "exa mple.com",
            "example.com:443",
            "https://example.com",
            "user@example.com",
            "example.com/path",
            "example.com\\path",
            "example.com?x=1",
            "example.com#frag",
            "[::1]",
            "fe80::1%eth0",
            "example..com",
            "-bad.example.com",
            "bad-.example.com",
            "example.123",
            "a" * 64 + ".example.com",
            "example.com..",
        ],
    )
    def test_invalid_hosts_are_rejected(self, value: str) -> None:
        with pytest.raises(ValidationError):
            canonicalize_host(value)

    def test_non_string_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            canonicalize_host(None)  # type: ignore[arg-type]

    def test_overlong_hostname_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            canonicalize_host(".".join(["a" * 50] * 6))

    def test_is_ip_address(self) -> None:
        assert is_ip_address("127.0.0.1")
        assert is_ip_address("::1")
        assert not is_ip_address("example.com")


class TestParseHttpUrl:
    def test_default_origin_omits_default_port(self) -> None:
        parsed = parse_http_url("https://Example.com")
        assert parsed.scheme == "https"
        assert parsed.host == "example.com"
        assert parsed.port == 443
        assert parsed.explicit_port is None
        assert parsed.path == "/"
        assert parsed.origin == "https://example.com"
        assert parsed.without_fragment == "https://example.com/"

    def test_explicit_non_default_port_is_kept(self) -> None:
        parsed = parse_http_url("http://example.com:8080/app/login?next=%2F#frag")
        assert parsed.port == 8080
        assert parsed.explicit_port == 8080
        assert parsed.path == "/app/login"
        assert parsed.query == "next=%2F"
        assert parsed.fragment == "frag"
        assert parsed.origin == "http://example.com:8080"
        assert parsed.without_fragment == "http://example.com:8080/app/login?next=%2F"

    def test_explicit_default_port_is_kept_but_origin_normalizes_it(self) -> None:
        parsed = parse_http_url("https://example.com:443/path")
        assert parsed.port == 443
        assert parsed.explicit_port == 443
        assert parsed.origin == "https://example.com"

    def test_ipv6_origin_is_bracketed(self) -> None:
        parsed = parse_http_url("http://[::1]:8080/x")
        assert parsed.host == "::1"
        assert parsed.port == 8080
        assert parsed.origin == "http://[::1]:8080"

    def test_path_is_normalized(self) -> None:
        assert parse_http_url("http://example.com//a//b/").path == "/a/b"
        assert parse_http_url("http://example.com").path == "/"

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "example.com",
            "ftp://example.com/",
            "http://",
            "http://user:pass@example.com/",
            "http://user@example.com/",
            "http://example.com/a b",
            "http://example.com/../etc/passwd",
            "http://example.com/a/./b",
            "http://example.com\\evil",
            "http://example.com:99999/",
            "http://example.com:0/",
            "http://exa mple.com/",
            "javascript:alert(1)",
        ],
    )
    def test_invalid_urls_are_rejected(self, value: str) -> None:
        with pytest.raises(ValidationError):
            parse_http_url(value)

    def test_control_characters_are_rejected(self) -> None:
        with pytest.raises(ValidationError):
            parse_http_url("http://example.com/\x00")
        with pytest.raises(ValidationError):
            parse_http_url("http://example.com/\n")


class TestValidateTarget:
    def test_bare_hostname(self) -> None:
        target = validate_target("Example.COM")
        assert target.host == "example.com"
        assert target.port is None
        assert target.scheme is None
        assert target.path == "/"
        assert target.canonical == "example.com/"
        assert target.is_domain and not target.is_ip
        assert target.candidate_schemes() == ["https", "http"]
        assert target.candidate_urls() == [
            ("https", "https://example.com/"),
            ("http", "http://example.com/"),
        ]

    def test_host_and_port(self) -> None:
        target = validate_target("example.com:8443/app")
        assert target.canonical == "example.com:8443/app"
        assert target.effective_port("https") == 8443
        assert target.effective_port("http") == 8443
        assert target.url_for_scheme("https") == "https://example.com:8443/app"
        assert target.candidate_urls() == [
            ("https", "https://example.com:8443/app"),
            ("http", "http://example.com:8443/app"),
        ]

    def test_port_80_prefers_http(self) -> None:
        target = validate_target("example.com:80")
        assert target.candidate_schemes() == ["http", "https"]
        assert target.url_for_scheme("http") == "http://example.com/"

    def test_port_443_prefers_https(self) -> None:
        target = validate_target("example.com:443")
        assert target.candidate_schemes() == ["https", "http"]
        assert target.url_for_scheme("https") == "https://example.com/"

    def test_explicit_url(self) -> None:
        target = validate_target("http://example.com:8080/app/")
        assert target.scheme == "http"
        assert target.host == "example.com"
        assert target.port == 8080
        assert target.canonical == "http://example.com:8080/app"
        assert target.candidate_schemes() == ["http"]
        assert target.candidate_urls() == [("http", "http://example.com:8080/app")]

    def test_ip_targets(self) -> None:
        ipv4 = validate_target("127.0.0.1")
        assert ipv4.host == "127.0.0.1" and ipv4.is_ip
        ipv6 = validate_target("::1")
        assert ipv6.host == "::1" and ipv6.is_ip
        assert ipv6.candidate_urls() == [("https", "https://[::1]/"), ("http", "http://[::1]/")]
        bracketed = validate_target("http://[::1]:8080/")
        assert bracketed.host == "::1"
        assert bracketed.port == 8080
        assert bracketed.canonical == "http://[::1]:8080/"

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "   ",
            "http://",
            "ftp://example.com",
            "example.com?x=1",
            "example.com#frag",
            "http://example.com/?q=1",
            "http://example.com/#x",
            "user:pass@example.com",
            "http://user:pass@example.com/",
            "http://example.com/a b",
            "example.com\\path",
            "http://example.com:99999/",
            "http://example.com:0/",
            "*.example.com",
            "example.com/../x",
        ],
    )
    def test_invalid_targets_are_rejected(self, value: str) -> None:
        with pytest.raises(ValidationError):
            validate_target(value)

    def test_encoded_dot_segment_is_preserved(self) -> None:
        target = validate_target("http://example.com/a/%2e%2e/b")
        assert target.path == "/a/%2e%2e/b"

    def test_trailing_dot_and_uppercase_normalized(self) -> None:
        target = validate_target("HTTPS://Example.COM.:443/Path")
        assert target.host == "example.com"
        assert target.path == "/Path"
        assert target.port == 443
        assert target.scheme == "https"

    def test_non_string_rejected(self) -> None:
        with pytest.raises(ValidationError):
            validate_target(None)  # type: ignore[arg-type]
