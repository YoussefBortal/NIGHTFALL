"""Tests for authorization scope loading, validation and matching."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from conftest import build_scope_data, write_scope_file

from core.exceptions import ScopeError, ScopeViolation
from core.scope import Scope
from core.validator import validate_target


def make_scope(**overrides) -> Scope:
    return Scope.from_dict(build_scope_data(**overrides))


class TestScopeMatching:
    def test_hosts_wildcards_ips_and_networks(self) -> None:
        scope = make_scope(
            targets=["app.example.com", "*.example.com", "203.0.113.10", "198.51.100.0/24"],
            exclude=["blog.example.com"],
            ports="80,443,8000-8002",
        )
        # Exact hostname and wildcard subdomain.
        assert scope.is_host_allowed("app.example.com")
        assert scope.is_host_allowed("APP.EXAMPLE.COM.")
        assert scope.is_host_allowed("api.example.com")
        assert scope.is_host_allowed("deep.api.example.com")
        # Wildcards do not match the apex itself.
        assert not scope.is_host_allowed("example.com")
        # Exclusions override wildcard inclusions, but each exclusion rule only
        # matches what it names: "blog.example.com" does not exclude its children.
        assert not scope.is_host_allowed("blog.example.com")
        assert scope.is_host_allowed("sub.blog.example.com")
        # IP and CIDR rules.
        assert scope.is_host_allowed("203.0.113.10")
        assert not scope.is_host_allowed("203.0.113.11")
        assert scope.is_host_allowed("198.51.100.55")
        assert not scope.is_host_allowed("198.51.101.1")
        # Unrelated hosts and IPs.
        assert not scope.is_host_allowed("example.org")
        assert not scope.is_host_allowed("notexample.com")
        assert not scope.is_host_allowed("app.example.com.evil.test")
        # IP addresses never match hostname/wildcard rules.
        assert not scope.is_host_allowed("93.184.216.34")
        assert scope.host_status("api.example.com")[1].startswith("matched authorized target rule")
        blocked, reason = scope.host_status("blog.example.com")
        assert not blocked and "exclusion rule 'blog.example.com'" in reason

    def test_apex_must_be_listed_explicitly(self) -> None:
        scope = make_scope(targets=["*.example.com"])
        assert scope.is_host_allowed("api.example.com")
        allowed, reason = scope.host_status("example.com")
        assert not allowed
        assert "not covered" in reason

    def test_ip_exclusion_overrides_cidr_inclusion(self) -> None:
        scope = make_scope(targets=["198.51.100.0/24"], exclude=["198.51.100.5"])
        assert scope.is_host_allowed("198.51.100.4")
        assert not scope.is_host_allowed("198.51.100.5")

    def test_invalid_host_is_not_allowed(self) -> None:
        scope = make_scope(targets=["example.com"])
        allowed, reason = scope.host_status("bad host")
        assert not allowed and "Invalid host" in reason
        assert not scope.is_host_allowed("http://example.com")

    def test_ensure_host_allowed_raises_scope_violation(self) -> None:
        scope = make_scope(engagement="ENG-42", targets=["example.com"])
        with pytest.raises(ScopeViolation) as excinfo:
            scope.ensure_host_allowed("evil.test")
        message = str(excinfo.value)
        assert "evil.test" in message
        assert "ENG-42" in message
        assert "not authorized" in message


class TestSubdomainAuthorization:
    def test_requires_wildcard_rule(self) -> None:
        assert not make_scope(targets=["example.com"]).can_enumerate_subdomains("example.com")
        assert make_scope(targets=["example.com", "*.example.com"]).can_enumerate_subdomains("example.com")

    def test_wildcard_alone_does_not_authorize_unlisted_apex(self) -> None:
        scope = make_scope(targets=["*.example.com"])
        assert not scope.can_enumerate_subdomains("example.com")

    def test_probe_label_must_not_be_excluded(self) -> None:
        scope = make_scope(
            targets=["example.com", "*.example.com"],
            exclude=["nightfall-scope-probe.example.com"],
        )
        assert not scope.can_enumerate_subdomains("example.com")

    def test_broad_wildcard_exclusion_blocks_enumeration(self) -> None:
        scope = make_scope(targets=["example.com", "*.example.com"], exclude=["*.example.com"])
        assert not scope.can_enumerate_subdomains("example.com")

    def test_excluded_subdomain_still_blocks_specific_host(self) -> None:
        scope = make_scope(targets=["example.com", "*.example.com"], exclude=["admin.example.com"])
        assert scope.can_enumerate_subdomains("example.com")
        assert not scope.is_host_allowed("admin.example.com")
        assert scope.is_host_allowed("www.example.com")

    def test_ip_target_cannot_enumerate(self) -> None:
        assert not make_scope(targets=["127.0.0.1"]).can_enumerate_subdomains("127.0.0.1")


class TestPortScope:
    def test_unrestricted_ports_when_omitted(self) -> None:
        scope = make_scope(targets=["app.example.com"])
        assert scope.allowed_ports is None
        assert scope.ports_spec() == "all ports (1-65535)"
        assert scope.port_allowed(1)
        assert scope.port_allowed(12345)
        assert scope.port_allowed(65535)

    def test_port_restrictions(self) -> None:
        scope = make_scope(targets=["app.example.com"], ports="80,443,8000-8002")
        assert scope.allowed_ports == ((80, 80), (443, 443), (8000, 8002))
        assert scope.ports_spec() == "80,443,8000-8002"
        for port in (80, 443, 8000, 8001, 8002):
            assert scope.port_allowed(port)
        for port in (0, 22, 79, 81, 442, 7999, 8003, 65536, -1, True):
            assert not scope.port_allowed(port)
        scope.ensure_port_allowed(443)
        with pytest.raises(ScopeViolation) as excinfo:
            scope.ensure_port_allowed(22)
        assert "port 22" in str(excinfo.value)
        assert "80,443,8000-8002" in str(excinfo.value)

    def test_ports_accept_list_form(self) -> None:
        scope = Scope.from_dict(build_scope_data(targets=["app.example.com"], ports=[80, "8000-8001"]))
        assert scope.ports_spec() == "80,8000-8001"


class TestTargetAndUrlEnforcement:
    def test_ensure_target_allowed_host_and_candidate_port(self) -> None:
        scope = make_scope(targets=["app.example.com"], ports="443")
        scope.ensure_target_allowed(validate_target("app.example.com"))
        # Only https:443 is authorized, so only that candidate is returned.
        candidates = scope.authorized_candidates(validate_target("app.example.com"))
        assert candidates == [("https", "https://app.example.com/", 443)]
        # An explicit http URL requires port 80, which is outside the scope.
        with pytest.raises(ScopeViolation):
            scope.ensure_target_allowed(validate_target("http://app.example.com/"))
        # A non-default port outside the port list is likewise rejected.
        with pytest.raises(ScopeViolation):
            scope.ensure_target_allowed(validate_target("https://app.example.com:8443/"))

    def test_no_web_port_allowed(self) -> None:
        scope = make_scope(targets=["app.example.com"], ports="8080")
        with pytest.raises(ScopeViolation) as excinfo:
            scope.ensure_target_allowed(validate_target("app.example.com"))
        assert "no candidate web port is allowed" in str(excinfo.value)
        # An explicit URL on the authorized port is accepted.
        target = validate_target("https://app.example.com:8080/login")
        scope.ensure_target_allowed(target)
        assert scope.authorized_candidates(target) == [
            ("https", "https://app.example.com:8080/login", 8080)
        ]

    def test_out_of_scope_host_has_no_candidates(self) -> None:
        scope = make_scope(targets=["app.example.com"], ports="443")
        target = validate_target("https://evil.test/")
        assert scope.authorized_candidates(target) == []
        with pytest.raises(ScopeViolation):
            scope.ensure_target_allowed(target)

    def test_ensure_url_allowed_host_and_port(self) -> None:
        scope = make_scope(targets=["app.example.com", "*.example.com"], exclude=["blog.example.com"], ports="80,443")
        parsed = scope.ensure_url_allowed("https://api.example.com/path?x=1")
        assert parsed.host == "api.example.com"
        assert parsed.port == 443
        for url, fragment in [
            ("https://evil.test/", "not covered by any authorized target rule"),
            ("http://blog.example.com/", "exclusion rule"),
            ("http://api.example.com:8080/", "port 8080"),
            ("ftp://api.example.com/", "unsafe or invalid URL"),
            ("https://api.example.com/a/../b", "unsafe or invalid URL"),
        ]:
            with pytest.raises(ScopeViolation) as excinfo:
                scope.ensure_url_allowed(url)
            assert fragment in str(excinfo.value), url

    def test_ipv6_target_candidates(self) -> None:
        scope = make_scope(targets=["::1"], ports="8080")
        target = validate_target("http://[::1]:8080/")
        scope.ensure_target_allowed(target)
        assert scope.authorized_candidates(target) == [("http", "http://[::1]:8080/", 8080)]


class TestScopeSchemaValidation:
    @pytest.mark.parametrize(
        "overrides",
        [
            {"authorized": None},
            {"authorized": False},
            {"authorized": "true"},
            {"authorized": 1},
            {"authorized_by": None},
            {"authorized_by": "   "},
            {"engagement": None},
            {"engagement": "  "},
            {"targets": None},
            {"targets": []},
            {"targets": "example.com"},
            {"targets": [123]},
            {"targets": [""]},
            {"targets": ["https://example.com"]},
            {"targets": ["*"]},
            {"targets": ["*."]},
            {"targets": ["*.*.example.com"]},
            {"targets": ["foo*.example.com"]},
            {"targets": ["*.203.0.113.1"]},
            {"targets": ["198.51.100.0/99"]},
            {"targets": ["bad host"]},
            {"exclude": "example.com"},
            {"exclude": [123]},
            {"exclude": ["https://example.com"]},
            {"ports": "not-a-port"},
            {"ports": "0-70000"},
            {"ports": []},
            {"ports": True},
            {"unknown_field": "value"},
        ],
    )
    def test_invalid_scope_data_is_rejected(self, overrides: dict) -> None:
        with pytest.raises(ScopeError):
            Scope.from_dict(build_scope_data(**overrides))

    @pytest.mark.parametrize("data", [None, [], "string", 42])
    def test_non_mapping_top_level_is_rejected(self, data: object) -> None:
        with pytest.raises(ScopeError):
            Scope.from_dict(data)

    def test_optional_organization_and_notes_coerced(self) -> None:
        scope = Scope.from_dict(
            build_scope_data(organization=None, notes=12345, exclude=None, expires=None)
        )
        assert scope.organization == ""
        assert scope.notes == "12345"
        assert scope.exclude == ()
        assert scope.expires is None
        assert scope.summary()["organization"] is None
        assert scope.summary()["expires"] is None
        assert scope.summary()["notes"] == "12345"

    def test_raw_config_is_serializable_with_expiry(self) -> None:
        scope = Scope.from_dict(build_scope_data(expires="2030-01-02T03:04:05Z"))
        assert scope.raw_config["expires"] == "2030-01-02T03:04:05Z"
        assert scope.summary()["expires"] == "2030-01-02T03:04:05Z"
        no_expiry = make_scope(expires=None)
        assert no_expiry.raw_config["expires"] is None


class TestScopeExpiry:
    def test_future_expiry_is_accepted(self) -> None:
        scope = Scope.from_dict(
            build_scope_data(expires="2030-01-01T00:00:00Z"),
            now=datetime(2029, 12, 31, 23, 59, 59, tzinfo=UTC),
        )
        assert scope.expires == datetime(2030, 1, 1, tzinfo=UTC)

    def test_expired_scope_is_rejected(self) -> None:
        with pytest.raises(ScopeError) as excinfo:
            Scope.from_dict(
                build_scope_data(expires="2026-01-01T00:00:00Z"),
                now=datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC),
            )
        assert "expired" in str(excinfo.value).lower()

    def test_date_only_expiry_expires_end_of_day_utc(self) -> None:
        scope = Scope.from_dict(
            build_scope_data(expires="2026-06-15"),
            now=datetime(2026, 6, 15, 23, 59, 58, tzinfo=UTC),
        )
        assert scope.expires == datetime(2026, 6, 15, 23, 59, 59, tzinfo=UTC)
        with pytest.raises(ScopeError):
            Scope.from_dict(
                build_scope_data(expires="2026-06-15"),
                now=datetime(2026, 6, 16, 0, 0, 0, tzinfo=UTC),
            )

    def test_quoted_date_only_expiry_also_expires_end_of_day_utc(self) -> None:
        scope = Scope.from_dict(
            build_scope_data(expires="2030-06-15"),
            now=datetime(2030, 6, 15, 23, 59, 58, tzinfo=UTC),
        )
        assert scope.expires == datetime(2030, 6, 15, 23, 59, 59, tzinfo=UTC)
        with pytest.raises(ScopeError):
            Scope.from_dict(
                build_scope_data(expires="2030-06-15"),
                now=datetime(2030, 6, 16, 0, 0, 0, tzinfo=UTC),
            )

    def test_z_suffix_and_offsets_are_normalized_to_utc(self) -> None:
        scope = Scope.from_dict(build_scope_data(expires="2030-01-01T02:00:00+02:00"))
        assert scope.expires == datetime(2030, 1, 1, 0, 0, 0, tzinfo=UTC)

    def test_naive_and_date_objects_are_accepted(self) -> None:
        naive = Scope.from_dict(build_scope_data(expires=datetime(2030, 5, 1, 12, 0, 0)))
        assert naive.expires == datetime(2030, 5, 1, 12, 0, 0, tzinfo=UTC)
        date_value = Scope.from_dict(build_scope_data(expires=date(2030, 5, 1)))
        assert date_value.expires == datetime(2030, 5, 1, 23, 59, 59, tzinfo=UTC)

    @pytest.mark.parametrize("value", ["not-a-date", "", 12345, []])
    def test_invalid_expiry_is_rejected(self, value: object) -> None:
        with pytest.raises(ScopeError):
            Scope.from_dict(build_scope_data(expires=value))

    def test_past_default_expiry_data_requires_a_future_override(self) -> None:
        # Guard against the shared fixture accidentally using an expired date.
        data = build_scope_data()
        expiry = datetime.fromisoformat(str(data["expires"]).replace("Z", "+00:00"))
        assert expiry > datetime.now(UTC) + timedelta(days=1)


class TestScopeLoading:
    def test_load_yaml_and_json(self, tmp_path: Path) -> None:
        yaml_path = write_scope_file(tmp_path / "scope.yaml", targets=["example.com"], ports="80,443")
        json_path = write_scope_file(tmp_path / "scope.json", targets=["example.com"], ports="443")
        yaml_scope = Scope.load(yaml_path)
        json_scope = Scope.load(json_path)
        assert yaml_scope.source == yaml_path.resolve()
        assert yaml_scope.targets[0].raw == "example.com"
        assert yaml_scope.ports_spec() == "80,443"
        assert json_scope.source == json_path.resolve()
        assert json_scope.ports_spec() == "443"

    def test_load_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ScopeError) as excinfo:
            Scope.load(tmp_path / "does-not-exist.yaml")
        assert "not found" in str(excinfo.value)

    def test_load_invalid_yaml_and_json(self, tmp_path: Path) -> None:
        bad_yaml = tmp_path / "bad.yaml"
        bad_yaml.write_text("authorized: [unterminated\n", encoding="utf-8")
        with pytest.raises(ScopeError, match="Cannot parse"):
            Scope.load(bad_yaml)
        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        with pytest.raises(ScopeError, match="Cannot parse"):
            Scope.load(bad_json)

    def test_load_non_mapping_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "list.yaml"
        path.write_text("- one\n- two\n", encoding="utf-8")
        with pytest.raises(ScopeError, match="mapping"):
            Scope.load(path)

    def test_load_yaml_unquoted_timestamp_and_wildcard_quoting(self, tmp_path: Path) -> None:
        path = tmp_path / "scope.yaml"
        path.write_text(
            "authorized: true\n"
            "engagement: ENG-YAML\n"
            "authorized_by: Tester\n"
            "expires: 2099-12-31T23:59:59Z\n"
            "targets:\n"
            "  - '*.example.com'\n",
            encoding="utf-8",
        )
        scope = Scope.load(path)
        assert scope.expires == datetime(2099, 12, 31, 23, 59, 59, tzinfo=UTC)
        assert scope.is_host_allowed("api.example.com")
