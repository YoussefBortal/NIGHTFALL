"""Tests for the DNS enumeration module using mocked resolvers (no network)."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import build_scope_data

import modules.dns as dns_module
from core.config import ScanConfig
from core.models import ModuleResult
from core.scope import Scope
from core.validator import validate_target
from modules.dns import (
    DnsModule,
    _format_rdata,
    _parse_dmarc_policy,
    query_record,
)


class _FakeRdata:
    def __init__(self, text: str) -> None:
        self._text = text

    def to_text(self) -> str:
        return self._text

    def __str__(self) -> str:
        return self._text


class _FakeAnswer(list):
    def __init__(self, values=(), rrset=True) -> None:
        super().__init__(values)
        self.rrset = object() if rrset else None


class _FakeResolver:
    """Configurable resolver stand-in for query_record tests."""

    instances: list["_FakeResolver"] = []
    behaviour: dict[tuple[str, str], object] = {}

    def __init__(self, configure: bool = True) -> None:
        self.timeout = 0
        self.lifetime = 0
        self.nameservers = ["127.0.0.53"]
        _FakeResolver.instances.append(self)

    def resolve(self, qname: str, rdtype: str, **kwargs: object) -> object:
        outcome = _FakeResolver.behaviour.get((qname, rdtype))
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome is None:
            return _FakeAnswer([], rrset=False)
        return _FakeAnswer(outcome)


@pytest.fixture
def fake_resolver(monkeypatch: pytest.MonkeyPatch):
    _FakeResolver.instances = []
    _FakeResolver.behaviour = {}
    monkeypatch.setattr(dns_module.dns.resolver, "Resolver", _FakeResolver)
    return _FakeResolver


def make_ctx(target: str = "example.com", **config_overrides):
    values = {
        "target": target,
        "scope_path": Path("scope.yaml"),
        "timeout": 2.0,
        "output_dir": Path("/tmp/nightfall-tests"),
    }
    values.update(config_overrides)
    config = ScanConfig(**values)
    config.validate()
    scope = Scope.from_dict(
        build_scope_data(targets=["example.com", "*.example.com"], ports="80,443")
    )
    return SimpleNamespace(
        config=config,
        target=validate_target(target),
        scope=scope,
        logger=logging.getLogger("test.dns"),
        module_logger=lambda name: logging.getLogger(f"test.dns.{name}"),
    )


class TestFormatRdata:
    def test_txt_prefers_joined_strings(self) -> None:
        rdata = SimpleNamespace(strings=[b"v=spf1 ", b"include:_spf.example.com ~all"])
        assert _format_rdata(rdata, "TXT") == "v=spf1 include:_spf.example.com ~all"

    def test_txt_falls_back_to_text(self) -> None:
        rdata = _FakeRdata('"v=dmarc1; p=none"')
        assert _format_rdata(rdata, "TXT") == "v=dmarc1; p=none"

    def test_mx_ns_cname_soa_and_generic(self) -> None:
        mx = SimpleNamespace(preference=10, exchange="mail.example.com.")
        assert _format_rdata(mx, "MX") == "10 mail.example.com"
        assert _format_rdata(_FakeRdata("ns1.example.com."), "NS") == "ns1.example.com"
        assert _format_rdata(_FakeRdata("target.example.com."), "CNAME") == "target.example.com"
        soa = SimpleNamespace(mname="ns1.example.com.", rname="hostmaster.example.com.", serial=2026010101)
        assert _format_rdata(soa, "SOA") == "ns1.example.com hostmaster.example.com serial=2026010101"
        assert _format_rdata(_FakeRdata("0 issue \"letsencrypt.org\""), "CAA") == '0 issue "letsencrypt.org"'
        assert _format_rdata("raw-value", "A") == "raw-value"


class TestQueryRecord:
    def test_successful_answer_deduplicates_and_configures_resolver(self, fake_resolver) -> None:
        fake_resolver.behaviour[("example.com", "A")] = ["203.0.113.5", "203.0.113.5", "203.0.113.6"]
        values, error = query_record("example.com", "A", timeout=3.0)
        assert values == ["203.0.113.5", "203.0.113.6"]
        assert error is None
        resolver = fake_resolver.instances[-1]
        assert resolver.timeout == 3.0
        assert resolver.lifetime == 3.0

    def test_negative_answers_return_no_error(self, fake_resolver) -> None:
        assert query_record("example.com", "A") == ([], None)
        fake_resolver.behaviour[("example.com", "MX")] = dns_module.dns.resolver.NXDOMAIN()
        assert query_record("example.com", "MX") == ([], None)
        fake_resolver.behaviour[("example.com", "TXT")] = dns_module.dns.resolver.NoAnswer()
        assert query_record("example.com", "TXT") == ([], None)

    def test_error_conditions_are_classified(self, fake_resolver) -> None:
        fake_resolver.behaviour[("example.com", "A")] = dns_module.dns.resolver.NoNameservers()
        assert query_record("example.com", "A") == ([], "no nameservers available")
        fake_resolver.behaviour[("example.com", "AAAA")] = dns_module.dns.exception.Timeout()
        assert query_record("example.com", "AAAA") == ([], "timeout")
        fake_resolver.behaviour[("example.com", "NS")] = dns_module.dns.exception.DNSException("weird failure")
        values, error = query_record("example.com", "NS")
        assert values == []
        assert error.startswith("DNSException: weird failure")

    def test_missing_dnspython_raises_config_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from core.exceptions import ConfigError

        monkeypatch.setattr(dns_module, "_DNS_AVAILABLE", False)
        with pytest.raises(ConfigError, match="dnspython"):
            query_record("example.com", "A")


class TestDmarcParsing:
    def test_extracts_policy_case_insensitively(self) -> None:
        records = ["v=DMARC1; p=reject; rua=mailto:d@example.com", "other"]
        assert _parse_dmarc_policy(records) == "reject"
        assert _parse_dmarc_policy(["v=dmarc1; p=NONE"]) == "none"
        assert _parse_dmarc_policy([]) == ""
        assert _parse_dmarc_policy(["v=dmarc1; rua=mailto:x@example.com"]) == ""


class TestDnsModule:
    def test_ip_target_is_skipped(self) -> None:
        ctx = make_ctx(target="127.0.0.1")
        result = DnsModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert "IP address" in result.reason
        assert result.summary == "Skipped: target is an IP address"

    def test_full_record_set_has_no_hygiene_findings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mapping = {
            "example.com": {
                "A": ["203.0.113.5"],
                "MX": ["10 mail.example.com"],
                "TXT": ["v=spf1 include:_spf.example.com ~all"],
                "NS": ["ns1.example.com"],
                "CAA": ["0 issue letsencrypt.org"],
                "DS": ["12345 13 2 abcdef"],
            },
            "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@example.com"]},
        }

        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            return list(mapping.get(qname, {}).get(rdtype, [])), None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        monkeypatch.setattr(dns_module, "_system_nameservers", lambda: ["127.0.0.53"])
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "success"
        assert result.finding_count == 0
        data = result.data
        assert data["domain"] == "example.com"
        assert data["records"]["a"] == ["203.0.113.5"]
        assert data["records"]["dmarc"] == ["v=DMARC1; p=reject; rua=mailto:d@example.com"]
        assert data["spf_records"] == ["v=spf1 include:_spf.example.com ~all"]
        assert data["dmarc_policy"] == "reject"
        assert data["emails_detected"] is True
        assert data["errors"] == {}
        assert data["resolver_nameservers"] == ["127.0.0.53"]
        assert result.summary.startswith("Records: A=1, MX=1, NS=1, TXT=1, CAA=1, DS=1, DMARC=1 |")
        assert "findings: 0" in result.summary

    def test_missing_hygiene_records_produce_findings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if qname == "example.com" and rdtype == "A":
                return ["203.0.113.5"], None
            if qname == "example.com" and rdtype == "TXT":
                return ["some-verification=abc"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "success"
        titles = {finding.title: finding for finding in result.findings}
        assert set(titles) == {
            "No SPF record found",
            "No DMARC record found",
            "No CAA record found",
            "No DS record found (DNSSEC not delegated)",
        }
        assert titles["No SPF record found"].severity == "low"
        assert "TXT records: some-verification=abc" in titles["No SPF record found"].evidence
        assert titles["No DMARC record found"].target == "_dmarc.example.com"
        assert titles["No DMARC record found"].recommendation.startswith("Publish a DMARC record at _dmarc.example.com")
        assert titles["No CAA record found"].severity == "info"
        assert titles["No DS record found (DNSSEC not delegated)"].severity == "info"
        assert titles["No SPF record found"].metadata == {"has_mx": False}

    def test_multiple_spf_and_weak_dmarc_policies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        spf = ["v=spf1 include:a.example ~all", "v=spf1 include:b.example -all"]

        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if qname == "example.com":
                if rdtype == "TXT":
                    return spf, None
                if rdtype in {"A", "CAA", "DS", "MX"}:
                    return ["203.0.113.5"], None
            if qname == "_dmarc.example.com" and rdtype == "TXT":
                return ["v=DMARC1; p=none"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        by_title = {finding.title: finding for finding in result.findings}
        assert set(by_title) == {
            "Multiple SPF records found",
            "DMARC policy does not enforce rejection",
        }
        assert by_title["Multiple SPF records found"].severity == "medium"
        assert by_title["Multiple SPF records found"].metadata == {"spf_count": 2}
        assert by_title["DMARC policy does not enforce rejection"].severity == "low"
        assert by_title["DMARC policy does not enforce rejection"].metadata == {"policy": "none", "has_mx": True}
        assert result.data["dmarc_policy"] == "none"

        # Policy quarantine also actively protects mail, so it is accepted.
        def quarantine_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if qname == "example.com":
                if rdtype == "TXT":
                    return ["v=spf1 -all"], None
                if rdtype in {"A", "CAA", "DS"}:
                    return ["1"], None
            if qname == "_dmarc.example.com" and rdtype == "TXT":
                return ["v=DMARC1; p=quarantine"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", quarantine_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.finding_count == 0
        assert result.data["dmarc_policy"] == "quarantine"

    def test_dmarc_without_policy_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if qname == "example.com":
                if rdtype == "TXT":
                    return ["v=spf1 -all"], None
                if rdtype in {"A", "CAA", "DS"}:
                    return ["1"], None
            if qname == "_dmarc.example.com" and rdtype == "TXT":
                return ["v=DMARC1; rua=mailto:x@example.com"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        finding = next(f for f in result.findings if f.title == "DMARC policy does not enforce rejection")
        assert finding.severity == "info"
        assert finding.metadata["policy"] is None
        assert "missing" in finding.description

    def test_no_records_at_all(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(dns_module, "query_record", lambda *a, **k: ([], None))
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "success"
        assert [finding.title for finding in result.findings] == ["No DNS records returned for target"]
        assert result.findings[0].severity == "low"
        assert result.data["emails_detected"] is False
        assert result.summary.startswith("Records: none")

    def test_all_queries_failing_is_module_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(dns_module, "query_record", lambda *a, **k: ([], "timeout"))
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "error"
        assert result.error.startswith("All DNS queries failed")
        assert "timeout" in result.error
        assert result.summary == "DNS enumeration failed"
        assert result.finding_count == 0

    def test_single_query_exception_is_isolated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if rdtype == "A":
                raise RuntimeError("boom")
            if rdtype in {"TXT", "CAA", "DS"}:
                return ["x"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert result.status == "success"
        assert result.data["errors"]["a"] == "RuntimeError: boom"
        assert result.data["records"]["a"] == []
        assert "query errors: 1" in result.summary

    def test_missing_dnspython_module_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from core.exceptions import ConfigError

        monkeypatch.setattr(dns_module, "_DNS_AVAILABLE", False)
        with pytest.raises(ConfigError, match="dnspython"):
            DnsModule().run(make_ctx())  # type: ignore[arg-type]

    def test_result_is_serializable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_query(qname: str, rdtype: str, *, timeout: float = 10.0):
            if rdtype == "A":
                return ["203.0.113.5"], None
            return [], None

        monkeypatch.setattr(dns_module, "query_record", fake_query)
        result = DnsModule().run(make_ctx())  # type: ignore[arg-type]
        assert isinstance(result, ModuleResult)
        serialized = result.to_dict()
        assert serialized["module"] == "dns"
        assert serialized["status"] == "success"
        assert isinstance(serialized["data"]["records"], dict)
