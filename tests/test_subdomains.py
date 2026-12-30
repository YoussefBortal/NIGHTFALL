"""Tests for subdomain enumeration with mocked DNS resolution (no network)."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import build_scope_data

import modules.subdomains as subdomain_module
from core.config import ScanConfig
from core.exceptions import ConfigError
from core.scope import Scope
from core.validator import validate_target
from modules.subdomains import SubdomainModule, resolve_host_ips


class _FakeAnswer(list):
    def __init__(self, values=(), rrset=True) -> None:
        super().__init__(values)
        self.rrset = object() if rrset else None


class _FakeResolver:
    behaviour: dict[tuple[str, str], object] = {}

    def __init__(self, configure: bool = True) -> None:
        self.timeout = 0
        self.lifetime = 0

    def resolve(self, host: str, rdtype: str, **kwargs: object) -> object:
        outcome = _FakeResolver.behaviour.get((host, rdtype))
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome is None:
            return _FakeAnswer([], rrset=False)
        return _FakeAnswer(outcome)


@pytest.fixture
def fake_resolver(monkeypatch: pytest.MonkeyPatch):
    _FakeResolver.behaviour = {}
    monkeypatch.setattr(subdomain_module.dns.resolver, "Resolver", _FakeResolver)
    return _FakeResolver


def make_ctx(
    tmp_path: Path,
    wordlist_entries: str,
    *,
    target: str = "example.com",
    targets: list[str] | None = None,
    exclude: list[str] | None = None,
    timeout: float = 2.0,
    workers: int = 4,
):
    wordlist = tmp_path / "subdomains.txt"
    wordlist.write_text(wordlist_entries, encoding="utf-8")
    config = ScanConfig(
        target=target,
        scope_path=tmp_path / "scope.yaml",
        subdomain_wordlist=wordlist,
        timeout=timeout,
        workers=workers,
        output_dir=tmp_path / "results",
    )
    config.validate()
    scope = Scope.from_dict(
        build_scope_data(
            targets=targets or ["example.com", "*.example.com"],
            exclude=exclude or [],
            ports="80,443",
        )
    )
    return SimpleNamespace(
        config=config,
        target=validate_target(target),
        scope=scope,
        logger=logging.getLogger("test.subdomains"),
        module_logger=lambda name: logging.getLogger(f"test.subdomains.{name}"),
        workers=workers,
    )


class TestResolveHostIps:
    def test_ipv4_answer_short_circuits_aaaa(self, fake_resolver) -> None:
        fake_resolver.behaviour[("www.example.com", "A")] = ["203.0.113.10"]
        ips, error = resolve_host_ips("www.example.com", timeout=2)
        assert ips == ["203.0.113.10"]
        assert error is None

    def test_nxdomain_breaks_and_returns_empty(self, fake_resolver) -> None:
        fake_resolver.behaviour[("missing.example.com", "A")] = subdomain_module.dns.resolver.NXDOMAIN()
        assert resolve_host_ips("missing.example.com") == ([], None)

    def test_no_answer_a_falls_through_to_aaaa(self, fake_resolver) -> None:
        fake_resolver.behaviour[("v6.example.com", "A")] = subdomain_module.dns.resolver.NoAnswer()
        fake_resolver.behaviour[("v6.example.com", "AAAA")] = ["2001:db8::1"]
        assert resolve_host_ips("v6.example.com") == (["2001:db8::1"], None)

    def test_no_records_at_all(self, fake_resolver) -> None:
        assert resolve_host_ips("empty.example.com") == ([], None)

    def test_errors_are_returned_when_no_ips(self, fake_resolver) -> None:
        fake_resolver.behaviour[("ns.example.com", "A")] = subdomain_module.dns.resolver.NoNameservers()
        assert resolve_host_ips("ns.example.com") == ([], "no nameservers")
        fake_resolver.behaviour[("slow.example.com", "A")] = subdomain_module.dns.exception.Timeout()
        assert resolve_host_ips("slow.example.com") == ([], "timeout")
        fake_resolver.behaviour[("weird.example.com", "A")] = subdomain_module.dns.exception.DNSException("x")
        assert resolve_host_ips("weird.example.com") == ([], "DNSException")

    def test_partial_error_does_not_discard_aaaa_results(self, fake_resolver) -> None:
        # NoAnswer on A is not an error; AAAA answer is still returned.
        fake_resolver.behaviour[("mixed.example.com", "A")] = subdomain_module.dns.resolver.NoAnswer()
        fake_resolver.behaviour[("mixed.example.com", "AAAA")] = ["2001:db8::2"]
        ips, error = resolve_host_ips("mixed.example.com")
        assert ips == ["2001:db8::2"]
        assert error is None

    def test_missing_dnspython_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(subdomain_module, "_DNS_AVAILABLE", False)
        with pytest.raises(ConfigError, match="dnspython"):
            resolve_host_ips("www.example.com")


class TestSubdomainModule:
    def test_ip_target_is_skipped(self, tmp_path) -> None:
        ctx = make_ctx(tmp_path, "www\n", target="127.0.0.1", targets=["127.0.0.1"])
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert "IP address" in result.reason

    def test_without_wildcard_scope_is_skipped(self, tmp_path) -> None:
        ctx = make_ctx(tmp_path, "www\n", targets=["example.com"])
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "skipped"
        assert "not authorized by the scope" in result.reason
        assert "*.example.com" in result.reason
        assert "wildcard scope" in result.summary

    def test_wildcard_without_listed_apex_is_skipped(self, tmp_path) -> None:
        ctx = make_ctx(tmp_path, "www\n", targets=["*.example.com"])
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "skipped"

    def test_missing_dnspython_errors_after_scope_check(self, tmp_path, monkeypatch) -> None:
        ctx = make_ctx(tmp_path, "www\n")
        monkeypatch.setattr(subdomain_module, "_DNS_AVAILABLE", False)
        with pytest.raises(ConfigError, match="dnspython"):
            SubdomainModule().run(ctx)  # type: ignore[arg-type]

    def test_enumeration_filters_wildcards_and_out_of_scope(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        wordlist = "# labels\nwww\nwild\nempty\nerror\nexcluded\nbad label\n*.bad\nhttp://x\nwww\n"
        ctx = make_ctx(
            tmp_path,
            wordlist,
            exclude=["excluded.example.com", "bad.example.com"],
        )
        calls: list[str] = []

        def fake_resolve(host: str, *, timeout: float = 5.0):
            calls.append(host)
            if host.startswith("nightfall-wildcard-"):
                return ["203.0.113.99"], None
            if host == "www.example.com":
                return ["203.0.113.10", "203.0.113.10"], None
            if host == "wild.example.com":
                return ["203.0.113.99"], None
            if host == "empty.example.com":
                return [], None
            if host == "error.example.com":
                return [], "timeout"
            raise AssertionError(f"unexpected lookup for {host}")

        monkeypatch.setattr(subdomain_module, "resolve_host_ips", fake_resolve)
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]

        assert result.status == "success"
        # Three random wildcard probes plus the in-scope candidates; the
        # excluded and malformed labels were never resolved.
        wildcard_calls = [host for host in calls if host.startswith("nightfall-wildcard-")]
        assert len(wildcard_calls) == 3
        assert all(host.endswith(".example.com") for host in wildcard_calls)
        assert "excluded.example.com" not in calls
        assert "bad.example.com" not in calls
        assert calls.count("www.example.com") == 1

        data = result.data
        assert data["domain"] == "example.com"
        assert data["wordlist_entries"] == 8  # comment and duplicate ignored by loader
        assert data["candidates"] == 4  # www, wild, empty, error
        assert data["resolved_subdomains"] == 1
        assert data["subdomains"] == [
            {
                "label": "www",
                "subdomain": "www.example.com",
                "ips": ["203.0.113.10"],
                "wildcard_overlap": False,
            }
        ]
        assert data["wildcard_detected"] is True
        assert data["wildcard_ips"] == ["203.0.113.99"]
        assert data["wildcard_filtered"] == 1
        assert data["scope_filtered"] == 1  # excluded.example.com is excluded by name
        # Entries rejected during validation: "bad label" fails canonicalization,
        # "*.bad" contains "*" and "http://x" contains "://".
        assert data["invalid_entries"] == 3
        assert data["errors"] == ["error.example.com: timeout"]

        titles = [finding.title for finding in result.findings]
        assert "Subdomain discovered: www.example.com" in titles
        assert "Wildcard DNS detected for *.example.com" in titles
        assert len(result.findings) == 2
        www_finding = next(f for f in result.findings if f.title == "Subdomain discovered: www.example.com")
        assert www_finding.severity == "info"
        assert www_finding.target == "www.example.com"
        assert www_finding.evidence == "Resolved addresses: 203.0.113.10"
        assert www_finding.metadata["label"] == "www"

        assert result.summary.startswith("Found 1 subdomain(s) from 4 candidate(s)")
        assert "wildcard DNS 203.0.113.99 (filtered 1)" in result.summary
        assert "scope-filtered: 1" in result.summary
        assert "lookup errors: 1" in result.summary

    def test_no_wildcard_no_findings(self, tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
        ctx = make_ctx(tmp_path, "www\nmissing\n")

        def fake_resolve(host: str, *, timeout: float = 5.0):
            if host == "www.example.com":
                return ["203.0.113.10"], None
            return [], None

        monkeypatch.setattr(subdomain_module, "resolve_host_ips", fake_resolve)
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "success"
        assert result.data["wildcard_detected"] is False
        assert result.data["resolved_subdomains"] == 1
        assert len(result.findings) == 1
        assert "Wildcard DNS" not in result.summary

    def test_wildcard_probe_skipped_when_scope_excludes_probe_label(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A wildcard exclusion that also blocks the synthetic probe labels
        # prevents the baseline from running, while the initial scope
        # authorization check still allows enumeration because the specific
        # probe label is not excluded by name.
        ctx = make_ctx(tmp_path, "www\n")
        assert ctx.scope.can_enumerate_subdomains("example.com")
        calls: list[str] = []

        def fake_resolve(host: str, *, timeout: float = 5.0):
            calls.append(host)
            if host.startswith("nightfall-wildcard-"):
                raise AssertionError("probe label should have failed the scope check")
            if host == "www.example.com":
                return ["203.0.113.10"], None
            return [], None

        # Exclude the wildcard probe prefix by rewriting the scope rules: the
        # probe is checked with is_host_allowed(), so block it there directly.
        original = ctx.scope.is_host_allowed
        monkeypatch.setattr(
            ctx.scope,
            "is_host_allowed",
            lambda host: False if host.startswith("nightfall-wildcard-") else original(host),
        )
        monkeypatch.setattr(subdomain_module, "resolve_host_ips", fake_resolve)
        result = SubdomainModule().run(ctx)  # type: ignore[arg-type]
        assert result.status == "success"
        assert not any(host.startswith("nightfall-wildcard-") for host in calls)
        assert result.data["wildcard_detected"] is False
        assert result.data["resolved_subdomains"] == 1

    def test_missing_and_empty_wordlists(self, tmp_path) -> None:
        ctx = make_ctx(tmp_path, "www\n")
        ctx.config.subdomain_wordlist = tmp_path / "does-not-exist.txt"
        with pytest.raises(ConfigError, match="Subdomain wordlist not found"):
            SubdomainModule().run(ctx)  # type: ignore[arg-type]

        empty = tmp_path / "empty.txt"
        empty.write_text("# nothing here\n\n", encoding="utf-8")
        ctx.config.subdomain_wordlist = empty
        with pytest.raises(ConfigError, match="Subdomain wordlist is empty"):
            SubdomainModule().run(ctx)  # type: ignore[arg-type]
