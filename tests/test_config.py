"""Tests for scan configuration, intensity profiles and option parsers."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.config import (
    ALL_FORMATS,
    ALL_MODULES,
    MODULE_DESCRIPTIONS,
    MODULE_TOOLS,
    PROFILES,
    Intensity,
    ScanConfig,
    default_wordlist,
    parse_formats,
    parse_modules,
    parse_tags,
    profile_for,
)
from core.exceptions import ConfigError


def valid_config(**overrides) -> ScanConfig:
    values = {
        "target": "example.com",
        "scope_path": Path("scope.yaml"),
    }
    values.update(overrides)
    return ScanConfig(**values)


class TestIntensityProfiles:
    @pytest.mark.parametrize(
        ("intensity", "timeout", "tool_timeout", "workers", "rate", "concurrency", "timing", "top"),
        [
            ("low", 5.0, 180.0, 4, 10, 10, "T2", 100),
            ("medium", 10.0, 300.0, 8, 30, 25, "T3", 1000),
            ("high", 15.0, 600.0, 16, 100, 50, "T4", None),
        ],
    )
    def test_profile_values(self, intensity, timeout, tool_timeout, workers, rate, concurrency, timing, top) -> None:
        profile = profile_for(intensity)
        assert profile.name == intensity
        assert profile.timeout == timeout
        assert profile.tool_timeout == tool_timeout
        assert profile.workers == workers
        assert profile.nuclei_rate_limit == rate
        assert profile.nuclei_concurrency == concurrency
        assert profile.nmap_timing == timing
        assert profile.nmap_top_ports == top
        assert profile.description

    def test_profile_lookup_accepts_enum_and_case_insensitive_string(self) -> None:
        assert profile_for(Intensity.LOW) is PROFILES[Intensity.LOW]
        assert profile_for("HIGH") is PROFILES[Intensity.HIGH]

    def test_unknown_profile_is_rejected(self) -> None:
        with pytest.raises(ConfigError, match="Unknown intensity"):
            profile_for("extreme")

    def test_catalogue_metadata_is_complete(self) -> None:
        assert ALL_MODULES == (
            "recon",
            "dns",
            "subdomains",
            "ports",
            "technologies",
            "headers",
            "directories",
            "vulnerabilities",
        )
        assert set(MODULE_DESCRIPTIONS) == set(ALL_MODULES)
        assert set(MODULE_TOOLS) == set(ALL_MODULES)
        assert MODULE_TOOLS["ports"] == ("nmap",)
        assert "nikto" in MODULE_TOOLS["vulnerabilities"]


class TestParsers:
    def test_parse_modules_all_and_default(self) -> None:
        assert parse_modules(None) == ALL_MODULES
        assert parse_modules("all") == ALL_MODULES
        assert parse_modules("ALL") == ALL_MODULES

    def test_parse_modules_returns_canonical_order(self) -> None:
        assert parse_modules("headers,recon") == ("recon", "headers")
        assert parse_modules("vulnerabilities, directories ,recon") == (
            "recon",
            "directories",
            "vulnerabilities",
        )
        assert parse_modules("recon recon") == ("recon",)
        assert parse_modules(["headers", "dns"]) == ("dns", "headers")

    @pytest.mark.parametrize("value", ["", "   ", ",", ["headers", "headers"]])
    def test_parse_modules_accepts_duplicate_iterables(self, value) -> None:
        if isinstance(value, list):
            assert parse_modules(value) == ("headers",)
        else:
            with pytest.raises(ConfigError):
                parse_modules(value)

    @pytest.mark.parametrize("value", ["all,recon", "recon,unknown", "unknown", ["all", "recon"]])
    def test_parse_modules_rejects_invalid_combinations(self, value) -> None:
        with pytest.raises(ConfigError):
            parse_modules(value)

    def test_parse_formats(self) -> None:
        assert parse_formats("all") == ALL_FORMATS
        assert parse_formats("ALL") == ALL_FORMATS
        assert parse_formats("html,json") == ("json", "html")
        assert parse_formats(["txt", "json", "txt"]) == ("json", "txt")

    @pytest.mark.parametrize("value", ["", ",", "pdf", "all,json", "json,xml", []])
    def test_parse_formats_rejects_invalid(self, value) -> None:
        with pytest.raises(ConfigError):
            parse_formats(value)

    def test_parse_tags(self) -> None:
        assert parse_tags(None) == ()
        assert parse_tags("") == ()
        assert parse_tags("http, tech,http") == ("http", "tech")
        assert parse_tags("CVE 2024") == ("cve", "2024")
        assert parse_tags(["exposure", "Exposure"]) == ("exposure",)
        assert parse_tags("cve-2024_01") == ("cve-2024_01",)

    @pytest.mark.parametrize("value", ["bad tag!", "UPPER,CVE", "a;b", "-leading", "under_score"])
    def test_parse_tags_rejects_or_normalizes(self, value: str) -> None:
        if value in {"UPPER,CVE", "under_score"}:
            # Uppercase is lowercased; underscores are allowed by the tag grammar.
            assert parse_tags(value)
        else:
            with pytest.raises(ConfigError):
                parse_tags(value)


class TestScanConfigValidation:
    def test_defaults_validate_and_normalize(self) -> None:
        config = valid_config()
        config.validate()
        assert config.intensity is Intensity.MEDIUM
        assert config.timeout == 10.0
        assert config.tool_timeout == 300.0
        assert config.workers == 8
        assert config.modules == ALL_MODULES
        assert config.formats == ALL_FORMATS
        assert config.enable_nikto is False
        assert config.enable_wpscan is False
        assert config.verify_tls is True
        assert config.quiet is False

    def test_string_intensity_is_normalized(self) -> None:
        config = valid_config(
            intensity="high",  # type: ignore[arg-type]
            timeout=1.5,
            tool_timeout=30.0,
            workers=2,
            modules=("recon",),
            formats=("json",),
            ports="80,443,8000-8100",
            nuclei_tags=("cve", "exposure"),
        )
        config.validate()
        assert config.intensity is Intensity.HIGH
        assert config.timeout == 1.5

    def test_existing_wordlists_and_templates_are_accepted(self, tmp_path: Path) -> None:
        wordlist = tmp_path / "words.txt"
        wordlist.write_text("admin\n", encoding="utf-8")
        templates = tmp_path / "templates"
        templates.mkdir()
        config = valid_config(
            dir_wordlist=wordlist,
            subdomain_wordlist=str(wordlist),  # str paths are expanded
            nuclei_templates=templates,
            wpscan_token="secret",
            verify_tls=False,
            max_redirects=0,
            max_body_bytes=1024,
        )
        config.validate()
        assert config.wpscan_token == "secret"
        assert "secret" not in repr(config)

    @pytest.mark.parametrize(
        "overrides",
        [
            {"target": ""},
            {"target": "   "},
            {"target": None},
            {"intensity": "extreme"},
            {"timeout": 0},
            {"timeout": 0.09},
            {"timeout": 600.1},
            {"timeout": True},
            {"timeout": float("nan")},
            {"timeout": float("inf")},
            {"timeout": "10"},
            {"tool_timeout": 4.9},
            {"tool_timeout": 7200.1},
            {"tool_timeout": True},
            {"workers": 0},
            {"workers": 65},
            {"workers": True},
            {"workers": 4.5},
            {"nuclei_rate_limit": 0},
            {"nuclei_rate_limit": 1001},
            {"nuclei_rate_limit": True},
            {"nuclei_concurrency": 0},
            {"nuclei_concurrency": 201},
            {"nuclei_concurrency": True},
            {"modules": ()},
            {"modules": ("bogus",)},
            {"formats": ()},
            {"formats": ("pdf",)},
            {"ports": "not-a-port"},
            {"ports": "80-70"},
            {"nuclei_tags": ("bad tag!",)},
            {"dir_wordlist": "/nonexistent/nightfall-words.txt"},
            {"subdomain_wordlist": "/nonexistent/nightfall-subs.txt"},
            {"nuclei_templates": "/nonexistent/nightfall-templates"},
            {"user_agent": ""},
            {"user_agent": "   "},
            {"max_redirects": -1},
            {"max_redirects": 21},
            {"max_redirects": True},
            {"max_body_bytes": 1023},
            {"max_body_bytes": True},
            {"output_dir": None},
        ],
    )
    def test_invalid_configuration_is_rejected(self, overrides: dict) -> None:
        with pytest.raises(ConfigError):
            valid_config(**overrides).validate()

    def test_boundary_values_are_accepted(self) -> None:
        config = valid_config(
            timeout=0.1,
            tool_timeout=5.0,
            workers=1,
            nuclei_rate_limit=1,
            nuclei_concurrency=1,
            max_redirects=0,
            max_body_bytes=1024,
        )
        config.validate()
        config = valid_config(
            timeout=600.0,
            tool_timeout=7200.0,
            workers=64,
            nuclei_rate_limit=1000,
            nuclei_concurrency=200,
            max_redirects=20,
        )
        config.validate()

    def test_default_wordlists_are_bundled(self) -> None:
        directories = default_wordlist("directories.txt")
        subdomains = default_wordlist("subdomains.txt")
        assert directories.is_file() and subdomains.is_file()
        assert directories.parent == subdomains.parent
        assert default_wordlist("missing.txt").name == "missing.txt"
