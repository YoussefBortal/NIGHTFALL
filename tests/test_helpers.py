"""Tests for dependency-free helpers in ``utils.helpers``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from utils.helpers import (
    complement_ranges,
    format_duration,
    intersect_ranges,
    isoformat_z,
    json_safe,
    load_wordlist,
    merge_ranges,
    parse_port_spec,
    port_in_ranges,
    random_label,
    ranges_count,
    ranges_to_spec,
    redact_command,
    slugify,
    truncate_text,
    utcnow,
)


class TestPortSpecs:
    def test_parse_single_ports_and_ranges(self) -> None:
        assert parse_port_spec("443,80,8000-8002") == [(80, 80), (443, 443), (8000, 8002)]

    def test_parse_merges_adjacent_and_overlapping(self) -> None:
        assert parse_port_spec("80-90,85-95,96,81") == [(80, 96)]

    def test_parse_accepts_ints_and_iterables(self) -> None:
        assert parse_port_spec(80) == [(80, 80)]
        assert parse_port_spec([80, "443,8443", "8000-8001"]) == [
            (80, 80),
            (443, 443),
            (8000, 8001),
            (8443, 8443),
        ]

    def test_parse_tolerates_surrounding_whitespace(self) -> None:
        assert parse_port_spec(" 80 , 443 - 445 ") == [(80, 80), (443, 445)]

    @pytest.mark.parametrize(
        "value",
        ["", "   ", ",", "abc", "0", "65536", "80-79", "80-", "-80", "80,,443x", "1.5", "80 443"],
    )
    def test_parse_rejects_invalid_specs(self, value: str) -> None:
        with pytest.raises(ValueError):
            parse_port_spec(value)

    def test_parse_rejects_booleans(self) -> None:
        with pytest.raises(ValueError):
            parse_port_spec(True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            parse_port_spec([80, False])  # type: ignore[list-item]

    def test_merge_ranges(self) -> None:
        assert merge_ranges([(100, 110), (1, 5), (6, 9), (105, 120)]) == [(1, 9), (100, 120)]
        assert merge_ranges([]) == []
        with pytest.raises(ValueError):
            merge_ranges([(10, 5)])

    def test_ranges_to_spec_and_count(self) -> None:
        assert ranges_to_spec([(443, 443), (80, 80), (81, 82)]) == "80-82,443"
        assert ranges_count([(80, 82), (443, 443), (8000, 8009)]) == 14

    def test_complement_ranges(self) -> None:
        assert complement_ranges([(80, 80), (443, 443)]) == [
            (1, 79),
            (81, 442),
            (444, 65535),
        ]
        assert complement_ranges([(1, 65535)]) == []
        assert complement_ranges([], low=1, high=10) == [(1, 10)]
        assert complement_ranges([(80, 90)], low=1, high=85) == [(1, 79)]

    def test_intersect_ranges(self) -> None:
        assert intersect_ranges([(1, 100), (200, 300)], [(50, 250)]) == [(50, 100), (200, 250)]
        assert intersect_ranges([(1, 10)], [(20, 30)]) == []
        assert intersect_ranges([], [(1, 10)]) == []

    def test_port_in_ranges(self) -> None:
        ranges = [(80, 80), (8000, 8100)]
        assert port_in_ranges(80, ranges)
        assert port_in_ranges(8050, ranges)
        assert not port_in_ranges(81, ranges)
        assert port_in_ranges(12345, None)


class TestWordlistsAndFormatting:
    def test_load_wordlist_ignores_comments_blanks_and_duplicates(self, tmp_path: Path) -> None:
        path = tmp_path / "words.txt"
        path.write_text("# comment\n\nalpha\nbeta\n\nalpha\ngamma\n# trailing\n", encoding="utf-8")
        assert load_wordlist(path) == ["alpha", "beta", "gamma"]
        assert load_wordlist(path, max_items=2) == ["alpha", "beta"]

    def test_bundled_wordlists_exist_and_are_usable(self) -> None:
        from core.config import default_wordlist

        for name in ("directories.txt", "subdomains.txt"):
            path = default_wordlist(name)
            assert path.is_file(), f"missing bundled wordlist {name}"
            entries = load_wordlist(path)
            assert len(entries) >= 50
            assert all(not entry.startswith("#") for entry in entries)
            assert len(entries) == len(set(entries)), f"duplicate entries in {name}"

    def test_slugify(self) -> None:
        assert slugify("https://Example.com:8443/a b") == "https_Example.com_8443_a_b"
        assert slugify("app.example.com") == "app.example.com"
        assert slugify("///") == "target"
        assert len(slugify("a" * 200, max_length=20)) <= 20

    def test_truncate_text(self) -> None:
        assert truncate_text("short", 10) == "short"
        assert truncate_text("abcdefghij", 10) == "abcdefghij"
        cut = truncate_text("abcdefghijklmnopqrstuvwxyz", 25)
        assert len(cut) == 25
        assert cut.endswith("... [truncated]")
        # Limits shorter than the suffix still return the suffix only.
        assert truncate_text("abcdefghijklmnopqrstuvwxyz", 5) == "... [truncated]"
        assert truncate_text("anything", 0) == "anything"

    def test_format_duration(self) -> None:
        assert format_duration(0.25) == "250 ms"
        assert format_duration(2) == "2.00 s"
        assert format_duration(75.5) == "1m 15.5s"
        assert format_duration(-3) == "0 ms"

    def test_utcnow_and_isoformat_z(self) -> None:
        now = utcnow()
        assert now.tzinfo is not None
        assert now.utcoffset() == timedelta(0)
        assert isoformat_z(None) is None
        assert isoformat_z(datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)) == "2026-01-02T03:04:05Z"
        # Naive datetimes are treated as UTC; other offsets are converted.
        assert isoformat_z(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05Z"
        plus_two = timezone(timedelta(hours=2))
        assert isoformat_z(datetime(2026, 1, 2, 5, 4, 5, tzinfo=plus_two)) == "2026-01-02T03:04:05Z"

    def test_redact_command_masks_dash_dash_token_and_secret_substrings(self) -> None:
        command = [
            "wpscan",
            "--url",
            "https://example.com/?token=SECRET123",
            "--api-token",
            "SECRET123",
        ]
        sanitized = redact_command(command, secrets=["SECRET123"])
        assert sanitized == [
            "wpscan",
            "--url",
            "https://example.com/?token=<redacted>",
            "--api-token",
            "<redacted>",
        ]
        assert redact_command(["tool", "-token", "abc"]) == ["tool", "-token", "<redacted>"]
        assert redact_command(["tool", "--token", "abc"]) == ["tool", "--token", "<redacted>"]
        assert redact_command(["tool", "--api-token"]) == ["tool", "--api-token"]

    def test_random_label_is_dns_safe(self) -> None:
        label = random_label("nightfall-baseline")
        assert label.startswith("nightfall-baseline-")
        suffix = label.rsplit("-", 1)[1]
        assert len(suffix) == 12
        assert all(char in "0123456789abcdef" for char in suffix)
        assert random_label() != random_label()

    def test_json_safe(self) -> None:
        class Custom:
            def __str__(self) -> str:
                return "custom-value"

        value = {
            "when": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
            "path": Path("/tmp/example"),
            "items": {3, 1},
            "nested": [1, "two", None, True, Custom()],
        }
        safe = json_safe(value)
        assert safe["when"] == "2026-01-02T03:04:05Z"
        assert safe["path"] == "/tmp/example"
        assert sorted(safe["items"]) == [1, 3]
        assert safe["nested"] == [1, "two", None, True, "custom-value"]
        assert isinstance(safe["nested"], list)
        assert isinstance(safe["items"], list)
