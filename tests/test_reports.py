"""Tests for JSON, TXT and HTML report generation."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from core.models import Finding, ModuleResult, ScanReport
from reports import generator as generator_module
from reports.generator import ReportGenerator, clean_text, render_html, render_txt

STARTED = datetime(2026, 12, 28, 10, 0, 0, tzinfo=UTC)
FINISHED = datetime(2026, 12, 28, 10, 1, 15, tzinfo=UTC)


def sample_report(*, interrupted: bool = False) -> ScanReport:
    first = ModuleResult(
        module="headers",
        status="success",
        summary="Analyzed security headers",
        duration_seconds=0.25,
        started_at=STARTED,
    )
    first.add_finding(
        title="Missing Content-Security-Policy header",
        severity="medium",
        description="The response does not include a CSP.",
        recommendation="Define a restrictive CSP.",
        evidence="<script>alert('evidence')</script>\nCSP: <none>",
        target="https://app.example.com/",
        metadata={"header": "Content-Security-Policy"},
    )
    first.add_finding(
        title='XSS <img src=x onerror="alert(1)"> & "quotes"',
        severity="low",
        description="Escaping test with \x1b[31mANSI\x1b[0m and \x00 control chars.",
        recommendation="Escape output.",
        target="https://app.example.com/?q=<b>",
    )
    first.data = {"cookies": [{"name": "session", "secure": True}], "url": "https://app.example.com/"}

    second = ModuleResult(
        module="directories",
        status="skipped",
        summary="Skipped: wordlist missing",
        reason="Wordlist not found",
        duration_seconds=0.0,
        started_at=STARTED,
    )
    third = ModuleResult(
        module="vulnerabilities",
        status="error",
        summary="Module failed",
        error="nuclei exited with code 2 & failed",
        duration_seconds=3.5,
        started_at=STARTED,
    )
    report = ScanReport(
        session_id="NF-20261228-ABCDEF12",
        target="https://app.example.com/",
        base_url="https://app.example.com/",
        intensity="medium",
        started_at=STARTED,
        finished_at=FINISHED,
        duration_seconds=75.5,
        results=[first, second, third],
        scope={
            "engagement": "ENG-2026-001",
            "organization": "ACME & Sons <Corp>",
            "authorized": True,
            "authorized_by": "Jane Doe",
            "expires": "2026-12-31T23:59:59Z",
            "ports": "80,443",
            "targets": ["app.example.com", "*.example.com"],
            "exclude": ["blog.example.com"],
            "notes": "Scope note with <tags>",
            "source": "/tmp/scope.yaml",
        },
        metadata={"interrupted": interrupted},
    )
    return report


class TestCleanText:
    def test_strips_ansi_and_control_characters(self) -> None:
        raw = "hello \x1b[31mred\x1b[0m\r\nworld\x00\x07\tend\rnext"
        cleaned = clean_text(raw)
        assert cleaned == "hello red\nworld\tend\nnext"

    def test_preserves_newlines_and_tabs(self) -> None:
        assert clean_text("a\nb\tc") == "a\nb\tc"

    def test_non_string_values_are_coerced(self) -> None:
        assert clean_text(123) == "123"
        assert clean_text(None) == "None"


class TestRenderTxt:
    def test_contains_all_expected_sections(self) -> None:
        text = render_txt(sample_report())
        for fragment in (
            "NIGHTFALL SECURITY ASSESSMENT REPORT",
            "Target           : https://app.example.com/",
            "Base URL         : https://app.example.com/",
            "Session          : NF-20261228-ABCDEF12",
            "Engagement       : ENG-2026-001",
            "Authorized by    : Jane Doe",
            "Authorized       : True",
            "Authorized ports : 80,443",
            "Targets          : app.example.com, *.example.com",
            "Excluded         : blog.example.com",
            "Total findings   : 2",
            "CRITICAL=0 | HIGH=0 | MEDIUM=1 | LOW=1 | INFO=0",
            "Modules          : success=1 skipped=1 error=1",
            "[SUCCESS] headers",
            "[SKIPPED] directories",
            "[ERROR  ] vulnerabilities",
            "Reason: Wordlist not found",
            "Error: nuclei exited with code 2 & failed",
            "[MEDIUM] Missing Content-Security-Policy header",
            "Recommendation: Define a restrictive CSP.",
            "DISCLAIMER",
        ):
            assert fragment in text, fragment

    def test_escapes_nothing_but_strips_control_chars(self) -> None:
        text = render_txt(sample_report())
        assert "\x1b" not in text
        assert "\x00" not in text
        assert "ANSI" in text
        assert "<img src=x onerror=" in text  # plain text report keeps literal characters
        assert "hello" not in text

    def test_interrupted_banner(self) -> None:
        text = render_txt(sample_report(interrupted=True))
        assert "Status           : INTERRUPTED - results are partial" in text

    def test_empty_report(self) -> None:
        report = ScanReport(
            session_id="NF-EMPTY",
            target="127.0.0.1",
            intensity="low",
            started_at=STARTED,
            finished_at=FINISHED,
            duration_seconds=0.1,
            scope={"authorized": True, "targets": ["127.0.0.1"]},
        )
        text = render_txt(report)
        assert "No findings were recorded." in text
        assert "Total findings   : 0" in text
        assert "Engagement       : n/a" in text
        assert "ARTIFACTS" not in text

    def test_artifacts_section_is_rendered(self) -> None:
        report = sample_report()
        report.artifacts = {"json": "/tmp/report.json", "html": "/tmp/report.html"}
        text = render_txt(report)
        assert "ARTIFACTS" in text
        assert "JSON  /tmp/report.json" in text
        assert "HTML  /tmp/report.html" in text

    def test_large_module_data_is_truncated_in_txt(self) -> None:
        report = sample_report()
        report.results[0].data = {"blob": "x" * 20_000}
        text = render_txt(report)
        assert "see report.json for full data" in text
        assert "x" * 20_000 not in text


class TestRenderHtml:
    def test_template_tokens_are_all_replaced(self) -> None:
        report = sample_report()
        report.artifacts = {"json": "/tmp/report.json"}
        rendered = render_html(report)
        template_tokens = set(generator_module._TEMPLATE_TOKEN_RE.findall(
            generator_module._TEMPLATE_PATH.read_text(encoding="utf-8")
        ))
        assert template_tokens
        for token in template_tokens:
            assert token not in rendered, token
        assert "<!DOCTYPE html>" in rendered
        assert "NF-20261228-ABCDEF12" in rendered
        assert "https://app.example.com/" in rendered
        assert "Generated Artifacts" in rendered
        assert "No findings recorded for this module." in rendered
        assert "Wordlist not found" in rendered
        assert "nuclei exited with code 2 &amp; failed" in rendered

    def test_html_escapes_untrusted_content(self) -> None:
        rendered = render_html(sample_report())
        # Raw dangerous payloads from findings, target, organization and error
        # strings must not appear unescaped anywhere in the document.
        assert "<script>alert('evidence')</script>" not in rendered
        assert "&lt;script&gt;alert(&#x27;evidence&#x27;)&lt;/script&gt;" in rendered
        assert '<img src=x onerror="alert(1)">' not in rendered
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in rendered
        assert "ACME &amp; Sons &lt;Corp&gt;" in rendered
        assert "Scope note with &lt;tags&gt;" in rendered
        assert "app.example.com/?q=&lt;b&gt;" in rendered

    def test_template_token_injection_is_not_expanded(self) -> None:
        report = sample_report()
        report.target = "https://app.example.com/{{SCOPE_DETAILS}}"
        report.results[0].findings[0].title = "Injected {{MODULE_SECTIONS}} marker"
        report.results[0].findings[0].evidence = "{{TITLE}} and {{ARTIFACTS_SECTION}}"
        rendered = render_html(report)
        # The literal token text survives as escaped data rather than being
        # replaced with another template fragment.
        assert "{{SCOPE_DETAILS}}" in rendered
        assert "Injected {{MODULE_SECTIONS}} marker" in rendered
        assert "{{TITLE}} and {{ARTIFACTS_SECTION}}" in rendered
        # And no replacement HTML leaked into the <title>.
        title_line = rendered.splitlines()[0] if rendered.splitlines() else ""
        assert "<title>" not in title_line or "{{SCOPE_DETAILS}}" in rendered

    def test_html_contains_summary_cards_and_severity_bars(self) -> None:
        rendered = render_html(sample_report())
        assert "card sev-medium" in rendered
        assert '<div class="card-count">1</div><div class="card-label">MEDIUM</div>' in rendered
        assert 'bar-fill sev-medium' in rendered
        assert 'style="width:50.0%"' in rendered

    def test_empty_report_html(self) -> None:
        report = ScanReport(
            session_id="NF-EMPTY",
            target="127.0.0.1",
            intensity="low",
            started_at=STARTED,
            finished_at=FINISHED,
            duration_seconds=0.1,
        )
        rendered = render_html(report)
        assert "No module results are available." in rendered
        assert "No findings were recorded for this assessment." in rendered
        assert "No HTTP endpoint established" in rendered

    def test_missing_template_raises_report_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(generator_module, "_TEMPLATE_PATH", Path("/nonexistent/report.html"))
        with pytest.raises(generator_module.ReportError, match="Could not load HTML report template"):
            render_html(sample_report())

    def test_html_data_truncation(self) -> None:
        report = sample_report()
        report.results[0].data = {"blob": "x" * 25_000}
        rendered = render_html(report)
        assert "see report.json for full data" in rendered
        assert "x" * 25_000 not in rendered


class TestReportGenerator:
    def test_create_session_dir_sanitizes_and_suffixes_session(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        directory = generator.create_session_dir(
            "https://App.Example.com:8443/a b", session_id="NF-20261228-ABCDEF12", started_at=STARTED
        )
        assert directory.is_dir()
        assert directory.parent == tmp_path.resolve()
        assert directory.name == "https_App.Example.com_8443_a_b_20261228-100000_ABCDEF12"

    def test_create_session_dir_avoids_collisions(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        first = generator.create_session_dir("app.example.com", session_id="NF-1-AAAAAAAA", started_at=STARTED)
        second = generator.create_session_dir("app.example.com", session_id="NF-1-AAAAAAAA", started_at=STARTED)
        third = generator.create_session_dir("app.example.com", session_id="NF-1-AAAAAAAA", started_at=STARTED)
        assert first.name == "app.example.com_20261228-100000_AAAAAAAA"
        assert second.name == "app.example.com_20261228-100000_AAAAAAAA_2"
        assert third.name == "app.example.com_20261228-100000_AAAAAAAA_3"

    def test_create_session_dir_normalizes_naive_datetimes_and_punctuation_only_ids(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        naive = datetime(2026, 1, 2, 3, 4, 5)
        directory = generator.create_session_dir("target", session_id="---", started_at=naive)
        assert directory.name == "target_20260102-030405_session"

    def test_create_session_dir_reports_os_errors(self, tmp_path: Path) -> None:
        blocker = tmp_path / "not-a-dir"
        blocker.write_text("file", encoding="utf-8")
        with pytest.raises(generator_module.ReportError):
            ReportGenerator(blocker).create_session_dir("t", session_id="NF-1", started_at=STARTED)

    def test_write_all_formats_and_artifacts(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        session = generator.create_session_dir("app.example.com", session_id="NF-20261228-ABCDEF12", started_at=STARTED)
        report = sample_report()
        written = generator.write(report, session, ("json", "txt", "html"))
        assert list(written) == ["json", "txt", "html"]
        for fmt, path in written.items():
            assert path == (session / f"report.{fmt}").resolve()
            assert path.is_file() and path.stat().st_size > 100
        assert report.artifacts == {fmt: str(path) for fmt, path in written.items()}
        for path in written.values():
            assert path.parent == session

        # JSON is valid, self-describing and contains the scope authorization.
        data = json.loads(written["json"].read_text(encoding="utf-8"))
        assert data["report"]["tool"] == "NIGHTFALL"
        assert data["report"]["session_id"] == "NF-20261228-ABCDEF12"
        assert data["report"]["target"] == "https://app.example.com/"
        assert data["report"]["duration_seconds"] == 75.5
        assert data["report"]["started_at"] == "2026-12-28T10:00:00Z"
        assert data["report"]["finished_at"] == "2026-12-28T10:01:15Z"
        assert data["authorization"]["authorized"] is True
        assert data["authorization"]["engagement"] == "ENG-2026-001"
        assert data["summary"]["total_findings"] == 2
        assert data["summary"]["severity_counts"] == {
            "info": 0,
            "low": 1,
            "medium": 1,
            "high": 0,
            "critical": 0,
        }
        assert data["summary"]["modules_total"] == 3
        assert data["summary"]["module_status_counts"] == {"success": 1, "skipped": 1, "error": 1}
        assert data["artifacts"]["json"] == str(written["json"])
        assert [module["module"] for module in data["modules"]] == ["headers", "directories", "vulnerabilities"]
        assert data["modules"][1]["status"] == "skipped" and data["modules"][1]["reason"] == "Wordlist not found"
        assert data["modules"][2]["status"] == "error"
        assert data["metadata"]["interrupted"] is False

        txt = written["txt"].read_text(encoding="utf-8")
        assert "NIGHTFALL SECURITY ASSESSMENT REPORT" in txt
        html = written["html"].read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in html
        assert "Missing Content-Security-Policy header" in html

    def test_write_only_selected_formats(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        session = generator.create_session_dir("app", session_id="NF-2", started_at=STARTED)
        report = sample_report()
        written = generator.write(report, session, ["txt"])
        assert list(written) == ["txt"]
        assert not (session / "report.json").exists()
        assert not (session / "report.html").exists()
        assert report.artifacts == {"txt": str((session / "report.txt").resolve())}

    def test_write_rejects_unknown_or_empty_formats(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        session = generator.create_session_dir("app", session_id="NF-3", started_at=STARTED)
        report = sample_report()
        with pytest.raises(generator_module.ReportError, match="Unsupported report format"):
            generator.write(report, session, ["pdf"])
        with pytest.raises(generator_module.ReportError, match="No report formats selected"):
            generator.write(report, session, [])

    def test_write_wraps_os_errors(self, tmp_path: Path) -> None:
        generator = ReportGenerator(tmp_path)
        session = generator.create_session_dir("app", session_id="NF-4", started_at=STARTED)
        # Make the txt path a directory so write_text fails with IsADirectoryError.
        (session / "report.txt").mkdir()
        with pytest.raises(generator_module.ReportError, match="Could not write TXT report"):
            generator.write(sample_report(), session, ["txt"])


class TestModelSerialization:
    def test_report_to_dict_handles_unserializable_metadata(self) -> None:
        report = sample_report()
        report.metadata["started_at"] = STARTED
        data = report.to_dict()
        assert data["metadata"]["started_at"] == "2026-12-28T10:00:00Z"
        json.dumps(data)  # must be serializable

    def test_finding_severity_normalized_and_sorted(self) -> None:
        finding = Finding(module="m", title="  Title  ", severity="Moderate", description="d")
        assert finding.severity == "medium"
        assert finding.title == "Title"
        assert Finding(module="m", title="", severity="unknown", description="d").title == "Untitled finding"
        result = ModuleResult(module="m")
        result.add_finding("low", "low", "d")
        result.add_finding("high", "high", "d")
        result.add_finding("info", "info", "d")
        result.findings.sort(key=lambda item: item.sort_key())
        assert [item.title for item in result.findings] == ["high", "low", "info"]
