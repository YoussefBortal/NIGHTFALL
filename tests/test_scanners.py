"""Tests for external scanner wrappers, command construction and parsers."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import scanners.base as base
from core.exceptions import ScannerError, ScannerNotApplicable, ToolNotFoundError
from scanners.nmap import NmapScanner, parse_nmap_xml
from scanners.nikto import (
    SAFE_NIKTO_TUNING,
    NiktoScanner,
    infer_nikto_severity,
    parse_nikto_json,
)
from scanners.nuclei import (
    DEFAULT_EXCLUDE_TAGS,
    NucleiScanner,
    normalize_nuclei_record,
    parse_nuclei_jsonl,
)
from scanners.wpscan import (
    WPScanScanner,
    cvss_to_severity,
    parse_wpscan_json,
)

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -Pn -sT">
  <host starttime="1" endtime="2">
    <status state="down" reason="no-response"/>
    <address addr="192.0.2.1" addrtype="ipv4"/>
    <ports/>
  </host>
  <host starttime="1" endtime="2">
    <status state="up" reason="syn-ack"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example Vendor"/>
    <hostnames>
      <hostname name="localhost" type="PTR"/>
      <hostname name="localhost" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack" reason_ttl="0"/>
        <service name="ssh" product="OpenSSH" version="9.6" extrainfo="Ubuntu" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:9.6</cpe>
          <cpe>cpe:/o:linux:linux_kernel</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset" reason_ttl="0"/>
        <service name="http" method="table" conf="3"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered" reason="no-response"/>
      </port>
      <port protocol="tcp" portid="not-a-port">
        <state state="open"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNmap:
    def test_parse_xml_prefers_up_host_and_extracts_everything(self) -> None:
        parsed = parse_nmap_xml(NMAP_XML)
        assert parsed["state"] == "up"
        assert parsed["addresses"] == [
            {"addr": "127.0.0.1", "type": "ipv4"},
            {"addr": "00:11:22:33:44:55", "type": "mac", "vendor": "Example Vendor"},
        ]
        assert parsed["hostnames"] == ["localhost"]
        ports = parsed["ports"]
        assert [port.port for port in ports] == [22, 80, 443]
        ssh, http, filtered = ports
        assert (ssh.state, ssh.service, ssh.product, ssh.version, ssh.extrainfo, ssh.reason) == (
            "open",
            "ssh",
            "OpenSSH",
            "9.6",
            "Ubuntu",
            "syn-ack",
        )
        assert ssh.cpe == ["cpe:/a:openbsd:openssh:9.6", "cpe:/o:linux:linux_kernel"]
        assert (http.state, http.service, http.product, http.reason) == ("closed", "http", "", "reset")
        assert (filtered.state, filtered.service, filtered.reason) == ("filtered", "", "no-response")
        assert ssh.to_dict()["port"] == 22

    def test_parse_xml_without_up_host_falls_back_to_first(self) -> None:
        parsed = parse_nmap_xml(
            "<nmaprun><host><status state=\"down\"/><ports/></host></nmaprun>"
        )
        assert parsed["state"] == "down"
        assert parsed["ports"] == []

    @pytest.mark.parametrize("text", ["", "   ", "not xml", "<nmaprun>", "<nmaprun></nmaprun>"])
    def test_parse_xml_rejects_invalid_or_empty(self, text: str) -> None:
        with pytest.raises(ScannerError):
            parse_nmap_xml(text)

    def test_build_command_defaults_and_options(self) -> None:
        scanner = NmapScanner()
        command = scanner.build_command("127.0.0.1", port_args=["-p", "80,443"])
        assert command[:4] == ["nmap", "-Pn", "-sT", "--reason"]
        assert "-sV" in command and "--version-light" in command
        assert "-T3" in command
        assert command[command.index("--host-timeout") + 1] == "300s"
        assert command[-5:] == ["-p", "80,443", "-oX", "-", "127.0.0.1"]
        # IPv6, disabled service detection, custom timing.
        v6 = scanner.build_command(
            "::1",
            port_args=["--top-ports", "10"],
            timing="T4",
            tool_timeout=180.4,
            service_detection=False,
            ipv6=True,
        )
        assert "-6" in v6
        assert "-sV" not in v6
        assert "-T4" in v6
        assert v6[v6.index("--host-timeout") + 1] == "180s"
        assert v6[v6.index("--top-ports") + 1] == "10"
        assert v6[-1] == "::1"

    @pytest.mark.parametrize("timing", ["T-1", "fast", "", "T5x"])
    def test_build_command_rejects_invalid_timing(self, timing: str) -> None:
        with pytest.raises(ScannerError):
            NmapScanner().build_command("127.0.0.1", port_args=["-p", "80"], timing=timing)

    def test_scan_parses_xml_and_redacts_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_run(command, *, timeout, **kwargs):
            captured["command"] = command
            captured["timeout"] = timeout
            return base.CommandResult(
                command=list(command),
                returncode=0,
                stdout=NMAP_XML,
                stderr="",
                duration_seconds=0.5,
            )

        monkeypatch.setattr("scanners.nmap.run_command", fake_run)
        result = NmapScanner().scan("127.0.0.1", port_args=["-p", "22,80,443"], tool_timeout=60)
        assert result.state == "up"
        assert result.host == "127.0.0.1"
        assert [port.port for port in result.ports] == [22, 80, 443]
        assert result.returncode == 0
        assert result.warning == ""
        assert result.duration_seconds == 0.5
        assert captured["timeout"] == 75.0
        assert result.command[0] == "nmap"
        assert result.to_dict()["warning"] is None

    def test_scan_nonzero_exit_with_xml_sets_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "scanners.nmap.run_command",
            lambda command, **_: base.CommandResult(list(command), 1, NMAP_XML, "some warning", 0.1),
        )
        result = NmapScanner().scan("127.0.0.1", port_args=["-p", "22"])
        assert result.warning == "some warning"
        assert result.state == "up"

    def test_scan_success_without_xml_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "scanners.nmap.run_command",
            lambda command, **_: base.CommandResult(list(command), 0, "", "", 0.1),
        )
        with pytest.raises(ScannerError):
            NmapScanner().scan("127.0.0.1", port_args=["-p", "22"])

    def test_scan_failure_includes_stderr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "scanners.nmap.run_command",
            lambda command, **_: base.CommandResult(list(command), 2, "", "boom details", 0.1),
        )
        with pytest.raises(ScannerError, match="exit code 2: boom details"):
            NmapScanner().scan("127.0.0.1", port_args=["-p", "22"])

    def test_availability_uses_which(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("scanners.nmap.shutil.which", lambda name: "/usr/bin/nmap")
        assert NmapScanner.is_available()
        monkeypatch.setattr("scanners.nmap.shutil.which", lambda name: None)
        assert not NmapScanner.is_available()


class TestCommandRunner:
    def test_require_tool_missing_has_install_hint(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(base.shutil, "which", lambda name: None)
        with pytest.raises(ToolNotFoundError) as excinfo:
            base.require_tool("nmap")
        assert "apt install nmap" in str(excinfo.value)
        with pytest.raises(ToolNotFoundError) as excinfo:
            base.require_tool("custom-tool")
        assert "custom-tool" in str(excinfo.value)
        assert base.tool_available("anything") is False

    def test_run_command_executes_without_shell_and_redacts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_subprocess(command, **kwargs):
            captured["command"] = command
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(command, 0, stdout="out", stderr="err")

        monkeypatch.setattr(base.shutil, "which", lambda name: f"/opt/bin/{name}")
        monkeypatch.setattr(base.subprocess, "run", fake_subprocess)
        result = base.run_command(
            ["tool", "--api-token", "TOPSECRET", "--flag"],
            timeout=12,
            cwd=Path("/tmp"),
            env={"EXTRA": "1"},
            secrets=["TOPSECRET"],
        )
        assert captured["command"] == ["/opt/bin/tool", "--api-token", "TOPSECRET", "--flag"]
        kwargs = captured["kwargs"]
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["timeout"] == 12
        assert kwargs["check"] is False
        assert kwargs["cwd"] == "/tmp"
        assert kwargs["env"]["EXTRA"] == "1"
        assert kwargs["env"]["NO_COLOR"] == "1"
        assert "TOPSECRET" not in " ".join(result.command)
        assert result.command == ["tool", "--api-token", "<redacted>", "--flag"]
        assert result.stdout == "out" and result.stderr == "err"
        assert result.returncode == 0

    def test_run_command_empty_command(self) -> None:
        with pytest.raises(ScannerError, match="Empty command"):
            base.run_command([], timeout=5)

    def test_run_command_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(base.shutil, "which", lambda name: "/usr/bin/tool")

        def fake_subprocess(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        monkeypatch.setattr(base.subprocess, "run", fake_subprocess)
        with pytest.raises(ScannerError, match="timed out after 5 seconds"):
            base.run_command(["tool"], timeout=5)

    def test_run_command_os_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(base.shutil, "which", lambda name: "/usr/bin/tool")

        def fake_subprocess(command, **kwargs):
            raise OSError("permission denied")

        monkeypatch.setattr(base.subprocess, "run", fake_subprocess)
        with pytest.raises(ScannerError, match="Could not execute 'tool': permission denied"):
            base.run_command(["tool"], timeout=5)


class TestNuclei:
    def test_parse_jsonl_skips_blank_and_reports_malformed(self) -> None:
        text = "\n".join(
            [
                "",
                "   ",
                json.dumps({"template-id": "one"}),
                "not json",
                json.dumps(["a", "list"]),
                json.dumps({"template-id": "two"}),
            ]
        )
        records, malformed = parse_nuclei_jsonl(text)
        assert [record["template-id"] for record in records] == ["one", "two"]
        assert malformed == 2
        assert parse_nuclei_jsonl("") == ([], 0)

    def test_normalize_record(self) -> None:
        record = {
            "template-id": "http-missing-hsts",
            "type": "http",
            "host": "https://app.example.com",
            "matched-at": "https://app.example.com/",
            "ip": "203.0.113.5",
            "matcher-name": "status",
            "extracted-results": ["value-one", "value-two"],
            "timestamp": "2026-01-01T00:00:00Z",
            "info": {
                "name": "Missing HSTS",
                "severity": "moderate",
                "description": "HSTS is missing.",
                "remediation": "Add the header.",
                "tags": ["http", "headers"],
                "reference": "https://example.com/ref",
                "classification": {"cve-id": ["CVE-2026-0001"]},
            },
        }
        finding = normalize_nuclei_record(record)
        assert finding["title"] == "Missing HSTS"
        assert finding["severity"] == "medium"
        assert finding["description"] == "HSTS is missing."
        assert finding["recommendation"] == "Add the header."
        assert finding["target"] == "https://app.example.com/"
        assert finding["evidence"] == (
            "Matched at: https://app.example.com/\n"
            "Extracted: value-one, value-two\n"
            "Matcher: status"
        )
        metadata = finding["metadata"]
        assert metadata["template_id"] == "http-missing-hsts"
        assert metadata["tags"] == ["http", "headers"]
        assert metadata["references"] == ["https://example.com/ref"]
        assert metadata["classification"] == {"cve-id": ["CVE-2026-0001"]}
        assert metadata["type"] == "http"
        assert metadata["matcher_name"] == "status"
        assert metadata["extracted_results"] == ["value-one", "value-two"]

    def test_normalize_record_minimal_defaults(self) -> None:
        finding = normalize_nuclei_record({"template-id": "tpl"})
        assert finding["title"] == "tpl"
        assert finding["severity"] == "info"
        assert finding["recommendation"] == ""
        assert finding["target"] == ""
        assert finding["evidence"] == ""
        assert "Nuclei template 'tpl' matched at the target." in finding["description"]

    def test_build_command_is_conservative(self, tmp_path: Path) -> None:
        command = NucleiScanner().build_command(
            "https://app.example.com/",
            output_path=tmp_path / "out.jsonl",
            tags=("cve", "exposure"),
            templates=tmp_path / "tpl",
            rate_limit=10,
            concurrency=5,
            timeout=10,
        )
        joined = " ".join(command)
        assert command[0] == "nuclei"
        assert command[command.index("-target") + 1] == "https://app.example.com/"
        assert "-jsonl" in command and "-silent" in command and "-nc" in command
        # Safety flags: no interactsh, no updates, no redirects, no DAST.
        for flag in ("-ni", "-duc", "-ot", "-or", "-dr"):
            assert flag in command
        assert "-dast" not in command and "-headless" not in command
        assert command[command.index("-pt") + 1] == "http,dns,ssl"
        assert command[command.index("-etags") + 1] == ",".join(DEFAULT_EXCLUDE_TAGS)
        assert command[command.index("-tags") + 1] == "cve,exposure"
        assert command[command.index("-t") + 1] == str(tmp_path / "tpl")
        assert command[command.index("-rl") + 1] == "10"
        assert command[command.index("-c") + 1] == "5"
        assert command[command.index("-timeout") + 1] == "10"
        assert command[command.index("-retries") + 1] == "1"
        assert "-interactsh-url" not in joined

    def test_build_command_without_optional_parts(self, tmp_path: Path) -> None:
        command = NucleiScanner().build_command(
            "https://app.example.com/",
            output_path=tmp_path / "out.jsonl",
            exclude_tags=(),
        )
        assert "-etags" not in command
        assert "-tags" not in command
        assert "-t" not in command

    def test_scan_parses_output_file(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        record = {
            "template-id": "tpl-1",
            "matched-at": "https://app.example.com/x",
            "info": {"name": "A finding", "severity": "high", "description": "desc"},
        }

        def fake_run(command, *, timeout, **_):
            out = command[command.index("-o") + 1]
            Path(out).write_text("{broken\n" + json.dumps(record) + "\n", encoding="utf-8")
            return base.CommandResult(list(command), 0, "", "", 0.4)

        monkeypatch.setattr("scanners.nuclei.run_command", fake_run)
        result = NucleiScanner().scan("https://app.example.com/", tool_timeout=30, rate_limit=5)
        assert len(result.findings) == 1
        assert result.findings[0]["title"] == "A finding"
        assert result.findings[0]["severity"] == "high"
        assert result.malformed_lines == 1
        assert "1 malformed Nuclei output line(s)" in result.warning
        assert result.returncode == 0

    def test_scan_nonzero_without_records_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_run(command, *, timeout, **_):
            return base.CommandResult(list(command), 2, "", "nuclei error detail", 0.1)

        monkeypatch.setattr("scanners.nuclei.run_command", fake_run)
        with pytest.raises(ScannerError, match="exited with code 2: nuclei error detail"):
            NucleiScanner().scan("https://app.example.com/")

    def test_scan_nonzero_with_records_is_warning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        record = {"template-id": "tpl", "info": {"name": "N", "severity": "low"}}

        def fake_run(command, *, timeout, **_):
            out = command[command.index("-o") + 1]
            Path(out).write_text(json.dumps(record) + "\n", encoding="utf-8")
            return base.CommandResult(list(command), 1, "", "partial failure", 0.1)

        monkeypatch.setattr("scanners.nuclei.run_command", fake_run)
        result = NucleiScanner().scan("https://app.example.com/")
        assert len(result.findings) == 1
        assert result.warning == "partial failure"


class TestNikto:
    def test_infer_severity(self) -> None:
        assert infer_nikto_severity("Remote code execution vulnerability") == "high"
        assert infer_nikto_severity("SQL injection found") == "high"
        assert infer_nikto_severity("Cross site scripting issue") == "medium"
        assert infer_nikto_severity("Directory listing enabled") == "medium"
        assert infer_nikto_severity("Server leaks inodes via ETags") == "low"

    def test_parse_nikto_json_object(self) -> None:
        payload = {
            "host": {"ip": "127.0.0.1", "hostname": "localhost", "port": 8080},
            "vulnerabilities": [
                {
                    "id": "999001",
                    "method": "GET",
                    "url": "/admin/",
                    "msg": "Directory indexing found: /admin/",
                    "references": {"cve": ["CVE-2020-0001"]},
                },
                {
                    "OSVDB": "123",
                    "path": "/.env",
                    "message": "Remote code execution via exposed key",
                    "refs": "https://example.com/ref",
                },
                "not-a-dict",
            ],
        }
        findings, host_info = parse_nikto_json(json.dumps(payload), target="http://127.0.0.1:8080")
        assert host_info["ip"] == "127.0.0.1"
        assert host_info["target"] == "http://127.0.0.1:8080"
        assert len(findings) == 2
        first, second = findings
        assert first["severity"] == "medium"
        assert first["title"].endswith("[999001]")
        assert first["target"] == "http://127.0.0.1:8080/admin/"
        assert first["metadata"]["severity_inferred"] is True
        assert first["metadata"]["references"] == ["cve: CVE-2020-0001"]
        assert "GET /admin/" in first["evidence"]
        assert second["severity"] == "high"
        # Default method is GET; message without id keeps its title unchanged.
        assert second["metadata"]["method"] == "GET"
        assert second["evidence"].startswith("GET /.env")
        assert second["target"] == "http://127.0.0.1:8080/.env"

    def test_parse_nikto_json_list_and_top_level_fields(self) -> None:
        payload = [
            {"host": "example.com", "vulnerabilities": {"0": {"msg": "first", "id": "1"}}},
            {"vulnerabilities": [{"msg": "second", "id": "2"}]},
        ]
        findings, host_info = parse_nikto_json(json.dumps(payload))
        assert [finding["title"] for finding in findings] == ["first [1]", "second [2]"]
        assert host_info["host"] == "example.com"
        # Without a target, the URL is used directly.
        assert findings[0]["target"] == "/"

    def test_parse_nikto_json_errors(self) -> None:
        assert parse_nikto_json("") == ([], {})
        with pytest.raises(ScannerError, match="invalid JSON"):
            parse_nikto_json("{broken")
        with pytest.raises(ScannerError, match="unexpected top-level type"):
            parse_nikto_json('"string"')
        with pytest.raises(ScannerError, match="not a list"):
            parse_nikto_json(json.dumps({"vulnerabilities": "bad"}))

    def test_build_command_and_tuning_validation(self, tmp_path: Path) -> None:
        command = NiktoScanner().build_command(
            "https://app.example.com/",
            output_path=tmp_path / "nikto.json",
            max_time=45.7,
            timeout=7.6,
            user_agent="Nightfall/1.0",
        )
        assert command[0] == "nikto"
        assert command[command.index("-h") + 1] == "https://app.example.com/"
        assert command[command.index("-Format") + 1] == "json"
        assert command[command.index("-Tuning") + 1] == SAFE_NIKTO_TUNING
        assert command[command.index("-maxtime") + 1] == "45s"
        assert command[command.index("-timeout") + 1] == "8"
        assert "-nointeractive" in command and "-nocheck" in command
        assert command[command.index("-ask") + 1] == "no"
        # Safe tuning includes only information/misconfig classes, never
        # injection, file retrieval, DoS, command execution or auth bypass.
        assert not any(code in SAFE_NIKTO_TUNING for code in ("4", "5", "6", "7", "8", "9", "0", "a", "c"))
        # Minimum max-time is clamped to 10 seconds.
        assert NiktoScanner().build_command(
            "https://app.example.com/", output_path=tmp_path / "x", max_time=1
        )[command.index("-maxtime") + 1] == "10s"
        for bad in ("", "4", "123456789", "abc!", "A"):
            with pytest.raises(ScannerError, match="Invalid Nikto tuning"):
                NiktoScanner().build_command(
                    "https://app.example.com/", output_path=tmp_path / "x", tuning=bad
                )

    def test_scan_parses_report_and_verify_tls_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}
        payload = {"host": {"ip": "127.0.0.1"}, "vulnerabilities": [{"msg": "Exposed config", "id": "7"}]}

        def fake_run(command, *, timeout, env=None, **_):
            captured["env"] = env
            captured["timeout"] = timeout
            out = command[command.index("-output") + 1]
            Path(out).write_text(json.dumps(payload), encoding="utf-8")
            return base.CommandResult(list(command), 0, "", "", 0.2)

        monkeypatch.setattr("scanners.nikto.run_command", fake_run)
        result = NiktoScanner().scan(
            "https://app.example.com/", timeout=5, tool_timeout=40, verify_tls=False
        )
        assert len(result.findings) == 1
        assert result.findings[0]["severity"] == "medium"
        assert result.host_info["ip"] == "127.0.0.1"
        assert captured["env"] == {"PERL_LWP_SSL_VERIFY_HOSTNAME": "0"}
        assert captured["timeout"] == 55.0

        result = NiktoScanner().scan("https://app.example.com/", verify_tls=True)
        assert captured["env"] is None
        assert result.warning == ""

    def test_scan_no_report(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "scanners.nikto.run_command",
            lambda command, **_: base.CommandResult(list(command), 0, "", "", 0.1),
        )
        result = NiktoScanner().scan("https://app.example.com/")
        assert result.findings == [] and result.returncode == 0

        monkeypatch.setattr(
            "scanners.nikto.run_command",
            lambda command, **_: base.CommandResult(list(command), 1, "", "nikto failed", 0.1),
        )
        with pytest.raises(ScannerError, match="no report"):
            NiktoScanner().scan("https://app.example.com/")


class TestWpscan:
    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (9.8, "critical"),
            (9.0, "critical"),
            (8.9, "high"),
            (7.0, "high"),
            (6.9, "medium"),
            (4.0, "medium"),
            (3.9, "low"),
            (0.1, "low"),
            (0, "info"),
            (None, "medium"),
            ("", "medium"),
            ("7.5", "high"),
            ("bad", "medium"),
        ],
    )
    def test_cvss_to_severity(self, score: object, expected: str) -> None:
        assert cvss_to_severity(score) == expected

    def test_build_command_opt_in_enumeration_and_token(self, tmp_path: Path) -> None:
        command = WPScanScanner().build_command(
            "https://wp.example.com/",
            output_path=tmp_path / "wp.json",
            timeout=12.6,
            workers=25,
            verify_tls=False,
            token="SECRETTOKEN",
        )
        assert command[0] == "wpscan"
        assert command[command.index("--url") + 1] == "https://wp.example.com/"
        assert command[command.index("--format") + 1] == "json"
        assert command[command.index("--enumerate") + 1] == "vp,vt"
        assert command[command.index("--request-timeout") + 1] == "13"
        assert command[command.index("--connect-timeout") + 1] == "10"
        assert command[command.index("--max-threads") + 1] == "10"  # clamped
        assert "--disable-tls-checks" in command
        assert "--api-token" in command
        assert command[command.index("--api-token") + 1] == "SECRETTOKEN"
        assert "--random-user-agent" in command
        # No password brute-forcing options are ever constructed.
        joined = " ".join(command)
        assert "--passwords" not in joined and "password" not in joined.lower()

    def test_build_command_without_token_or_insecure(self, tmp_path: Path) -> None:
        command = WPScanScanner().build_command(
            "https://wp.example.com/", output_path=tmp_path / "wp.json", workers=2
        )
        assert "--api-token" not in command
        assert "--disable-tls-checks" not in command
        assert command[command.index("--max-threads") + 1] == "2"
        assert command[command.index("--request-timeout") + 1] == "10"
        assert command[command.index("--connect-timeout") + 1] == "10"

    def test_parse_wpscan_json_full(self) -> None:
        payload = {
            "target_url": "https://wp.example.com/",
            "version": {
                "number": "6.1",
                "status": "insecure",
                "vulnerabilities": [
                    {
                        "title": "Core issue",
                        "fixed_in": "6.1.1",
                        "cvss": {"score": "9.1"},
                        "references": {"cve": ["CVE-2023-0001"], "url": ["https://example.com/a"]},
                    }
                ],
            },
            "vulnerabilities": [{"title": "Top-level issue", "cvss": {"score": 5.0}}],
            "main_theme": {
                "slug": "twentytwenty",
                "version": "1.0",
                "latest_version": "1.2",
                "outdated": True,
                "vulnerabilities": [{"title": "Theme issue", "cvss": {"score": 3.0}}],
            },
            "plugins": {
                "akismet": {
                    "version": "4.0",
                    "latest_version": "5.3.2",
                    "outdated": False,
                    "vulnerabilities": [{"title": "Plugin issue", "fixed_in": "4.1", "cvss": {"score": 7.5}}],
                },
                "clean-plugin": {"version": "1.0", "latest_version": "1.0", "outdated": False},
                "no-version": {"latest_version": "2.0"},
            },
            "themes": {"astra": {"version": "3.0", "outdated": True, "latest_version": ""}},
            "interesting_findings": [
                {"url": "https://wp.example.com/xmlrpc.php", "to_s": "XML-RPC seems to be enabled", "type": "xmlrpc"},
                {"url": "https://wp.example.com/robots.txt", "to_s": "robots.txt found", "type": "robots"},
                "bad",
            ],
            "users": {"admin": {}, "editor": {}},
        }
        findings, data = parse_wpscan_json(json.dumps(payload), target_url="https://wp.example.com/")
        titles = [finding["title"] for finding in findings]
        assert "WordPress wordpress core vulnerability: Core issue" in titles
        assert "Outdated WordPress core: WordPress 6.1" in titles
        assert "WordPress wordpress core vulnerability: Top-level issue" in titles
        assert "WordPress theme vulnerability: Theme issue" in titles
        assert "Outdated WordPress theme: twentytwenty" in titles
        assert "WordPress plugin vulnerability: Plugin issue" in titles
        assert "Outdated WordPress plugin: akismet" in titles
        assert "Outdated WordPress theme: astra" in titles
        # A plugin with no installed version cannot be compared; only its
        # (non-outdated) inventory entry is recorded.
        assert "no-version" in data["plugins"]
        assert data["plugins"]["no-version"]["version"] is None
        assert data["plugins"]["no-version"]["latest_version"] == "2.0"
        assert "WordPress finding: XML-RPC seems to be enabled" in titles
        assert "WordPress finding: robots.txt found" in titles
        assert "WordPress user account(s) enumerated" in titles

        by_title = {finding["title"]: finding for finding in findings}
        core = by_title["WordPress wordpress core vulnerability: Core issue"]
        assert core["severity"] == "critical"
        assert "Fixed in version 6.1.1." in core["description"]
        assert "Update the affected wordpress core '6.1' to version 6.1.1 or later." == core["recommendation"]
        assert core["metadata"]["references"] == [
            "cve: CVE-2023-0001",
            "url: https://example.com/a",
        ]
        plugin = by_title["WordPress plugin vulnerability: Plugin issue"]
        assert plugin["severity"] == "high"
        assert plugin["metadata"]["component"] == "akismet"
        assert by_title["Outdated WordPress plugin: akismet"]["evidence"] == "Installed: 4.0\nLatest: 5.3.2"
        assert by_title["WordPress finding: XML-RPC seems to be enabled"]["severity"] == "low"
        assert by_title["WordPress finding: robots.txt found"]["severity"] == "info"
        assert by_title["WordPress user account(s) enumerated"]["evidence"] == "Users: admin, editor"

        assert data["version"] == {"number": "6.1", "status": "insecure"}
        assert data["main_theme"] == {
            "slug": "twentytwenty",
            "version": "1.0",
            "latest_version": "1.2",
            "outdated": True,
        }
        assert data["plugins"]["akismet"]["vulnerabilities"] == 1
        assert data["plugins"]["clean-plugin"]["outdated"] is False
        assert data["themes"]["astra"]["outdated"] is True
        assert data["interesting_findings"] == 2
        assert data["users"] == ["admin", "editor"]

    def test_parse_wpscan_json_aborted_and_invalid(self) -> None:
        findings, data = parse_wpscan_json(
            json.dumps({"scan_aborted": "The website is not running WordPress"})
        )
        assert findings == []
        assert data["scan_aborted"] == "The website is not running WordPress"

        assert parse_wpscan_json("") == ([], {})
        with pytest.raises(ScannerError, match="invalid JSON"):
            parse_wpscan_json("{bad")
        with pytest.raises(ScannerError, match="unexpected top-level type"):
            parse_wpscan_json("[]")

    def test_scan_redacts_token_and_handles_not_wordpress(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured: dict[str, object] = {}

        def fake_run(command, *, timeout, secrets=(), **_):
            captured["command"] = list(command)
            captured["timeout"] = timeout
            captured["secrets"] = list(secrets)
            out = command[command.index("--output") + 1]
            Path(out).write_text(
                json.dumps({"target_url": "https://wp.example.com/", "version": {"number": "6.4", "status": "latest"}}),
                encoding="utf-8",
            )
            # The wrapper's returned command must have the token redacted.
            from utils.helpers import redact_command

            return base.CommandResult(redact_command(command, secrets=secrets), 0, "", "", 0.3)

        monkeypatch.setattr("scanners.wpscan.run_command", fake_run)
        result = WPScanScanner().scan(
            "https://wp.example.com/", timeout=5, tool_timeout=40, workers=3, token="SECRETTOKEN"
        )
        assert captured["secrets"] == ["SECRETTOKEN"]
        assert captured["timeout"] == 55.0
        assert result.command[result.command.index("--api-token") + 1] == "<redacted>"
        assert "SECRETTOKEN" not in " ".join(result.command)
        assert result.data["version"]["number"] == "6.4"
        assert result.findings == []

        # No report + "not WordPress" stderr -> ScannerNotApplicable.
        monkeypatch.setattr(
            "scanners.wpscan.run_command",
            lambda command, **_: base.CommandResult(list(command), 5, "", "The target does not seem to be running WordPress.", 0.1),
        )
        with pytest.raises(ScannerNotApplicable):
            WPScanScanner().scan("https://example.com/")

        # Aborted JSON with WordPress message -> ScannerNotApplicable.
        def aborted_run(command, **kwargs):
            out = command[command.index("--output") + 1]
            Path(out).write_text(
                json.dumps({"scan_aborted": "The website is not running WordPress"}),
                encoding="utf-8",
            )
            return base.CommandResult(list(command), 0, "", "", 0.1)

        monkeypatch.setattr("scanners.wpscan.run_command", aborted_run)
        with pytest.raises(ScannerNotApplicable):
            WPScanScanner().scan("https://example.com/")

        # Aborted JSON with another reason -> ScannerError.
        def aborted_other(command, **kwargs):
            out = command[command.index("--output") + 1]
            Path(out).write_text(json.dumps({"scan_aborted": "Rate limited"}), encoding="utf-8")
            return base.CommandResult(list(command), 0, "", "", 0.1)

        monkeypatch.setattr("scanners.wpscan.run_command", aborted_other)
        with pytest.raises(ScannerError, match="WPScan aborted: Rate limited"):
            WPScanScanner().scan("https://example.com/")

        # No report + generic stderr -> ScannerError.
        monkeypatch.setattr(
            "scanners.wpscan.run_command",
            lambda command, **_: base.CommandResult(list(command), 3, "", "boom", 0.1),
        )
        with pytest.raises(ScannerError, match="no report"):
            WPScanScanner().scan("https://example.com/")
