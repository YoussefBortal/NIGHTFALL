#!/usr/bin/env python3
"""NIGHTFALL command-line interface.

Commands
--------
``scan``        Run a scoped security assessment and write reports.
``scope-check`` Validate an authorization scope file (and optionally a target).
``modules``     List assessment modules and external tool availability.
``version``     Show version and external tool availability.

Exit codes
----------
0   success, no failure condition triggered
1   ``--fail-on`` severity threshold reached
2   usage, configuration, validation or scope error (nothing was scanned)
3   assessment ran but at least one module reported an error
130 interrupted by the user
"""

from __future__ import annotations

import logging
import os
import platform
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core import __app_name__, __version__
from core.config import (
    ALL_MODULES,
    DEFAULT_USER_AGENT,
    FAIL_THRESHOLDS,
    MODULE_DESCRIPTIONS,
    MODULE_TOOLS,
    Intensity,
    ScanConfig,
    parse_formats,
    parse_modules,
    parse_tags,
    profile_for,
)
from core.engine import NightfallEngine
from core.exceptions import ConfigError, NightfallError, ScopeError, ValidationError
from core.logger import setup_logging
from core.models import SEVERITIES, SEVERITY_RANK, ScanReport
from core.scope import Scope
from core.validator import Target, validate_target
from modules.ports import build_port_plan
from scanners.base import tool_available
from utils.banner import render_banner
from utils.colors import (
    STATUS_SYMBOLS,
    console,
    error_console,
    severity_style,
    status_style,
)
from utils.helpers import format_duration, truncate_text

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_SCAN_ERROR = 3
EXIT_INTERRUPTED = 130

app = typer.Typer(
    name="nightfall",
    help=(
        "NIGHTFALL - Advanced Web Reconnaissance & Security Assessment Framework.\n\n"
        "Every scan requires an explicit authorization scope file (--scope) with "
        "'authorized: true'. Only in-scope hosts and ports are ever contacted."
    ),
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)

_SCOPE_EXAMPLE = (
    "authorized: true\n"
    "engagement: ACME-2026-WEB\n"
    "authorized_by: Jane Doe (CISO)\n"
    "organization: ACME Corp\n"
    "expires: 2026-12-31T23:59:59Z\n"
    "targets: [app.example.com, '*.example.com']\n"
    "exclude: [blog.example.com]\n"
    "ports: [80, 443, 8000-8100]"
)


# --------------------------------------------------------------------------- helpers
def _abort(message: str, *, code: int = EXIT_USAGE, title: str = "Error") -> None:
    """Print a consistent error panel and exit."""

    error_console.print(
        Panel(Text(message), title=title, title_align="left", border_style="nf.error", box=box.ROUNDED)
    )
    raise typer.Exit(code=code)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"{__app_name__} v{__version__}")
        raise typer.Exit()


@app.callback()
def _main_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the NIGHTFALL version and exit.",
        ),
    ] = False,
) -> None:
    """NIGHTFALL - Advanced Web Reconnaissance & Security Assessment Framework."""


def _tool_status(tool: str) -> tuple[str, str]:
    return ("available", "nf.ok") if tool_available(tool) else ("missing", "nf.warn")


def _scope_panel(scope: Scope, *, title: str = "Authorization Scope") -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="nf.muted", no_wrap=True)
    table.add_column()
    table.add_row("Engagement", Text(scope.engagement))
    table.add_row("Organization", Text(scope.organization or "n/a"))
    table.add_row("Authorized by", Text(scope.authorized_by))
    table.add_row("Authorization", Text("AUTHORIZED (authorized: true)", style="nf.ok"))
    table.add_row("Expires", Text(scope.summary().get("expires") or "no expiry set"))
    table.add_row("Authorized ports", Text(scope.ports_spec()))
    table.add_row("Targets", Text(", ".join(rule.raw for rule in scope.targets)))
    excludes = ", ".join(rule.raw for rule in scope.exclude)
    table.add_row("Excludes", Text(excludes or "none", style="nf.warn" if excludes else "nf.muted"))
    if scope.notes:
        table.add_row("Notes", Text(truncate_text(scope.notes, 200)))
    if scope.source:
        table.add_row("Scope file", Text(str(scope.source), style="nf.muted"))
    return Panel(table, title=title, title_align="left", border_style="nf.brand", box=box.ROUNDED)


def _modules_table(selected: tuple[str, ...] | None = None) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True)
    table.add_column("Module", style="bold white", no_wrap=True)
    table.add_column("Description")
    table.add_column("External tools", no_wrap=True)
    table.add_column("Tool status", no_wrap=True)
    names = selected if selected is not None else ALL_MODULES
    for name in names:
        tools = MODULE_TOOLS.get(name, ())
        tool_text = ", ".join(tools) if tools else Text("none (built-in)", style="nf.muted")
        if tools:
            status = Text()
            for index, tool in enumerate(tools):
                if index:
                    status.append("  ")
                label, style = _tool_status(tool)
                status.append(f"{tool}:{label}", style=style)
        else:
            status = Text("ready", style="nf.ok")
        table.add_row(name, MODULE_DESCRIPTIONS.get(name, ""), tool_text, status)
    return table


def _threshold_met(report: ScanReport, threshold: str) -> bool:
    if threshold == "none":
        return False
    cutoff = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK[finding.severity] >= cutoff for finding in report.findings)


def _severity_line(report: ScanReport) -> Text:
    counts = report.severity_counts
    line = Text()
    for index, severity in enumerate(reversed(SEVERITIES)):
        if index:
            line.append("   ")
        line.append(f"{severity.upper()} {counts.get(severity, 0)}", style=severity_style(severity))
    return line


def _print_summary(report: ScanReport, *, threshold: str, quiet: bool) -> None:
    if quiet:
        compact = Table.grid(padding=(0, 2))
        compact.add_column(style="nf.muted", no_wrap=True)
        compact.add_column()
        compact.add_row("Target", Text(report.target))
        compact.add_row("Findings", _severity_line(report))
        for fmt, path in report.artifacts.items():
            compact.add_row(fmt.upper(), Text(str(path)))
        console.print(Panel(compact, title="NIGHTFALL Summary", title_align="left", border_style="nf.brand", box=box.ROUNDED))
        return

    console.print()
    console.rule(Text("Assessment Summary", style="nf.brand"))

    modules_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True)
    modules_table.add_column("Module", style="bold white", no_wrap=True)
    modules_table.add_column("Status", no_wrap=True)
    modules_table.add_column("Findings", justify="right", no_wrap=True)
    modules_table.add_column("Duration", justify="right", no_wrap=True)
    modules_table.add_column("Summary")
    for result in report.results:
        status_text = Text()
        status_text.append(STATUS_SYMBOLS.get(result.status, "?"), style=status_style(result.status))
        status_text.append(f" {result.status}", style=status_style(result.status))
        summary = result.summary or ("Error: " + result.error if result.error else "")
        if result.reason and not result.summary:
            summary = "Reason: " + result.reason
        modules_table.add_row(
            result.module,
            status_text,
            str(result.finding_count),
            format_duration(result.duration_seconds),
            Text(truncate_text(summary, 90)),
        )
    console.print(modules_table)

    counts = report.severity_counts
    overview = Table.grid(padding=(0, 2))
    overview.add_column(style="nf.muted", no_wrap=True)
    overview.add_column()
    overview.add_row("Target", Text(report.target))
    if report.base_url:
        overview.add_row("Base URL", Text(report.base_url))
    overview.add_row("Total findings", Text(str(len(report.findings)), style="bold white"))
    overview.add_row("Severity", _severity_line(report))
    overview.add_row("Duration", Text(format_duration(report.duration_seconds)))
    console.print(Panel(overview, title="Overview", title_align="left", border_style="nf.brand", box=box.ROUNDED))

    findings = report.findings
    if findings:
        findings_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True)
        findings_table.add_column("Severity", no_wrap=True)
        findings_table.add_column("Module", no_wrap=True)
        findings_table.add_column("Finding")
        findings_table.add_column("Target")
        limit = 25
        for finding in findings[:limit]:
            findings_table.add_row(
                Text(finding.severity.upper(), style=severity_style(finding.severity)),
                finding.module,
                Text(finding.title),
                Text(truncate_text(finding.target, 40), style="nf.muted"),
            )
        caption = (
            f"Showing {min(limit, len(findings))} of {len(findings)} finding(s); "
            "open the full report for details and recommendations."
        )
        console.print(Panel(findings_table, title="Findings", title_align="left", subtitle=caption, border_style="nf.brand", box=box.ROUNDED))
    else:
        console.print(Panel(Text("No findings were recorded.", style="nf.muted"), title="Findings", title_align="left", border_style="nf.brand", box=box.ROUNDED))

    artifacts = Table.grid(padding=(0, 2))
    artifacts.add_column(style="nf.muted", no_wrap=True)
    artifacts.add_column()
    for fmt, path in report.artifacts.items():
        artifacts.add_row(fmt.upper(), Text(str(path)))
    console.print(Panel(artifacts, title="Reports", title_align="left", border_style="nf.brand", box=box.ROUNDED))

    if report.interrupted:
        console.print(Panel(Text("The scan was interrupted; results are partial.", style="nf.warn"), border_style="nf.warn", box=box.ROUNDED))
    elif threshold != "none" and _threshold_met(report, threshold):
        console.print(
            Panel(
                Text(f"Failure threshold reached: findings at or above '{threshold}' were recorded.", style="nf.warn"),
                border_style="nf.warn",
                box=box.ROUNDED,
            )
        )
    error_count = report.status_counts.get("error", 0)
    if error_count:
        console.print(
            Panel(
                Text(f"{error_count} module(s) reported errors; review the module table and nightfall.log.", style="nf.warn"),
                border_style="nf.warn",
                box=box.ROUNDED,
            )
        )


def _print_dry_run(config: ScanConfig, scope: Scope, target: Target) -> None:
    console.print(
        Panel(
            Text(
                "DRY RUN - configuration and authorization validated; no network requests were sent.",
                style="nf.warn",
            ),
            title="Dry Run",
            title_align="left",
            border_style="nf.warn",
            box=box.ROUNDED,
        )
    )
    console.print(_scope_panel(scope))

    candidates = scope.authorized_candidates(target)
    plan = Table.grid(padding=(0, 2))
    plan.add_column(style="nf.muted", no_wrap=True)
    plan.add_column()
    plan.add_row("Target", Text(target.canonical, style="bold white"))
    plan.add_row("Intensity", Text(f"{config.intensity.value} ({profile_for(config.intensity).description})"))
    plan.add_row("Timeout / tool timeout", Text(f"{config.timeout:g}s / {config.tool_timeout:g}s"))
    plan.add_row("HTTP workers", Text(str(config.workers)))
    plan.add_row("Report formats", Text(", ".join(config.formats)))
    plan.add_row("Output directory", Text(str(config.output_dir)))
    plan.add_row("TLS verification", Text("enabled" if config.verify_tls else "DISABLED (--insecure)", style="nf.ok" if config.verify_tls else "nf.warn"))
    plan.add_row(
        "HTTP base URL candidates",
        Text(", ".join(url for _, url, _ in candidates) or "none"),
    )
    if "ports" in config.modules:
        port_plan = build_port_plan(scope, intensity=config.intensity, explicit_ports=config.ports)
        plan.add_row("Port scan plan", Text(port_plan.description + (f" ({port_plan.reason})" if port_plan.reason else "")))
    plan.add_row("Nuclei rate / concurrency", Text(f"{config.nuclei_rate_limit} req/s / {config.nuclei_concurrency}"))
    if config.nuclei_tags:
        plan.add_row("Nuclei tags", Text(", ".join(config.nuclei_tags)))
    if config.nuclei_templates:
        plan.add_row("Nuclei templates", Text(str(config.nuclei_templates)))
    plan.add_row("Nikto enabled", Text("yes" if config.enable_nikto else "no"))
    plan.add_row(
        "WPScan enabled",
        Text(
            ("yes" + (" (API token present)" if config.wpscan_token else " (no API token)"))
            if config.enable_wpscan
            else "no"
        ),
    )
    console.print(Panel(plan, title="Scan Plan", title_align="left", border_style="nf.brand", box=box.ROUNDED))
    console.print(_modules_table(config.modules))
    console.print(Text("Dry run complete. Remove --dry-run to start the assessment.", style="nf.ok"))


# --------------------------------------------------------------------------- commands
@app.command("scan")
def scan_command(
    target: Annotated[
        str,
        typer.Argument(help="Authorized target: hostname, IP, host:port or http(s):// URL."),
    ],
    scope: Annotated[
        Optional[Path],
        typer.Option("--scope", "-s", metavar="FILE", help="Authorization scope YAML/JSON file (required)."),
    ] = None,
    intensity: Annotated[
        str,
        typer.Option("--intensity", "-i", help="Scan intensity preset: low, medium or high."),
    ] = "medium",
    modules: Annotated[
        str,
        typer.Option("--modules", "-m", metavar="LIST", help="Comma-separated modules or 'all'."),
    ] = "all",
    formats: Annotated[
        str,
        typer.Option("--formats", "-f", metavar="LIST", help="Report formats: json,txt,html or 'all'."),
    ] = "all",
    ports: Annotated[
        Optional[str],
        typer.Option("--ports", "-p", metavar="SPEC", help="Ports for the Nmap module, e.g. 80,443,8000-8100 (intersected with scope)."),
    ] = None,
    dir_wordlist: Annotated[
        Optional[Path],
        typer.Option("--dir-wordlist", metavar="FILE", help="Custom directory/file wordlist (default: bundled)."),
    ] = None,
    subdomain_wordlist: Annotated[
        Optional[Path],
        typer.Option("--subdomain-wordlist", metavar="FILE", help="Custom subdomain wordlist (default: bundled)."),
    ] = None,
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", metavar="DIR", help="Directory where session folders and reports are written."),
    ] = Path("results"),
    timeout: Annotated[
        Optional[float],
        typer.Option("--timeout", min=0.1, max=600.0, help="Per-request timeout in seconds (default: from intensity)."),
    ] = None,
    tool_timeout: Annotated[
        Optional[float],
        typer.Option("--tool-timeout", min=5.0, max=7200.0, help="Maximum runtime per external tool in seconds (default: from intensity)."),
    ] = None,
    workers: Annotated[
        Optional[int],
        typer.Option("--workers", min=1, max=64, help="Concurrent HTTP workers (default: from intensity)."),
    ] = None,
    nuclei_tags: Annotated[
        Optional[str],
        typer.Option("--nuclei-tags", metavar="TAGS", help="Comma-separated Nuclei tags to include (optional)."),
    ] = None,
    nuclei_templates: Annotated[
        Optional[Path],
        typer.Option("--nuclei-templates", metavar="PATH", help="Custom Nuclei templates directory or file."),
    ] = None,
    nuclei_rate_limit: Annotated[
        Optional[int],
        typer.Option("--nuclei-rate-limit", min=1, max=1000, help="Nuclei maximum requests per second (default: from intensity)."),
    ] = None,
    nuclei_concurrency: Annotated[
        Optional[int],
        typer.Option("--nuclei-concurrency", min=1, max=200, help="Nuclei template concurrency (default: from intensity)."),
    ] = None,
    nikto: Annotated[
        bool,
        typer.Option("--nikto/--no-nikto", help="Enable the optional Nikto web server scan (safe tuning profile)."),
    ] = False,
    wpscan: Annotated[
        bool,
        typer.Option("--wpscan/--no-wpscan", help="Enable the optional WPScan WordPress scan (uses WPSCAN_TOKEN if set)."),
    ] = False,
    insecure: Annotated[
        bool,
        typer.Option("--insecure", help="Disable TLS certificate verification for HTTP requests and scanners (lab use only)."),
    ] = False,
    user_agent: Annotated[
        Optional[str],
        typer.Option("--user-agent", metavar="UA", help="Override the HTTP User-Agent string."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option("--fail-on", metavar="SEVERITY", help="Exit with code 1 if a finding at or above this severity exists: none, info, low, medium, high, critical."),
    ] = "none",
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show debug logging on the terminal."),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress the banner, progress and tables; print only a compact summary."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Validate configuration and scope, show the scan plan, and exit without scanning."),
    ] = False,
    banner: Annotated[
        bool,
        typer.Option("--banner/--no-banner", help="Show the NIGHTFALL banner."),
    ] = True,
) -> None:
    """Run a scoped security assessment against an authorized target.

    A scope file is mandatory. The scope must contain authorized: true,
    an engagement identifier, an authorizing person and a targets list. The
    target must match the scope, and every HTTP request/redirect and port scan
    is restricted to the scope's hosts and ports.

    Examples:

      nightfall scan https://app.example.com --scope scope.yaml

      nightfall scan app.example.com --scope scope.yaml -i high -m recon,headers,dirs

      nightfall scan app.example.com:8443 --scope scope.yaml --dry-run

      nightfall scan app.example.com --scope scope.yaml --fail-on high -f html,json
    """

    if banner and not quiet:
        render_banner(console)

    # ------------------------------------------------------------- validation
    try:
        if scope is None:
            raise ScopeError(
                "An authorization scope file is required. Pass --scope <file>. "
                "See scope.example.yaml for the expected format."
            )
        profile = profile_for(intensity)
        resolved_modules = parse_modules(modules)
        resolved_formats = parse_formats(formats)
        resolved_tags = parse_tags(nuclei_tags)
        threshold = fail_on.strip().lower()
        if threshold not in FAIL_THRESHOLDS:
            raise ConfigError(
                f"Invalid --fail-on value {fail_on!r}. Choose one of: {', '.join(FAIL_THRESHOLDS)}."
            )
        resolved_ports = ports.strip() if ports is not None and ports.strip() else None
        resolved_agent = user_agent.strip() if user_agent is not None and user_agent.strip() else DEFAULT_USER_AGENT
        config = ScanConfig(
            target=target,
            scope_path=scope.expanduser(),
            intensity=Intensity(profile.name),
            timeout=profile.timeout if timeout is None else float(timeout),
            tool_timeout=profile.tool_timeout if tool_timeout is None else float(tool_timeout),
            workers=profile.workers if workers is None else int(workers),
            modules=resolved_modules,
            formats=resolved_formats,
            ports=resolved_ports,
            dir_wordlist=dir_wordlist.expanduser() if dir_wordlist is not None else None,
            subdomain_wordlist=subdomain_wordlist.expanduser() if subdomain_wordlist is not None else None,
            output_dir=output_dir.expanduser(),
            nuclei_tags=resolved_tags,
            nuclei_templates=nuclei_templates.expanduser() if nuclei_templates is not None else None,
            nuclei_rate_limit=profile.nuclei_rate_limit if nuclei_rate_limit is None else int(nuclei_rate_limit),
            nuclei_concurrency=profile.nuclei_concurrency if nuclei_concurrency is None else int(nuclei_concurrency),
            enable_nikto=bool(nikto),
            enable_wpscan=bool(wpscan),
            wpscan_token=os.environ.get("WPSCAN_TOKEN") or None,
            verify_tls=not insecure,
            user_agent=resolved_agent,
            quiet=bool(quiet),
        )
        config.validate()
    except (ScopeError, ValidationError, ConfigError) as exc:
        _abort(str(exc), code=EXIT_USAGE)
    except NightfallError as exc:
        _abort(str(exc), code=EXIT_USAGE)

    if threshold != "none" and not quiet and not dry_run:
        console.print(Text(f"Failure threshold: exit 1 when findings at or above '{threshold}' are recorded.", style="nf.muted"))

    # ---------------------------------------------------------------- dry run
    if dry_run:
        try:
            engine = NightfallEngine(config, console=console)
            resolved_scope, resolved_target = engine.prepare()
        except NightfallError as exc:
            _abort(str(exc), code=EXIT_USAGE)
        except Exception as exc:  # pragma: no cover - defensive
            _abort(f"Unexpected error during dry run: {type(exc).__name__}: {exc}", code=EXIT_USAGE)
        _print_dry_run(config, resolved_scope, resolved_target)
        raise typer.Exit(code=EXIT_OK)

    # ------------------------------------------------------------------- scan
    console_level = logging.CRITICAL if quiet else (logging.DEBUG if verbose else logging.INFO)
    setup_logging(console_level=console_level)
    engine = NightfallEngine(config, console=console)

    try:
        report = engine.run()
    except (ScopeError, ValidationError, ConfigError) as exc:
        _abort(str(exc), code=EXIT_USAGE)
    except NightfallError as exc:
        _abort(str(exc), code=EXIT_SCAN_ERROR, title="Scan Error")
    except KeyboardInterrupt:
        _abort("Interrupted by user.", code=EXIT_INTERRUPTED, title="Interrupted")
    except Exception as exc:  # pragma: no cover - defensive last resort
        _abort(f"Unexpected error: {type(exc).__name__}: {exc}", code=EXIT_SCAN_ERROR, title="Scan Error")

    _print_summary(report, threshold=threshold, quiet=bool(quiet))

    if report.interrupted:
        raise typer.Exit(code=EXIT_INTERRUPTED)
    if report.status_counts.get("error", 0):
        raise typer.Exit(code=EXIT_SCAN_ERROR)
    if _threshold_met(report, threshold):
        raise typer.Exit(code=EXIT_FINDINGS)
    raise typer.Exit(code=EXIT_OK)


@app.command("scope-check")
def scope_check_command(
    scope: Annotated[
        Optional[Path],
        typer.Option("--scope", "-s", metavar="FILE", help="Authorization scope YAML/JSON file (required)."),
    ] = None,
    target: Annotated[
        Optional[str],
        typer.Option("--target", "-t", help="Optional target to validate against the scope."),
    ] = None,
    banner: Annotated[
        bool,
        typer.Option("--banner/--no-banner", help="Show the NIGHTFALL banner."),
    ] = True,
) -> None:
    """Validate an authorization scope file and optionally check a target.

    Examples:

      nightfall scope-check --scope scope.yaml

      nightfall scope-check --scope scope.yaml --target https://app.example.com
    """

    if banner:
        render_banner(console)
    try:
        if scope is None:
            raise ScopeError("A scope file is required. Pass --scope <file>.")
        resolved_scope = Scope.load(scope.expanduser())
    except ScopeError as exc:
        _abort(str(exc), code=EXIT_USAGE, title="Scope Error")
    except NightfallError as exc:
        _abort(str(exc), code=EXIT_USAGE)

    console.print(_scope_panel(resolved_scope))
    targets_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan")
    targets_table.add_column("Rule", style="bold white")
    targets_table.add_column("Type", style="nf.muted")
    targets_table.add_column("Canonical value")
    for rule in resolved_scope.targets:
        targets_table.add_row(rule.raw, rule.kind, rule.value)
    console.print(Panel(targets_table, title="Authorized Targets", title_align="left", border_style="nf.brand", box=box.ROUNDED))
    if resolved_scope.exclude:
        exclude_table = Table(box=box.SIMPLE_HEAD, header_style="bold yellow")
        exclude_table.add_column("Rule", style="bold white")
        exclude_table.add_column("Type", style="nf.muted")
        exclude_table.add_column("Canonical value")
        for rule in resolved_scope.exclude:
            exclude_table.add_row(rule.raw, rule.kind, rule.value)
        console.print(Panel(exclude_table, title="Exclusions (always override includes)", title_align="left", border_style="nf.warn", box=box.ROUNDED))

    if target is not None:
        try:
            parsed_target = validate_target(target)
            resolved_scope.ensure_target_allowed(parsed_target)
        except ScopeError as exc:
            _abort(str(exc), code=EXIT_USAGE, title="Scope Violation")
        except ValidationError as exc:
            _abort(str(exc), code=EXIT_USAGE, title="Validation Error")
        except NightfallError as exc:
            _abort(str(exc), code=EXIT_USAGE)
        candidates = resolved_scope.authorized_candidates(parsed_target)
        check = Table.grid(padding=(0, 2))
        check.add_column(style="nf.muted", no_wrap=True)
        check.add_column()
        check.add_row("Target", Text(parsed_target.canonical, style="bold white"))
        check.add_row("Status", Text("ALLOWED", style="nf.ok"))
        check.add_row("Base URL candidates", Text(", ".join(url for _, url, _ in candidates)))
        console.print(Panel(check, title="Target Check", title_align="left", border_style="nf.ok", box=box.ROUNDED))
    console.print(Text("Scope is valid and not expired. (Expired scopes are rejected at load time.)", style="nf.ok"))
    raise typer.Exit(code=EXIT_OK)


@app.command("modules")
def modules_command(
    banner: Annotated[
        bool,
        typer.Option("--banner/--no-banner", help="Show the NIGHTFALL banner."),
    ] = True,
) -> None:
    """List assessment modules, required tools and tool availability."""

    if banner:
        render_banner(console)
    console.print(_modules_table())
    console.print(
        Text(
            "Modules without external tools run entirely with Python and scoped HTTP/DNS. "
            "Missing external tools cause the related module to be skipped gracefully.",
            style="nf.muted",
        )
    )


@app.command("version")
def version_command() -> None:
    """Show version and external tool availability."""

    console.print(f"[nf.brand]{__app_name__}[/] v{__version__}")
    console.print(Text("Advanced Web Reconnaissance & Security Assessment Framework", style="nf.muted"))
    console.print(Text(f"Python {platform.python_version()} on {platform.system()} {platform.release()}", style="nf.muted"))
    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan")
    table.add_column("External tool", style="bold white")
    table.add_column("Status")
    for tool in ("nmap", "nuclei", "nikto", "wpscan"):
        label, style = _tool_status(tool)
        table.add_row(tool, Text(label, style=style))
    console.print(table)


def main() -> None:
    """Console script entry point."""

    app()


if __name__ == "__main__":
    main()
