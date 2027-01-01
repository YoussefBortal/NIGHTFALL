<div align="center">

![NIGHTFALL Logo](assets/nightfall-logo.png)

</div>

# NIGHTFALL

**Advanced Web Reconnaissance & Security Assessment Framework**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![Version](https://img.shields.io/badge/version-1.0.0-informational)

NIGHTFALL is a modular, scope-enforced security assessment CLI for Linux environments
such as Kali Linux and other Debian-based distributions. It combines fast, built-in Python
reconnaissance (DNS, subdomains, technology fingerprinting, HTTP security headers, content
discovery) with safe wrappers around industry-standard scanners (Nmap, Nuclei, Nikto,
WPScan) and produces analyst-ready JSON, TXT and standalone HTML reports.

> **Authorized testing only.** NIGHTFALL refuses to run against any target that is not
> explicitly listed in an authorization scope file. It never automatically exploits
> vulnerabilities, brute-forces credentials or performs destructive testing.

## At a glance

| | |
| --- | --- |
| **Runtime** | Python 3.12+ |
| **Interface** | Command-line (Typer + Rich) |
| **Platforms** | Linux (Kali Linux / Debian-based; other Linux and macOS should work) |
| **Built-in modules** | `recon`, `dns`, `subdomains`, `technologies`, `headers`, `directories` |
| **Optional external scanners** | Nmap (`ports`), Nuclei / Nikto / WPScan (`vulnerabilities`) |
| **Report formats** | JSON, TXT, self-contained HTML |
| **License** | MIT |

---

## Table of contents

- [At a glance](#at-a-glance)
- [Features](#features)
- [Project structure](#project-structure)
- [Requirements](#requirements)
- [Installation on Kali Linux](#installation-on-kali-linux)
- [Authorization scope](#authorization-scope)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Modules](#modules)
- [Scan intensity profiles](#scan-intensity-profiles)
- [External scanner integrations](#external-scanner-integrations)
- [Reports and output](#reports-and-output)
- [Scope enforcement model](#scope-enforcement-model)
- [Exit codes](#exit-codes)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Extending NIGHTFALL](#extending-nightfall)
- [Contributing](#contributing)
- [License](#license)

---

## Features

- **Mandatory authorization scope** - YAML/JSON scope files with `authorized: true`,
  engagement metadata, expiry, inclusions/exclusions and port ranges. Unknown fields are
  rejected, expired scopes are rejected, and every target, URL, redirect hop and port is
  checked before any packet is sent.
- **Eight assessment modules** - initial reconnaissance (`robots.txt`, sitemaps, metadata),
  DNS records and email hygiene, subdomain brute-force with wildcard DNS filtering, Nmap
  port/service scanning, passive technology fingerprinting, HTTP security header and cookie
  analysis, directory/file discovery with soft-404 filtering, and vulnerability scanning.
- **Safe external scanner wrappers** - Nmap connect scans with scope-constrained port
  selection, conservative Nuclei profiles (no interactsh, no DAST fuzzing, risky tags
  excluded), non-intrusive Nikto tuning, and opt-in WPScan enumeration without password
  attacks. Missing tools are skipped gracefully instead of crashing the scan.
- **Scope-aware HTTP client** - redirects are followed manually and each hop is validated
  against host and port scope; response bodies are size-bounded; out-of-scope redirects are
  blocked and recorded.
- **Rich terminal UI** - banner, live per-module progress, availability-aware module
  tables, colour-coded summaries and finding previews.
- **Three report formats** - machine-readable JSON, readable TXT and a self-contained,
  responsive HTML report with an executive summary, severity cards, scope details, module
  sections and findings with evidence and remediation guidance.
- **Per-session artifacts** - each run writes to its own folder with reports and a detailed
  `nightfall.log`.
- **Automated test suite** - unit tests for parsing, validation and scope logic plus
  local-only end-to-end tests against an in-process HTTP server.

---

## Project structure

```text
NIGHTFALL/
├── nightfall.py                  # Typer CLI entry point (scan, scope-check, modules, version)
├── scope.example.yaml            # Documented authorization scope template
├── requirements.txt              # Runtime dependencies
├── pyproject.toml                # Packaging, console script, pytest config
├── LICENSE                       # MIT license
├── .gitignore                    # Local artifacts, secrets and private scope files
├── MANIFEST.in                   # Source distribution include rules
├── core/
│   ├── engine.py                 # Scan orchestration, session setup, error isolation
│   ├── config.py                 # ScanConfig, intensity profiles, parsers
│   ├── scope.py                  # Scope loading, matching and enforcement
│   ├── validator.py              # Target/host/URL canonicalization
│   ├── http.py                   # ScopedHttpClient + base URL discovery
│   ├── models.py                 # Finding, ModuleResult, ScanReport
│   ├── module.py                 # BaseModule contract + ScanContext
│   ├── logger.py                 # Rich console logging + per-session file logs
│   └── exceptions.py             # Domain exception hierarchy
├── modules/
│   ├── recon.py                  # Reachability, metadata, robots.txt, sitemaps
│   ├── dns.py                    # DNS record enumeration + email hygiene
│   ├── subdomains.py             # Subdomain brute-force + wildcard filtering
│   ├── ports.py                  # Scope-aware Nmap port planning and scanning
│   ├── technologies.py           # Passive tech fingerprinting
│   ├── headers.py                # Security headers, cookies, disclosure, CORS
│   ├── directories.py            # Content discovery with soft-404 filtering
│   ├── vulnerabilities.py        # Nuclei / Nikto / WPScan orchestration
│   └── __init__.py               # Canonical module registry
├── scanners/
│   ├── base.py                   # Safe subprocess execution, tool detection
│   ├── nmap.py                   # Nmap command builder + XML parser
│   ├── nuclei.py                 # Nuclei command builder + JSONL parser
│   ├── nikto.py                  # Nikto command builder + JSON parser
│   └── wpscan.py                 # WPScan command builder + JSON parser
├── utils/
│   ├── banner.py                 # ASCII banner
│   ├── colors.py                 # Rich theme, console objects, severity/status styles
│   └── helpers.py                # Port math, wordlists, redaction, formatting
├── reports/
│   ├── generator.py              # Session folders + JSON/TXT/HTML rendering
│   └── templates/report.html     # Standalone HTML report template
├── wordlists/
│   ├── directories.txt           # Bundled web content discovery wordlist
│   └── subdomains.txt            # Bundled DNS label wordlist
├── results/                      # Scan output (created/used at runtime)
└── tests/                        # Pytest unit + local end-to-end tests
```

---

## Requirements

- Python **3.12+** (tested on Python 3.14)
- Kali Linux or another Debian/Ubuntu-based distribution (other Linux/macOS should work)
- Python packages (installed automatically): `rich`, `typer`, `requests`, `dnspython`, `PyYAML`
- Optional external scanners:

| Tool | Used by | Kali package | Notes |
| --- | --- | --- | --- |
| `nmap` | `ports` | `nmap` | Required for port scanning; module is skipped if absent |
| `nuclei` | `vulnerabilities` | `nuclei` (or Go install) | Needs templates: `nuclei -update-templates` |
| `nikto` | `vulnerabilities` (`--nikto`) | `nikto` | Opt-in, safe tuning profile |
| `wpscan` | `vulnerabilities` (`--wpscan`) | `wpscan` | Opt-in, WordPress only; optional `WPSCAN_TOKEN` |

The built-in modules (`recon`, `dns`, `subdomains`, `technologies`, `headers`,
`directories`) need no external tools.

---

## Installation on Kali Linux

```bash
# 1. System packages (Kali is usually pre-configured for pip in virtualenvs)
sudo apt update
sudo apt install -y python3 python3-venv python3-pip nmap nuclei nikto wpscan

# 2. Get the project and enter the directory
cd NIGHTFALL

# 3. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 4. Install NIGHTFALL in editable mode with test dependencies
pip install --upgrade pip
pip install -e ".[dev]"

# 5. Verify
nightfall version
nightfall modules
nightfall --help
```

If `nuclei` is not available from apt on your Kali release, install the binary from the
upstream project (`go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
or download a release, then run:

```bash
nuclei -update-templates
```

NIGHTFALL does not require root for any built-in module. Nmap runs TCP connect scans
(`-sT`) so it also works without raw-socket privileges.

`WPSCAN_TOKEN` is read from the environment when `--wpscan` is enabled:

```bash
export WPSCAN_TOKEN="your-wpscan-api-token"   # optional, increases WPScan API vulnerability data
```

The token is redacted from recorded commands, logs and reports and is never written to disk.

To install without virtualenv isolation (not recommended on Kali due to PEP 668):

```bash
pipx install .
```

---

## Authorization scope

Every `scan` requires `--scope <file>`. The scope file is YAML or JSON and supports
exactly these fields:

| Field | Required | Description |
| --- | --- | --- |
| `authorized` | yes | Must be exactly `true` |
| `engagement` | yes | Engagement/project identifier |
| `authorized_by` | yes | Person or role who approved the testing |
| `targets` | yes | Non-empty list of hostnames, IPs, CIDRs or wildcard rules |
| `organization` | no | Client / asset owner |
| `expires` | no | ISO-8601 date or datetime; expired scopes are rejected |
| `exclude` | no | Rules that always override inclusions |
| `ports` | no | Authorized TCP port list/ranges, e.g. `"80,443,8000-8100"` |
| `notes` | no | Free-form notes stored in reports |

Unknown fields are rejected so that typos cannot silently widen scope. If `ports` is
omitted, all ports (1-65535) are treated as authorized for Nmap; HTTP requests are still
limited to the target's explicit URL/port.

Example (`scope.example.yaml`):

```yaml
authorized: true
organization: "Example Corp"
engagement: "ENG-2026-001"
authorized_by: "Jane Doe, Chief Information Security Officer"
expires: "2026-12-31T23:59:59Z"
targets:
  - "app.example.com"
  - "*.example.com"
  - "203.0.113.10"
exclude:
  - "blog.example.com"
ports: "80,443,8000-8100"
notes: "Testing window 01:00-05:00 UTC."
```

Scope rule semantics:

- **Exact hostname** (`app.example.com`) matches only that host (case-insensitive, IDNA normalized).
- **Wildcard** (`*.example.com`) matches any subdomain such as `api.example.com` but **not**
  the apex `example.com`. Add the apex separately if it is in scope. Wildcards do not match IPs.
- **IP** (`203.0.113.10`) matches only that address.
- **CIDR** (`203.0.113.0/24`) matches any IP in the network, and a scan target inside it.
- **Exclusions always win** over inclusions.
- Subdomain enumeration only runs when a wildcard rule covers subdomains of the target
  host and the synthetic probe label used for the authorization check is not excluded.

Validate a scope before scanning:

```bash
nightfall scope-check --scope scope.yaml
nightfall scope-check --scope scope.yaml --target https://app.example.com
```

Real engagement scope files are private authorization records. The repository's
`.gitignore` excludes `scope.yaml`, `scope.yml`, `scope.json`, `scopes/` and other
`scope*.yaml`/`scope*.yml`/`scope*.json` files; only `scope.example.yaml` is tracked.

---

## Quick start

```bash
# 1. Copy and edit the scope template
cp scope.example.yaml scope.yaml
$EDITOR scope.yaml

# 2. Check the scope and test a target against it
nightfall scope-check --scope scope.yaml --target https://app.example.com

# 3. Preview what would run (no network requests)
nightfall scan https://app.example.com --scope scope.yaml --dry-run

# 4. Run the full assessment (medium intensity, all modules)
nightfall scan https://app.example.com --scope scope.yaml

# 5. Faster focused run with optional scanners and a CI-friendly failure threshold
nightfall scan app.example.com --scope scope.yaml \
  -m recon,headers,technologies,directories \
  --nikto --fail-on high -o results
```

Scan reports are written under `results/<target>_<UTC timestamp>_<session>/`.

---

## Command reference

### `nightfall --help` / `nightfall <command> --help`

Shows global or command-specific help.

### `nightfall version`

Shows the NIGHTFALL version, Python/platform and external tool availability.

### `nightfall modules`

Lists modules in canonical execution order with descriptions, external tool requirements
and whether each tool is currently available on `PATH`.

### `nightfall scope-check --scope FILE [--target TARGET]`

Loads and validates a scope file, prints its rules, and - when `--target` is given -
verifies that the target's host and at least one usable web port are authorized and
prints the allowed base URL candidates. Returns exit code `2` for invalid, expired or
out-of-scope input.

### `nightfall scan TARGET --scope FILE [OPTIONS]`

Runs an assessment against one authorized target.

| Option | Default | Description |
| --- | --- | --- |
| `TARGET` (argument) | - | `host`, `host:port`, bare IPv4/IPv6, or `http(s)://host[:port][/path]`. Query strings, fragments, credentials and non-HTTP schemes are rejected. |
| `-s, --scope FILE` | *(required)* | Authorization scope YAML/JSON file. |
| `-i, --intensity [low\|medium\|high]` | `medium` | Selects defaults for timeouts, workers, Nmap timing/top ports and Nuclei rate/concurrency. |
| `-m, --modules LIST` | `all` | Comma-separated module names (canonical order is always used), or `all`. |
| `-f, --formats LIST` | `all` | `json`, `txt`, `html` (comma-separated) or `all`. |
| `-p, --ports SPEC` | - | Ports for the `ports` module, e.g. `80,443,8000-8100`; intersected with the scope's `ports`. |
| `--dir-wordlist FILE` | bundled | Custom directory/file discovery wordlist. |
| `--subdomain-wordlist FILE` | bundled | Custom subdomain label wordlist. |
| `-o, --output-dir DIR` | `results` | Parent directory for session folders. |
| `--timeout SECONDS` | from intensity | Per-request timeout for HTTP and scanners (0.1-600). |
| `--tool-timeout SECONDS` | from intensity | Maximum runtime for each external tool (5-7200). Also bounds Nmap `--host-timeout` and Nikto `-maxtime`. |
| `--workers N` | from intensity | Concurrent HTTP workers (1-64). |
| `--nuclei-tags TAGS` | - | Optional comma-separated Nuclei tags to include. |
| `--nuclei-templates PATH` | - | Custom Nuclei templates file or directory. |
| `--nuclei-rate-limit N` | from intensity | Nuclei requests per second (1-1000). |
| `--nuclei-concurrency N` | from intensity | Nuclei template concurrency (1-200). |
| `--nikto / --no-nikto` | off | Enable the optional Nikto scan with safe tuning `123bde`. |
| `--wpscan / --no-wpscan` | off | Enable the optional WPScan scan (`--enumerate vp,vt`). Skipped automatically for non-WordPress targets. |
| `--insecure` | off | Disable TLS certificate verification for HTTP requests and scanners. Lab/self-signed environments only. |
| `--user-agent UA` | `Nightfall/1.0 (+authorized-security-assessment)` | Override the HTTP User-Agent. |
| `--fail-on SEVERITY` | `none` | Return exit code `1` if any finding at or above `info`, `low`, `medium`, `high` or `critical` is recorded. |
| `-v, --verbose` | off | Enable debug logging on the terminal. |
| `-q, --quiet` | off | Suppress banner, progress and tables; print a compact summary with report paths. |
| `--dry-run` | off | Validate config, target and scope, display the scan plan and module/tool availability, then exit without network requests. |
| `--banner / --no-banner` | on | Toggle the ASCII banner. |

Environment variables:

- `NO_COLOR` is honoured by Rich.
- `WPSCAN_TOKEN` supplies the WPScan API token when `--wpscan` is used.

---

## Modules

Modules always execute in the canonical order below, regardless of the order given in
`-m`. Each module is isolated: an unexpected failure is recorded as an `error` result and
the remaining modules still run.

| # | Module | External tool | What it does |
| --- | --- | --- | --- |
| 1 | `recon` | - | Establishes the reachable base URL (HTTPS then HTTP where applicable), extracts title/server/powered-by, resolves IPs and reverse DNS, fetches and parses `robots.txt` (`Disallow` paths, `Sitemap` directives) and XML/text sitemaps. |
| 2 | `dns` | - (`dnspython`) | Resolves A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, DS and `_dmarc` TXT records concurrently. Flags missing/multiple SPF, missing or non-enforcing DMARC, missing CAA and missing DS (DNSSEC). Skipped for IP targets. |
| 3 | `subdomains` | - (`dnspython`) | Requires a wildcard scope rule. Detects wildcard DNS with random labels and filters candidates resolving only to wildcard addresses. Skips cleanly without wildcard authorization. |
| 4 | `ports` | `nmap` | Builds a scope-constrained port plan and runs `nmap -Pn -sT --reason -sV --version-light` with intensity timing. Reports open ports and highlights commonly sensitive services. Skipped if `--ports` selects no authorized ports or Nmap is missing. |
| 5 | `technologies` | - | Passive fingerprinting from response headers (`Server`, `X-Powered-By`, CDN headers), cookie names and HTML markers (CMS, JS frameworks, servers, CDNs). No active version probes. |
| 6 | `headers` | - | Evaluates HSTS, CSP (missing, report-only, `unsafe-inline`, `unsafe-eval`, `*`, missing `frame-ancestors`), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, legacy `X-XSS-Protection`, version disclosure and wildcard CORS. Analyses cookie flags (`Secure`, `HttpOnly`, `SameSite`, prefixes) without storing cookie values. |
| 7 | `directories` | - | Fetches a random-path baseline to detect soft-404/403/redirect catch-alls, then probes the wordlist concurrently. Reports accessible, restricted (401/403) and redirecting paths while filtering baseline-identical responses and blocking out-of-scope redirects. |
| 8 | `vulnerabilities` | `nuclei` (+ optional `nikto`, `wpscan`) | Runs enabled and available scanners, normalizes findings and records per-scanner status, command, duration and warnings. |

---

## Scan intensity profiles

| Setting | `low` | `medium` (default) | `high` |
| --- | --- | --- | --- |
| Per-request timeout | 5 s | 10 s | 15 s |
| Per-tool timeout | 180 s | 300 s | 600 s |
| HTTP workers | 4 | 8 | 16 |
| Nmap timing | `-T2` | `-T3` | `-T4` |
| Nmap ports (unrestricted scope) | top 100 | top 1000 | all 65535 TCP ports |
| Nuclei rate limit | 10 req/s | 30 req/s | 100 req/s |
| Nuclei concurrency | 10 | 25 | 50 |

Explicit CLI options (`--timeout`, `--tool-timeout`, `--workers`, `--nuclei-rate-limit`,
`--nuclei-concurrency`) override the selected profile.

---

## External scanner integrations

All external tools run as argument vectors (never through a shell) with hard timeouts,
captured output and redacted command logging. Absence of a tool is never fatal.

### Nmap (`ports`)

- Command shape: `nmap -Pn -sT --reason -sV --version-light -T<2|3|4> --host-timeout <tool_timeout>s <port args> -oX - <host>`
- `-sT` TCP connect scan works without root privileges.
- **Scope-constrained port planning** (`modules/ports.py:build_port_plan`):
  - Explicit `--ports` is intersected with the scope's `ports`; if nothing overlaps, the
    module is skipped with a reason instead of scanning.
  - With a scope port restriction and intensity `low`/`medium`, Nmap receives
    `--top-ports N --exclude-ports <complement of scope>` so only authorized ports can be
    probed. When the authorized range count is at most `N`, Nmap scans exactly those
    authorized ports. `high` scans exactly the authorized port ranges.
  - Without a scope port restriction, intensity selects top 100 / top 1000 / all ports.
- XML output is parsed into host state, addresses, hostnames and per-port state, reason,
  service, product, version and CPE. Open ports become findings (sensitive services such as
  Telnet, SMB, RDP, VNC, Redis, MongoDB, MySQL, PostgreSQL and MSSQL are rated `medium`).

### Nuclei (`vulnerabilities`, enabled by default when installed)

- Conservative profile: `-jsonl -silent -nc -duc -ot -or -dr -ni -pt http,dns,ssl`
- `-ni` disables interactsh/OAST callbacks; `-dr` disables following redirects; `-ot`/`-or`
  disable automatic template/update downloads and checks; `-pt` limits protocols.
- Risky tags are always excluded: `dos`, `fuzz`, `intrusive`, `brute-force`, `bruteforce`.
- Severities `info,low,medium,high,critical`; rate limit and concurrency come from intensity
  or CLI overrides; `-retries 1`; per-request `-timeout` from `--timeout`.
- Optional `--nuclei-tags` narrows templates; `--nuclei-templates` supplies a custom path.
  User-supplied tags are additive and do not override the excluded tags.

### Nikto (`vulnerabilities`, opt-in via `--nikto`)

- Tuning `123bde` only (interesting files, information disclosure, misc, injection/XSS
  checks that are not destructive, configuration, tests); excludes dangerous tuning classes.
- Runs with `-nointeractive -nocheck -ask no`, a bounded `-maxtime` and `-timeout`.
- `--insecure` sets `PERL_LWP_SSL_VERIFY_HOSTNAME=0` for the subprocess.

### WPScan (`vulnerabilities`, opt-in via `--wpscan`)

- `--format json --no-banner --no-update --random-user-agent --enumerate vp,vt`
  (vulnerable plugins and themes only; no user enumeration, no password/timing attacks).
- `--insecure` adds `--disable-tls-checks`.
- `WPSCAN_TOKEN` is passed as `--api-token` and redacted from commands/logs/reports.
- Non-WordPress targets are detected and reported as `skipped` (`ScannerNotApplicable`).

---

## Reports and output

Each run creates a unique session folder:

```text
results/<target-slug>_<YYYYMMDD-HHMMSS>_<session-suffix>/
├── report.json      # Complete machine-readable report
├── report.txt       # Analyst-readable text report
├── report.html      # Self-contained HTML report (no external assets)
└── nightfall.log    # Detailed session log (DEBUG level)
```

Session IDs have the form `NF-YYYYMMDD-XXXXXXXX`. Reports include:

- authorization scope details (engagement, organization, authorizer, expiry, targets,
  exclusions, authorized ports, source file, notes);
- executive summary with severity counts (`critical`, `high`, `medium`, `low`, `info`) and
  module status counts;
- per-module status, duration, summary, findings and technical JSON data;
- findings sorted by severity with description, evidence, target, recommendation and metadata;
- artifact paths and metadata settings.

`report.json` is the authoritative full-fidelity artifact. TXT and HTML reports include
bounded technical-data excerpts and link back to `report.json` when truncation occurs.
Report content is HTML-escaped and stripped of ANSI/control characters.

---

## Scope enforcement model

Scope enforcement is layered so that no module can bypass it:

1. **Load time** - `Scope.load` validates the schema, requires `authorized: true`, parses
   targets/excludes/ports and rejects expired scopes.
2. **Pre-scan** - the engine validates configuration and target, loads the scope, checks
   the target host and at least one usable web port, and requires at least one authorized
   base URL candidate. This happens before any session folder or network activity.
3. **HTTP** - `ScopedHttpClient` validates every request URL (host and port) before sending.
   Redirects are followed manually; each `Location` target is resolved and validated before
   the next request. Out-of-scope redirects raise `ScopeViolation`. Response bodies are
   capped at `max_body_bytes` (2 MB).
4. **Ports** - `build_port_plan` intersects explicit ports and intensity selections with
   the scope's allowed ranges; Nmap never receives ports outside the authorized ranges.
5. **DNS/subdomains** - `subdomains` only runs when `scope.can_enumerate_subdomains(host)`
   is true (wildcard rule present and synthetic probe label allowed), and each candidate is
   re-checked with `is_host_allowed` before querying.
6. **Module boundary** - if a module raises `ScopeViolation`, the engine records an error
   and stops executing further modules (remaining modules are recorded as skipped).
7. **External scanners** - Nmap/Nuclei/Nikto/WPScan are invoked only with the already
   authorized base URL or scope-constrained port plan.

What scope enforcement does **not** cover: external tools make their own network
connections (for example Nuclei template requests to the target or DNS lookups); they are
only pointed at an in-scope base URL/ports and configured with conservative flags. Always
review scanner templates and rules of engagement before running them.

---

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan/command completed without errors and without triggering `--fail-on`. |
| `1` | `--fail-on` threshold was reached by at least one finding. |
| `2` | Usage, configuration, validation or scope error (invalid/expired/missing scope, out-of-scope target, bad options). No scan was run. |
| `3` | Assessment ran, but at least one module reported an error (for example the target was unreachable for all HTTP modules or a scanner failed). Reports are still written. |
| `130` | Interrupted by the user; partial reports are written for completed modules. |

Precedence after a scan: interrupted (`130`) → module errors (`3`) → failure threshold (`1`)
→ success (`0`).

---

## Testing

```bash
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The suite contains:

- **Unit tests** for port-range math, target/URL validation, scope parsing and matching
  (including exclusions, expiry, wildcards, unknown fields and port restrictions), config
  parsing, header/CSP/cookie analysis, technology detection, port-plan construction, report
  rendering/escaping, scanner command builders and output parsers, and engine orchestration.
- **Local end-to-end tests** that start an in-process `ThreadingHTTPServer` on `127.0.0.1`
  with a temporary scope limited to that IP and port. They run real modules
  (`recon`, `technologies`, `headers`, `directories`) and verify JSON/TXT/HTML reports,
  soft-404 filtering and blocked out-of-scope redirects. No external network is used.

External tool integration tests are skipped by default. To run them against a local
ephemeral target (requires the tools installed):

```bash
NIGHTFALL_RUN_TOOL_TESTS=1 pytest -m integration
```

Useful commands:

```bash
pytest -q
pytest --cov=core --cov=modules --cov=scanners --cov=utils --cov=reports --cov-report=term-missing
pytest -m "not integration"
```

---

## Troubleshooting

- **`The 'dnspython' package is required`** - activate the virtualenv and run
  `pip install -e .` (or `pip install dnspython`).
- **`Scope file must explicitly contain 'authorized: true'`** - add the field exactly as
  shown in `scope.example.yaml`; `"true"` as a string or `yes` is not accepted.
- **`Unknown scope field(s)`** - remove or fix the misspelled field; scope files reject
  extra keys by design.
- **`Scope violation: ... is not authorized`** - add the exact hostname, wildcard or CIDR
  to `targets` (and confirm it is not in `exclude`). For `*.example.com`, also list
  `example.com` if the apex itself is to be scanned.
- **`Scope violation: request to ... on port ... blocked`** - the target or redirect uses
  a port outside `ports`; add the port or use an explicit in-scope URL.
- **Nmap/Nuclei/Nikto/WPScan shows as missing** - install the tool on `PATH`; check with
  `nightfall modules`. The scan still completes and marks the module `skipped`.
- **Nuclei finds nothing or exits with a template error** - run `nuclei -update-templates`
  and make sure it is not blocked by network policy (`-duc` prevents online updates during
  scans).
- **TLS errors against lab targets** - use `--insecure` only on systems you are authorized
  to test.
- **WPScan warns about no API token** - set `WPSCAN_TOKEN`; without it WPScan still reports
  what it can discover, but vulnerability data is limited.
- **Verbose diagnostics** - run with `-v` and inspect `results/<session>/nightfall.log`.

---

## Limitations

- NIGHTFALL performs reconnaissance and template/signature-based checks; it is not an
  exploit framework and does not validate exploitability.
- Technology detection is passive and may miss or misattribute versions; confirm manually
  before vulnerability research.
- Nuclei coverage depends on installed templates; Nikto and WPScan output can contain false
  positives and false negatives.
- Only one target per scan invocation is supported; run the command once per target.
- DNS brute-force uses the system resolver; custom resolvers are not yet configurable.
- WPScan may still fetch its local metadata/update data depending on its own installation
  configuration; `--no-update` disables update checks.

---

## Extending NIGHTFALL

To add a module:

1. Create `modules/<name>.py` with a subclass of `core.module.BaseModule` defining `name`,
   `description`, optional `external_tools`, and `run(self, ctx: ScanContext) -> ModuleResult`.
2. Use `ctx.http` for every HTTP request (never raw `requests`) so scope enforcement and
   redirect validation apply. Use `ctx.module_logger(self.name)` for logs and
   `result.add_finding(...)` for findings.
3. Register the class in `modules/__init__.py` (`MODULE_CLASSES`), add its name and
   description to `ALL_MODULES` / `MODULE_DESCRIPTIONS` / `MODULE_TOOLS` in `core/config.py`,
   and document it in the README.
4. Add unit tests with a fake context/client and, where useful, a local HTTP-server test.

To add a report format, implement a renderer and writer in `reports/generator.py` and add
the format name to `ALL_FORMATS` in `core/config.py`.

---

## Contributing

Contributions that improve reliability, documentation or test coverage are welcome.
Please keep changes focused, add or update tests for behavior changes, and run the full
test suite (`pytest`) before opening a pull request.

---

## License

MIT License. See [LICENSE](LICENSE).

NIGHTFALL is intended for authorized security testing and educational use only. You are
responsible for obtaining explicit written permission before testing any system and for
complying with all applicable laws and engagement rules.
