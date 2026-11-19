# AegisASM Scanner Engine

Authorized external attack surface scanner. It discovers subdomains, resolves DNS,
probes HTTP/HTTPS, optionally scans ports, fingerprints technologies, analyzes TLS
certificates, and correlates discovered product versions with NVD CVEs and the CISA KEV
catalog. One run produces one timestamped JSON snapshot for the backend/dashboard.

> **Authorized use only.** Active scanning (HTTP, TLS, port scans, DNS brute force) is
> intrusive. Scan only assets you own or have explicit written permission to assess.
> Active modules refuse to run without an explicit authorization confirmation.

## Features

- Passive subdomain discovery via crt.sh, with optional `subfinder` and `amass` adapters.
- DNS resolution with A/AAAA/CNAME/MX/NS records, plus lab-mode hostname overrides.
- HTTP/HTTPS probing with redirect re-validation, bounded body reads, and title/server
  extraction.
- Port scanning through Nmap when available, with a native asyncio fallback (top-1000
  selections degrade to top-100 and mark the phase `partial` without Nmap).
- Version-aware technology fingerprinting from headers, cookies, body, title, URL, and
  service banners.
- TLS certificate and chain analysis, including expiry, SAN/hostname matching, and optional
  legacy-protocol checks.
- CVE correlation against NVD API 2.0 + CISA KEV, with SQLite caching and conservative
  `confirmed` / `potential` / `inferred` match statuses.
- SSRF/DNS-rebinding protections: every outbound connection is pinned to a validated IP,
  and private/loopback/metadata addresses are blocked unless explicitly allowlisted.
- Stable JSON contract (`schema_version` `1.0.0`) with embedded per-phase results.

## Requirements

- Python 3.11+ (developed and tested on Python 3.14).
- Optional: [Nmap](https://nmap.org/) for better port/service detection.
- Optional: `subfinder` and/or `amass` for additional passive subdomain sources.
- Optional but recommended: a free NVD API key from
  <https://nvd.nist.gov/developers/request-an-api-key>.

On Windows, `python` may be shadowed by the Microsoft Store app alias. Use `py -3.14` or
the venv interpreter `.\.venv\Scripts\python.exe`.

## Setup (Windows PowerShell)

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item config.example.yaml config.yaml
Copy-Item .env.example .env
# Put your NVD API key in .env; never commit .env.
```

Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
cp config.example.yaml config.yaml
cp .env.example .env
```

The scanner loads `NVD_API_KEY` from `.env` or the process environment. Deployment
overrides `AEGIS_CACHE_DIR`, `AEGIS_OUTPUT_DIR`, `AEGIS_LOG_LEVEL`, `AEGIS_TIMEOUT`, and
`AEGIS_CONCURRENCY` are also supported. Secrets are never written into reports or logs.

## Usage

```powershell
# Default: subdomain discovery, DNS, HTTP, technology + TLS fingerprinting
.\.venv\Scripts\python.exe main.py --domain example.com --authorized --output results.json

# Passive discovery only (subdomain enumeration + DNS)
.\.venv\Scripts\python.exe main.py --domain example.com --passive --authorized

# Port scan with the default top-100 list, or a custom selection
.\.venv\Scripts\python.exe main.py --domain example.com --ports --authorized
.\.venv\Scripts\python.exe main.py --domain example.com --ports "22,80,443,8000-8100" --authorized

# Technology fingerprinting and CVE correlation
.\.venv\Scripts\python.exe main.py --domain example.com --tech-detect --authorized
.\.venv\Scripts\python.exe main.py --domain example.com --cve-check --authorized

# Everything, with a backend-supplied scan id
.\.venv\Scripts\python.exe main.py --domain example.com --all `
  --scan-id 0e3c9a52-7b1d-4f5e-9c2a-6d8f1e4b7a30 --authorized
```

If `--output` is omitted, reports go to `output/reports/`. The report is written atomically
(temp file + rename). Run `main.py --help` for all options.

### Module selection and dependencies

| Module | Order | Requires |
|---|---:|---|
| `subdomain_enum` | 1 | - |
| `dns_resolver` | 2 | subdomain discovery |
| `port_scanner` | 3 | DNS |
| `http_probe` | 4 | DNS |
| `tech_fingerprint` | 5 | HTTP |
| `ssl_analyzer` | 6 | HTTP |
| `cve_correlator` | 7 | technology fingerprinting |

Dependencies are pulled in automatically. For example, `--cve-check` enables DNS, HTTP, and
technology fingerprinting as needed. `--passive` cannot be combined with active flags.

### Default behavior and exit codes

With no module flags, the scanner runs subdomain discovery, DNS, HTTP, technology, and TLS.
`--all` additionally enables ports (top-100) and CVE correlation. `--passive` runs only
subdomain discovery and DNS. The subdomain module is passive by default (`active_bruteforce:
false`).

| Exit code | Meaning |
|---|---|
| 0 | All selected phases completed with status `ok` |
| 1 | Completed with `partial`, `failed`, or `skipped` phases; report still written |
| 2 | Invalid input, scope violation, missing authorization, or config error |
| 3 | Aborted at the global deadline or interrupted; partial report written |
| 4 | Report write failure |
| 5 | Unexpected internal crash |

## Lab testing

`.test` hostnames do not resolve publicly. Use lab mode with explicit CIDRs and host
overrides. The scanner still enforces scope and blocks cloud metadata addresses.

```yaml
# config.yaml
safety:
  authorized: true
  lab_mode: true
  allowed_cidrs: ["127.0.0.0/8", "::1/128"]
lab:
  seed_hostnames: [aegis-lab.test, www.aegis-lab.test]
  host_overrides:
    aegis-lab.test: 127.0.0.1
    www.aegis-lab.test: 127.0.0.1
```

```powershell
.\.venv\Scripts\python.exe main.py --domain aegis-lab.test --config config.yaml `
  --seed-host www.aegis-lab.test --host-overrides lab-overrides.json --authorized
```

`lab-overrides.json` is a JSON object mapping hostnames to an IP or a list of IPs. Host
overrides are only accepted in lab mode. DNS is resolved through the safe resolver; normal
system hosts-file entries are intentionally ignored by dnspython.

## Local demo

`demo/run_demo.ps1` starts a local lab server, scans it through the full non-CVE pipeline,
stops the server, and prints the report summary. It makes no requests to public targets.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1 -WithCve
```

The demo writes `output/reports/demo_report.json`. `-WithCve` additionally requires network
access and a valid `NVD_API_KEY`. See `demo/README.md` for the demo files and expected
phases.

## Output

The JSON report contains:

- `schema_version`, `scanner_name`, `scanner_version`, `scan_id`, `scan_timestamp`,
  `target_domain`.
- `scan_configuration`: effective non-secret settings, module list, tool availability.
- `summary`: asset/CVE counts, per-module status, CVE feed availability, duration.
- `phase_results`: ordered audit trail with counts, warnings, errors, findings, metadata.
- `assets`: merged current state per hostname, including DNS, HTTP observations, ports,
  services, technologies, TLS information, and vulnerabilities.

The machine-readable schema is at `schemas/report.schema.json`, and a sanitized lab
example is at `examples/sample_report.json`. The backend integration contract is
documented in `docs/BACKEND_INTEGRATION.md`.

Vulnerability matches are deliberately conservative:

- `confirmed`: the detected version is inside an explicit affected NVD range.
- `potential`: product matched but version/range comparison is ambiguous.
- `inferred`: product was fingerprinted but its version is unknown.

No exploitation or active vulnerability verification is performed.

## Configuration

Configuration precedence is CLI flags > `AEGIS_*` environment variables > `config.yaml` >
built-in defaults. See `config.example.yaml` for all sections. Useful knobs:

- `scan.timeout`, `scan.max_duration`, `scan.concurrency`
- `subdomain.sources`, `subdomain.passive_only`
- `dns.nameservers`, `http.ports`, `http.extra_web_ports`
- `ports.selection`, `ports.backend`
- `cve.include_inferred`, `cve.max_pages`, cache TTLs

Use `--refresh-cache` to bypass cached NVD/KEV responses.

## Tests and lint

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\ruff.exe check .
```

Tests include unit coverage for scope/IP policy, URL/DNS safety, CVE version matching,
technology merging, the report schema, and an end-to-end lab scan against a local HTTP
server with pinned networking.

## Project layout

```text
main.py                  CLI entry point
config.py                layered configuration and validation
core/                    orchestration, models, scope, safe networking, output
modules/                 scanner phases
data/                    technology fingerprints and CPE mappings
schemas/                 JSON report schema
examples/                sanitized sample report
demo/                    local lab server and demo runner
tests/                   pytest suite
docs/                    backend integration contract
```
