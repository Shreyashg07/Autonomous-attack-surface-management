# AegisASM — Autonomous Attack Surface Management

AegisASM is an autonomous attack surface management (ASM) platform. It pairs an
authorized black-box external scanner with a multi-tenant FastAPI backend and a React
operations console. Together they continuously discover internet-facing assets, track how
they change over time, correlate exposed software with known vulnerabilities (NVD + CISA
KEV), score risk, raise alerts, and deliver notifications.

> **Authorized use only.** Active scanning (HTTP, TLS, port scans, DNS brute force) is
> intrusive. Only scan assets you own or have explicit written permission to assess.

---

## Table of contents

- [Features](#features)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Resources and tech stack](#resources-and-tech-stack)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Quick start (Docker Compose)](#quick-start-docker-compose)
- [Local development](#local-development)
- [Scanner usage](#scanner-usage)
- [Frontend console](#frontend-console)
- [Configuration](#configuration)
- [API overview](#api-overview)
- [Risk model v1](#risk-model-v1)
- [Ingestion guarantees](#ingestion-guarantees)
- [Tests and linting](#tests-and-linting)
- [Security and responsible use](#security-and-responsible-use)

---

## Features

### Attack surface discovery (scanner)

- **Subdomain discovery** via crt.sh certificate transparency logs, with optional
  `subfinder` and `amass` adapters. Passive by default; active brute force is opt-in.
- **DNS resolution** for A, AAAA, CNAME, MX, and NS records with configurable nameservers.
- **HTTP/HTTPS probing** with redirect re-validation, bounded body reads, and capture of
  status code, final URL, title, server header, content type, headers, and redirect chains.
- **Port scanning** through Nmap when available, with a native asyncio fallback. Top-1000
  selections degrade to top-100 and mark the phase `partial` when Nmap is absent.
- **Technology fingerprinting** from headers, cookies, body, title, URL, and service
  banners, including version detection and confidence levels.
- **TLS/certificate analysis**: expiry, SAN/hostname matching, chain validity, cipher and
  protocol version, and optional legacy-protocol checks.
- **CVE correlation** against NVD API 2.0 and the CISA KEV catalog, backed by a local
  SQLite cache, with conservative `confirmed` / `potential` / `inferred` match statuses.
- **Safety controls**: scope validation, `--authorized` gate, SSRF/DNS-rebinding
  protections that pin every outbound connection to a validated IP, and private/metadata
  address blocking unless an explicit lab CIDR allowlist is configured.
- **Stable JSON contract** (`schema_version` `1.0.0`) with per-phase status, counts,
  warnings, errors, findings, and metadata.

### Ingestion and change tracking (backend)

- **Contract-first ingestion** validates every report against
  `backend/contracts/scanner-report-1.0.0.json` before persistence.
- **Atomic raw report storage** on disk with SHA-256 hashing for integrity and an
  idempotent `scan_id` per domain.
- **Chronological enforcement**: out-of-order reports and reused IDs with different
  content are rejected.
- **Asset inventory** covering assets/hostnames, IP addresses, DNS records, ports and
  services, HTTP endpoints, technologies, certificates, and TLS endpoints.
- **Snapshot diffing** across scans for assets, DNS records, IPs, ports, services,
  technologies, HTTP endpoints, TLS certificates, and CVEs, with field-level changes and
  severity classification.
- **Coverage-aware removal semantics**: assets are only marked removed when discovery
  phases completed in both the current and previous scans; CVE resolution requires CVE
  phase coverage and an available feed.
- **Vulnerability lifecycle** with per-scan observations (`cve_detected`,
  `cve_still_present`, `cve_reopened`, `cve_resolved`), reopen handling, and triage states
  (`open`, `resolved`, `risk_accepted`, `false_positive`).

### Risk scoring and alerting

- **Risk model v1** combines CVSS/severity base, exposure, asset criticality, match
  status, and confidence, plus KEV and newness bonuses. KEV-confirmed findings receive a
  priority floor.
- **Priority buckets** P0–P4 (P0 ≥ 85, P1 ≥ 70, P2 ≥ 50, P3 ≥ 25, otherwise P4).
- **Alert generation** for significant diffs, new/reopened high-risk CVEs, KEV findings,
  and scan failures, with dedupe keys and severity escalation.
- **Notification channels** (generic webhook and Slack) with event filters, minimum
  severity, delivery retries with exponential backoff, and a transactional outbox.
- **Scan failure alerts** and per-job error codes/messages.

### Operations and automation

- **Scan orchestration** with a database-backed queue, single-worker claim semantics, job
  progress/phase tracking, cancellation, exit codes, log capture, and timeouts.
- **Cron scheduling** per domain with timezone support (croniter-based `next_run_at`).
- **Simulated demo scans** (`simulate: true`) that generate deterministic multi-scan
  histories through the real ingestion pipeline; ideal for demos without a scanner.
- **Raw report and log access** through the API.
- **Dashboard endpoints** for summary, trends, top risks, activity feed, and the attack
  surface graph.

### Security and multi-tenancy

- **Organizations and users** with roles `admin`, `analyst`, `viewer`, and
  `scanner_service`; every query is scoped to the user's organization.
- **Authentication**: JWT access tokens, rotating refresh tokens (hashed at rest, revocable
  on use), Argon2 password hashing, and password-change token revocation.
- **Scoped API keys** (hashed, prefixed, expirable, revocable) for machine-to-machine
  ingestion via `X-API-Key` and the `scan:ingest` scope.
- **Audit logging** for authentication, domain, schedule, scan, and triage actions.
- **Problem+JSON error responses** with request IDs and validation pointers.

### Web console

- **Overview dashboard** with KPIs, severity/exposure/risk distribution charts, trend
  chart, top technologies, activity feed, and recent assets.
- **Attack Surface graph** showing domain → asset → IP → service relationships.
- **Threat Intelligence** view for vulnerability triage, KEV filtering, search, CVSS, and
  risk factors.
- **Live Scans** view with queue/running/completed jobs, progress rings, phase steps,
  logs, and cancellation.
- **History** feed of every detected change with entity/severity filters.
- **Assets** inventory with search, exposure/status/priority filters, and a detail drawer.
- **Alerts** inbox with acknowledge/resolve flows and notification-channel management.
- **Offline demo mode**: the login screen offers *Explore demo environment*, which serves
  deterministic synthetic telemetry without a backend or scanner.

---

## How it works

### End-to-end scan lifecycle

1. **Onboard a domain** (`POST /api/v1/domains`) with a non-empty
   `authorization_reference`. Scans cannot be queued without it.
2. **Queue a scan** manually (`POST /api/v1/domains/{id}/scan`) or via a cron schedule.
   Options select modules, timeouts, concurrency, lab mode, and simulation. Only one
   active job per domain is allowed.
3. **Worker claims the job** (`app/worker.py`) using a conditional `UPDATE ... RETURNING`
   claim, then launches the scanner as a subprocess with `--authorized` and the
   backend-generated `--scan-id`.
4. **Scanner runs its phases** in dependency order (subdomain → DNS → ports/HTTP → tech →
   TLS → CVE), enforces scope and SSRF protections, and writes a timestamped JSON report
   atomically.
5. **Backend ingests the report** (`app/services/ingestion.py`): schema/contract
   validation, authorization assertion check, domain/scan-ID match, idempotency and
   chronology checks, atomic raw-report storage with SHA-256, and phase persistence.
6. **Assets are canonicalized and projected** into normalized tables (IPs, DNS, services,
   HTTP endpoints, technologies, certificates, TLS endpoints). Volatile fields such as
   `Date`, `Set-Cookie`, `ETag`, and response timings are excluded from change detection.
7. **Diffing** compares the new snapshot with the previous scan for the same domain.
   Coverage rules prevent false removals when a discovery phase did not run successfully.
8. **Vulnerabilities are reconciled** per asset/CVE: new detections, still-present
   observations, reopens, and (only with CVE coverage) resolutions. Risk is recomputed.
9. **Alerts are emitted and deduplicated**, then queued through an outbox. The worker
   expands them into notification deliveries and posts to configured webhooks/Slack with
   retries and exponential backoff.
10. **Dashboards and automation consume** the REST API: summaries, trends, top risks,
    attack surface graph, change feeds, asset history, and vulnerability observations.

### Architecture

```text
                      +-----------------------------+
                      |   React + Vite console      |
                      |   (browser, demo mode opt.) |
                      +--------------+--------------+
                                     | HTTPS / JSON
                      +--------------v--------------+
                      |      FastAPI REST API       |
                      |  auth, domains, assets,     |
                      |  scans, vulns, alerts,      |
                      |  dashboard, ingestion       |
                      +------+---------------+------+
                             |               |
                 +-----------+----+   +------v---------------------+
                 |  SQLAlchemy    |   |  Filesystem object storage |
                 |  SQLite /      |   |  raw reports + scan logs   |
                 |  PostgreSQL    |   +----------------------------+
                 +-----------+----+
                             |
                 +-----------v-------------------+
                 |    Background worker          |
                 |  queue claim, scheduler,      |
                 |  notifications, report ingest |
                 +-----------+-------------------+
                             | subprocess (authorized)
                 +-----------v-------------------+
                 |   AegisASM scanner engine     |
                 |  subdomains, DNS, HTTP, ports,|
                 |  tech fp, TLS, CVE correlation|
                 +------+--------+--------+------+
                        |        |        |
                   crt.sh /   target     NVD API 2.0
                   subfinder   hosts     + CISA KEV
                   / amass
```

The scanner is a black-box CLI process. The backend never re-implements scanning and does
not call NVD/KEV directly; it validates and ingests the scanner's timestamped JSON
reports. This keeps the scanning engine independently runnable and testable.

---

## Resources and tech stack

### Backend

| Resource | Used for |
|---|---|
| Python 3.11+ | Runtime (Docker image uses 3.13-slim) |
| FastAPI + Uvicorn | REST API, OpenAPI docs, lifespan worker |
| SQLAlchemy 2 (async) | ORM and async sessions |
| SQLite (aiosqlite) / PostgreSQL 16 (asyncpg) | Local and production databases |
| Alembic | Schema migrations |
| Pydantic v2 + pydantic-settings | Validation and environment configuration |
| PyJWT | Access tokens |
| argon2-cffi | Password hashing |
| httpx | Webhook/Slack notification delivery |
| jsonschema | Scanner report contract validation |
| croniter | Cron schedules with timezones |
| dnspython, PyYAML, cryptography | Scanner runtime support in the worker image |
| pytest, pytest-asyncio, ruff | Tests and linting |

### Frontend

| Resource | Used for |
|---|---|
| React 19 + TypeScript | UI and type safety |
| Vite 8 | Dev server, build, API proxy |
| React Router 7 | Client-side routing |
| Recharts 3 | Trend, severity, exposure, and risk charts |
| lucide-react | Icon set |
| Custom CSS | Dark "operations console" theme |

### Scanner

| Resource | Used for |
|---|---|
| Python 3.11+ asyncio | Concurrent scan pipeline |
| dnspython | DNS resolution |
| httpx + httpcore + certifi | HTTP probing |
| cryptography | TLS/certificate inspection |
| PyYAML, packaging | Config and version handling |
| jsonschema, respx, pytest | Contract tests and HTTP mocking |
| **Nmap** (optional) | Port/service detection |
| **subfinder / amass** (optional) | Additional passive subdomain sources |
| **NVD API 2.0** | CVE data (free API key recommended) |
| **CISA KEV catalog** | Known-exploited vulnerability flags |
| **crt.sh** | Certificate transparency subdomain discovery |

### Dev and deployment

| Resource | Used for |
|---|---|
| Docker + Docker Compose | PostgreSQL, migrations, API, and worker |
| Alembic CLI | Migration management |
| pytest / ruff / `tsc` / `vite build` | Verification |

No paid services are required. The scanner works without Nmap, subfinder, amass, or an NVD
key, but results are richer with them.

---

## Repository layout

```text
.
|-- backend/                      FastAPI backend, worker, migrations, tests
|   |-- app/
|   |   |-- api/                  REST routers, dependencies, serializers
|   |   |-- core/                 settings, security, errors, logging
|   |   |-- db/                   SQLAlchemy models, sessions, seed/bootstrap
|   |   |-- schemas/              Pydantic request/response schemas
|   |   `-- services/             ingestion, diff, risk, alerts, scanning,
|   |                             notifications, dashboard, normalization, demo
|   |-- contracts/                Scanner JSON contract (v1.0.0)
|   |-- migrations/               Alembic migrations
|   |-- tests/                    Pytest suite
|   |-- docker-compose.yml        PostgreSQL + migrate + API + worker
|   `-- Dockerfile                Python 3.13-slim image
|-- frontend/                     React/Vite attack surface console
|   |-- src/components/           shell, charts, graph, drawers, UI primitives
|   |-- src/lib/                  API client, auth, demo data, hooks, types
|   `-- src/pages/                Overview, Attack Surface, Threat Intel,
|                                 Live Scans, History, Assets, Alerts, Login
`-- scanner/                      Authorized Python scanner engine
    |-- main.py                   CLI entry point
    |-- config.py                 Layered YAML/env/CLI configuration
    |-- core/                     orchestration, models, scope, safe networking
    |-- modules/                  subdomain, DNS, HTTP, ports, tech, TLS, CVE
    |-- data/                     fingerprints and CPE mappings
    |-- schemas/                  machine-readable report schema
    |-- demo/                     local lab server and demo runner
    |-- tests/                    pytest suite
    `-- docs/BACKEND_INTEGRATION.md
```

---

## Requirements

- **Python 3.11+** for the backend and scanner (Python 3.13 is used locally; the Docker
  image uses 3.13-slim)
- **Node.js 20+ and npm** for the frontend console
- Optional: **Docker + Docker Compose** for the PostgreSQL deployment
- Optional for richer scans: **Nmap**, **subfinder**, **amass**, and a free
  **NVD API key**

---

## Quick start (Docker Compose)

```powershell
cd backend
Copy-Item .env.example .env
docker compose up --build
```

Compose starts:

1. **db** — PostgreSQL 16 with a healthcheck and persistent volume
2. **migrate** — one-shot `alembic upgrade head`
3. **api** — FastAPI on `http://127.0.0.1:8000` (worker disabled)
4. **worker** — scan queue, scheduler, and notification delivery

The scanner directory is mounted read-only into the API and read/write into the worker so
it can write cache data. Raw reports live on the shared `aegis_reports` volume.

> Replace the default administrator password and `SECRET_KEY` in `.env` before exposing
> the stack.

---

## Local development

### Backend (Windows PowerShell)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m app.cli init-db
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

The API is served at `http://127.0.0.1:8000`; interactive OpenAPI docs are at `/docs`.
With the default `.env.example`, `init-db` seeds an organization and administrator:

```text
email:    admin@aegisasm.com
password: ChangeMe123!
```

Change these before any non-local deployment. Run the worker in a second terminal (or
leave `WORKER_ENABLED=true` so the API process hosts it):

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.worker
```

### Backend (Linux/macOS)

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
.venv/bin/python -m app.cli init-db
.venv/bin/python -m uvicorn app.main:app --reload
```

### Scanner

```powershell
cd scanner
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item config.example.yaml config.yaml
Copy-Item .env.example .env
```

Put your NVD API key in `scanner/.env` (`NVD_API_KEY=...`). Never commit `.env` files.

The backend auto-detects `../scanner` and its virtualenv. Override with `SCANNER_ROOT` and
`SCANNER_PYTHON` if needed. Every scan requires a non-empty `authorization_reference` on
the domain; the backend passes `--authorized` to the scanner only after that check.

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Vite serves the console at `http://127.0.0.1:5173` and proxies `/api` and `/health` to the
backend at `http://127.0.0.1:8000`. Set `VITE_API_URL` if the API is not at `/api/v1`.

Useful commands:

```powershell
npm run typecheck
npm run build
npm run preview
```

The production build is written to `frontend/dist/`.

---

## Scanner usage

The scanner can be run standalone for testing or CI:

```powershell
cd scanner
# Default: subdomain discovery, DNS, HTTP, technology + TLS fingerprinting
.\.venv\Scripts\python.exe main.py --domain example.com --authorized --output results.json

# Passive discovery only
.\.venv\Scripts\python.exe main.py --domain example.com --passive --authorized

# Port scan (top-100 by default) and CVE correlation
.\.venv\Scripts\python.exe main.py --domain example.com --ports --authorized
.\.venv\Scripts\python.exe main.py --domain example.com --cve-check --authorized

# Everything, with a backend-supplied scan id
.\.venv\Scripts\python.exe main.py --domain example.com --all `
  --scan-id 0e3c9a52-7b1d-4f5e-9c2a-6d8f1e4b7a30 --authorized
```

Module order and dependencies: `subdomain_enum` → `dns_resolver` → `port_scanner` /
`http_probe` → `tech_fingerprint` → `ssl_analyzer` → `cve_correlator`. Requesting a module
pulls in its prerequisites. `--passive` cannot be combined with active flags. The scanner
writes reports atomically and exits `0` only when all selected phases complete with status
`ok`; partial/failed phases still write a report and exit `1`.

A local, no-public-traffic demo is available:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
```

See `scanner/README.md` and `scanner/docs/BACKEND_INTEGRATION.md` for the full CLI,
configuration, lab mode, and contract details.

---

## Frontend console

Routes:

| Route | Purpose |
|---|---|
| `/login` | Sign in or "Explore demo environment" |
| `/` | Overview KPIs, charts, activity, recent assets |
| `/attack-surface` | Interactive domain → asset → IP → service graph |
| `/threat-intel` | Vulnerability triage, KEV filter, CVSS/risk details |
| `/scans` | Live/queued/completed scan jobs, phases, logs, cancel |
| `/history` | Change feed across assets, ports, TLS, stack, CVEs |
| `/assets` | Searchable/filterable asset inventory with detail drawer |
| `/alerts` | Alert inbox with acknowledge/resolve and channels |

Demo mode is entirely client-side (`frontend/src/lib/demo.ts`) and deterministic, so the
UI can be shown without a backend or scanner.

---

## Configuration

### Backend environment (`backend/.env`)

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `sqlite+aiosqlite:///./aegisasm.db` locally or `postgresql+asyncpg://...` |
| `SECRET_KEY` | JWT signing secret; replace in production |
| `ACCESS_TOKEN_EXPIRE_MINUTES` / `REFRESH_TOKEN_EXPIRE_DAYS` | Token lifetimes |
| `AUTO_CREATE_TABLES` / `SEED_DEMO_DATA` | Local bootstrap behavior |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` / `ADMIN_NAME` / `ORGANIZATION_NAME` | Seeded org/admin |
| `CORS_ORIGINS` | Comma-separated allowed origins |
| `OBJECT_STORAGE_DIR` / `MAX_REPORT_BYTES` | Raw report storage and size cap |
| `WORKER_ENABLED` / `WORKER_POLL_SECONDS` | In-process worker behavior |
| `SCANNER_ROOT` / `SCANNER_PYTHON` / `SCANNER_MAIN` | Scanner process integration |
| `SCANNER_DEFAULT_TIMEOUT` / `SCANNER_DEFAULT_CONCURRENCY` / `SCANNER_DEFAULT_MAX_DURATION` | Default scan knobs |
| `SCANNER_TIMEOUT_BUFFER_SECONDS` | Extra deadline before the worker kills the scanner |
| `RISK_KEV_BONUS` / `RISK_NEW_BONUS` / `RISK_KEV_FLOOR` | Risk model weights |

### Scanner configuration (`scanner/config.yaml`)

Precedence: **CLI flags > `AEGIS_*` environment variables > `config.yaml` > defaults**.
Sections include `scan`, `safety`, `lab`, `subdomain`, `dns`, `http`, `ports`, `tech`,
`ssl`, and `cve`. Common overrides include `AEGIS_CACHE_DIR`, `AEGIS_OUTPUT_DIR`,
`AEGIS_LOG_LEVEL`, `AEGIS_TIMEOUT`, and `AEGIS_CONCURRENCY`. Secrets are never written into
reports or logs.

### Database migrations

Alembic migrations live in `backend/migrations`. From `backend/`:

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"
.\.venv\Scripts\python.exe -m alembic downgrade -1
```

`python -m app.cli init-db` is intended for local bootstrap and tests; use Alembic for
managed environments. The Compose stack runs a one-shot `migrate` service before the API
and worker start.

---

## API overview

All application routes are under `/api/v1`; health checks are `/health` and
`/health/ready`. OpenAPI docs are served at `/docs`.

| Area | Endpoints |
|---|---|
| Authentication | `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `PATCH /auth/me/password` |
| Domains | CRUD, per-domain scans, manual scan launch (`POST /domains/{id}/scan`) |
| Schedules | `GET/PUT/DELETE /domains/{id}/schedule` |
| Assets | List/detail, `PATCH` criticality/tags, history, vulnerabilities, changes |
| Scans | List runs/jobs, job detail/cancel, run detail, diff, raw report |
| Vulnerabilities | List/detail, triage `PATCH`, observation history |
| Changes | Global change/diff feed and entry detail |
| Alerts | List/detail, acknowledge/resolve, notification channel CRUD and test |
| Dashboard | `summary`, `trends`, `top-risks`, `activity`, `attack-surface` |
| Ingestion | `POST /ingest/scans` with `X-API-Key` and scope `scan:ingest` |
| Administration | Users, API keys, audit logs (admin) |

Roles are `admin`, `analyst`, `viewer`, and `scanner_service`. API keys are hashed and
scoped; refresh tokens rotate on use. Raw reports and logs are retrievable per scan.

---

## Risk model v1

Risk is computed per vulnerability and rolled up to the asset (maximum open score):

```text
weighted = (CVSS or severity base)
         x exposure
         x asset criticality
         x match status
         x confidence
score = min(100, (weighted + KEV bonus + newness bonus) * 10)
```

Multipliers:

| Factor | Values |
|---|---|
| Severity base (no CVSS) | critical 9.5, high 8.0, medium 5.5, low 3.0, unknown 4.0 |
| Exposure | internet 1.00, unknown 0.90, internal 0.75 |
| Asset criticality | critical 1.30, high 1.15, medium 1.00, low 0.85, info 0.70 |
| Match status | confirmed 1.00, potential 0.85, inferred 0.65 |
| Confidence | high 1.00, medium 0.92, low 0.85 (forced low without evidence) |
| KEV bonus / newness bonus | defaults `+0.75` / `+0.5` (configurable) |
| KEV floor | 70 when KEV and match is confirmed/potential |

Priorities: **P0 ≥ 85, P1 ≥ 70, P2 ≥ 50, P3 ≥ 25, otherwise P4**. Every score stores its
`risk_factors` for explainability and a model version (`1.0`).

---

## Ingestion guarantees

- Reports are validated against `backend/contracts/scanner-report-1.0.0.json` before
  persistence.
- The report must assert `scan_configuration.safety.authorized = true` and its
  `target_domain` must match the queued domain.
- `scan_id` is idempotent per domain; a reused ID with different content is rejected.
- Reports older than the latest ingested scan for the domain are rejected.
- The first scan is a baseline and produces no asset-removal diffs.
- Asset removals require discovery coverage across the current and previous scans.
- CVE resolution requires CVE phase coverage and an available feed.
- Raw reports are stored atomically (temp file + rename), hashed with SHA-256, and
  deduplicated by content hash.
- Volatile HTTP/TLS fields (dates, cookies, ETags, response times) are canonicalized away
  so they do not create noisy diffs.

---

## Tests and linting

Backend (from `backend/`):

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check app tests migrations
```

Tests use an isolated SQLite database and report directory under `backend/data/`; they do
not touch the development database.

Scanner (from `scanner/`):

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\ruff.exe check .
```

Coverage includes scope/IP policy, URL/DNS safety, CVE version matching, technology
merging, report schema contract, and an end-to-end lab scan against a local HTTP server.

Frontend (from `frontend/`):

```powershell
npm run typecheck
npm run build
```

---

## Security and responsible use

- **Authorization is mandatory.** Active scanning is intrusive; scan only assets you own
  or are explicitly permitted to assess. The backend requires
  `authorization_reference`; the scanner requires `--authorized`.
- Replace the default administrator password and `SECRET_KEY` before deployment.
- Serve the API behind TLS, restrict `CORS_ORIGINS`, and keep secrets in `.env` (never
  commit them).
- API keys are hashed and scoped; rotate or revoke them as needed.
- Notification channel URLs are redacted in API responses. Treat webhook endpoints as
  trusted infrastructure and monitor them.
- The scanner blocks private, loopback, link-local, and cloud metadata addresses by
  default. Lab mode requires explicit CIDRs and host overrides and should never be used
  against production targets.
- Keep raw reports and the database on encrypted storage, and back up both.

---

## Further documentation

- `scanner/README.md` — scanner CLI, modules, lab mode, configuration, exit codes
- `scanner/docs/BACKEND_INTEGRATION.md` — report contract and backend integration details
- `http://127.0.0.1:8000/docs` — interactive OpenAPI documentation
