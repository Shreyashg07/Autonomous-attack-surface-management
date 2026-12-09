<div align="center">

<img src="./banner.png" alt="AegisASM — Autonomous Attack Surface Management" width="100%">

# 🛡️ AegisASM

### Autonomous Attack Surface Management Platform

**Continuously discover internet-facing assets, track exposure drift over time, correlate software with NVD & CISA KEV, and automate risk alerting.**

[![GitHub](https://img.shields.io/badge/GitHub-Repository-181717?style=for-the-badge&logo=github)](https://github.com/Shreyashg07/AegisASM)
[![Schema Contract](https://img.shields.io/badge/Contract-v1.0.0-00C853?style=for-the-badge)](#ingestion-guarantees)

<br>

![Python](https://img.shields.io/badge/Python_3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React_19-20232A?style=flat-square&logo=react&logoColor=61DAFB)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=flat-square&logo=typescript&logoColor=white)
![Vite](https://img.shields.io/badge/Vite_8-646CFF?style=flat-square&logo=vite&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL_16-316192?style=flat-square&logo=postgresql&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)

<br>

![License](https://img.shields.io/github/license/Shreyashg07/AegisASM?style=flat-square)
![Stars](https://img.shields.io/github/stars/Shreyashg07/AegisASM?style=flat-square)
![Forks](https://img.shields.io/github/forks/Shreyashg07/AegisASM?style=flat-square)
![Issues](https://img.shields.io/github/issues/Shreyashg07/AegisASM?style=flat-square)

</div>

---

## 🔎 What is AegisASM?

**AegisASM** is an autonomous attack surface management (ASM) platform built for security engineers, bug bounty researchers, VAPT teams, and SOC analysts.

It pairs an **authorized black-box external scanner** with a **multi-tenant FastAPI backend** and a **React operations console**. Together they continuously map internet-facing infrastructure, detect snapshot-over-snapshot changes, correlate exposed technologies with known vulnerabilities (**NVD API 2.0 + CISA KEV**), compute explainable risk scores, and route deduplicated alerts to Slack or webhooks.

> ⚠️ **Authorized Use Only:** Active scanning (HTTP probing, TLS inspection, port scanning, DNS brute force) is intrusive. Only scan assets you own or have explicit written permission to assess. The backend requires a non-empty `authorization_reference` per domain, and the scanner enforces an explicit `--authorized` gate.

---

# ✨ Features

## 🛰️ Attack Surface Discovery (Scanner)

- **Subdomain Discovery:** Passive enumeration via `crt.sh` certificate transparency logs with optional `subfinder` and `amass` adapters; active brute force is opt-in.
- **DNS Resolution:** Resolves `A`, `AAAA`, `CNAME`, `MX`, and `NS` records with configurable nameservers.
- **HTTP/HTTPS Probing:** Redirect re-validation, bounded body reads, and capture of status codes, final URLs, titles, server headers, content types, response headers, and redirect chains.
- **Port Scanning:** Nmap integration when available, with a native `asyncio` fallback (top-1000 selections gracefully degrade to top-100 and mark the phase partial when Nmap is absent).
- **Technology Fingerprinting:** Multi-signal detection across headers, cookies, HTML body, page title, URL patterns, and service banners with version extraction and confidence levels.
- **TLS & Certificate Analysis:** Expiry tracking, SAN/hostname matching, chain validity, cipher suite and protocol inspection, and optional legacy-protocol checks.
- **CVE Correlation:** Matches detected software versions against NVD API 2.0 and the CISA KEV catalog, backed by a local SQLite cache with conservative `confirmed`, `potential`, and `inferred` match statuses.
- **Built-In Safety Controls:** Scope validation, `--authorized` execution gate, SSRF/DNS-rebinding protections pinning outbound sockets to validated IPs, and private/cloud-metadata CIDR blocking unless an explicit lab CIDR allowlist is configured.
- **Stable JSON Contract:** Emits `schema_version 1.0.0` reports containing per-phase status, counts, warnings, errors, findings, and metadata.

---

## 🔄 Ingestion & Change Tracking (Backend)

- **Contract-First Ingestion:** Validates every incoming report against `backend/contracts/scanner-report-1.0.0.json` before database persistence.
- **Atomic Integrity & Idempotency:** Writes raw reports atomically with SHA-256 hashing and enforces an idempotent `scan_id` per domain.
- **Chronological Enforcement:** Rejects out-of-order reports and reused `scan_id` values with altered payloads.
- **Normalized Asset Inventory:** Tracks hostnames, IP addresses, DNS records, ports/services, HTTP endpoints, technologies, certificates, and TLS endpoints.
- **Noise-Free Snapshot Diffing:** Computes field-level diffs across scans with severity classification while canonicalizing away volatile fields (`Date`, `Set-Cookie`, `ETag`, response timings).
- **Coverage-Aware Removal Semantics:** Marks assets as removed only when discovery phases completed in both current and previous scans; resolves CVEs only when CVE phase coverage and feed availability are confirmed.
- **Vulnerability Lifecycle Management:** Tracks per-scan observations (`cve_detected`, `cve_still_present`, `cve_reopened`, `cve_resolved`), reopens, and analyst triage states (`open`, `resolved`, `risk_accepted`, `false_positive`).

---

## 📈 Risk Scoring & Alerting

- **Explainable Risk Model v1:** Combines CVSS/severity base, exposure, asset criticality, match status, and confidence with KEV and newness bonuses, plus a priority floor for KEV-confirmed findings.
- **Priority Buckets (`P0`–`P4`):** `P0 ≥ 85`, `P1 ≥ 70`, `P2 ≥ 50`, `P3 ≥ 25`, otherwise `P4`.
- **Smart Alert Generation:** Triggers alerts for significant asset diffs, new or reopened high-risk CVEs, KEV matches, and scan failures with deduplication keys and severity escalation.
- **Transactional Outbox Notifications:** Delivers alerts to Slack and generic webhooks with event filters, minimum severity thresholds, and exponential backoff retries.

---

## ⚙️ Operations & Automation

- **Queue-Backed Orchestration:** Database-backed job queue with single-worker conditional claim semantics, live phase/progress tracking, cancellation, exit codes, log capture, and timeouts.
- **Timezone-Aware Cron Scheduling:** Per-domain recurring scans powered by `croniter`.
- **Deterministic Simulation Mode:** `simulate: true` runs multi-scan synthetic histories through the real ingestion, diffing, and alerting pipeline without requiring live targets.
- **Audit & Raw Artifact Access:** Full API access to raw JSON reports, scanner stdout/stderr logs, and organization-scoped audit trails.

---

## 🔐 Security & Multi-Tenancy

- **Role-Based Multi-Tenancy:** Supports `admin`, `analyst`, `viewer`, and `scanner_service` roles with strict organization-level query isolation.
- **Modern Authentication:** JWT access tokens, rotating hashed refresh tokens (revoked on use or password change), and `argon2-cffi` password hashing.
- **Scoped Ingestion API Keys:** Prefixed, hashed, expirable, and revocable `X-API-Key` credentials scoped to `scan:ingest`.
- **RFC 9457 Error Responses:** Standardized `application/problem+json` error payloads with request IDs and field validation pointers.

---

## 🖥️ Operations Console

- **Overview Dashboard:** Executive KPIs, severity/exposure/risk distribution charts, historical trends, top technologies, activity feed, and recently discovered assets.
- **Attack Surface Graph:** Interactive relationship map visualizing `domain → asset → IP → service` topology.
- **Threat Intelligence:** Vulnerability triage workspace with CISA KEV filtering, CVSS breakdowns, and explainable `risk_factors`.
- **Live Scans:** Real-time queue and execution monitor with progress rings, phase steps, raw log inspection, and job cancellation.
- **History Feed:** Chronological change stream across assets, DNS, ports, TLS certificates, tech stacks, and CVEs.
- **Asset Inventory:** Searchable, filterable asset catalog with exposure/priority filters and an inspection drawer.
- **Alerts Inbox:** Acknowledge/resolve workflows alongside webhook and Slack notification channel management.
- **Offline Demo Mode:** One-click *"Explore demo environment"* on the login screen serving deterministic client-side telemetry with zero backend dependencies.

---

# 🔄 How It Works

### End-to-End Scan Lifecycle

1. **Domain Onboarding:** Register a domain (`POST /api/v1/domains`) with a mandatory, non-empty `authorization_reference`.
2. **Scan Queuing:** Trigger a manual scan (`POST /api/v1/domains/{id}/scan`) or rely on a per-domain cron schedule (enforcing one active job per domain).
3. **Worker Claim & Execution:** `app/worker.py` atomically claims the job via `UPDATE ... RETURNING` and spawns the scanner subprocess with `--authorized` and `--scan-id`.
4. **Phased Discovery:** The scanner executes modules in dependency order (`subdomain → DNS → ports/HTTP → tech → TLS → CVE`), enforces scope/SSRF rules, and writes a JSON report atomically.
5. **Contract Validation & Storage:** `app/services/ingestion.py` verifies the JSON schema, authorization flag, domain/scan ID alignment, idempotency, and chronology before storing the SHA-256-hashed report.
6. **Canonical Projection:** Assets are normalized into relational tables while stripping volatile HTTP/TLS headers and timings.
7. **Coverage-Aware Diffing:** The new snapshot is compared against the prior scan for the same domain, suppressing false removals if any discovery phase was skipped or partial.
8. **Vulnerability Reconciliation & Scoring:** CVEs are matched as new, still present, reopened, or resolved, and Risk Model v1 recalculates asset and vulnerability scores.
9. **Outbox Alerting:** Deduplicated alerts are written to the transactional outbox and dispatched by the worker to configured webhooks/Slack with exponential backoff.
10. **Console & API Consumption:** Dashboards, graphs, and automation workflows query the REST API for live posture and historical drift.

---

# 🏗️ Architecture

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
