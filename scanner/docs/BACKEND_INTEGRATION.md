# AegisASM — Scanner ↔ Backend Integration Contract

**Audience:** Sarthak (backend, REST API, database, history, dashboard)
**Owner:** scanner engine team
**Status:** Draft v0.1 — pending final approval
**Schema version:** `1.0.0`

This document defines exactly how the scanner and the backend connect. The scanner is a
black-box CLI process; the backend owns storage, history comparison, risk scoring, alerts,
and presentation. Do not reimplement scanner logic in the backend.

---

## 1. Boundary

| Scanner owns | Backend owns |
|---|---|
| Subdomain enumeration, DNS, HTTP probing, ports, tech fingerprinting, TLS analysis | Receiving scan requests, validating the caller is authorized |
| CVE correlation against NVD + CISA KEV | Persisting the full report and per-phase results |
| Scope validation, rate limiting, concurrency, safe network access | Historical comparison, first/last seen, asset and CVE timelines |
| One complete timestamped JSON snapshot per run | Organization-specific risk scoring, notifications, dashboard |

The scanner **must not** access backend databases. The backend **must not** call NVD/KEV
itself or compute its own asset identifiers.

---

## 2. Invocation model (chosen: CLI subprocess)

The backend runs the scanner as a separate process and reads the JSON file it writes.
This gives crash isolation, a clean Python dependency boundary, and easy local demos.

```text
Frontend → Backend API (domain + options)
        → Backend job → python main.py --domain <root> --all --output <path> --scan-id <uuid> --authorized
        → Scanner writes report atomically → Backend validates + ingests → API/dashboard
```

### Example command (Windows)

```powershell
python main.py `
  --domain example.com `
  --all `
  --output "output/reports/example.com/<scan_id>.json" `
  --scan-id <uuid> `
  --authorized `
  --timeout 10 `
  --concurrency 10 `
  --max-duration 900
```

### Rules

- Invoke with an **argument array**, never a shell-concatenated string. Validate the domain
  server-side before spawning (letters/digits/hyphens/dots, max 253 chars, no wildcard,
  no scheme, no port, no credentials, no IP literals).
- The backend owns scan-id generation, chooses the output path, and passes `--scan-id` so
  a retry can be matched to the original job. The scanner validates the UUID and echoes its
  canonical lowercase form as `scan_id`; compare UUIDs case-insensitively.
- The backend **may not** pass arbitrary user-supplied flags to the process. Only map an
  allowlisted set of internal job options.
- The report file is written atomically (temp file + rename). Backend reads it only after
  the process exits.
- Backend hard timeout must be greater than the scanner's `--max-duration` plus a buffer
  (recommended +120 s). On timeout, kill the process tree
  (`taskkill /PID <pid> /T /F` on Windows, process-group kill on Linux).
- Run under a dedicated low-privilege service account. `AEGIS_CACHE_DIR` must be writable
  by that account for NVD/KEV caching.

### Exit codes

| Code | Meaning | Report file |
|---|---|---|
| 0 | All requested phases completed with status `ok` | Written |
| 1 | Completed with `partial`, `failed`, or `skipped` modules | Written |
| 2 | Invalid input, scope violation, authorization missing, config error | Not written |
| 3 | Aborted at the deadline or by SIGINT | Written (partial report) |
| 4 | Report write failure | Not written |
| 5 | Internal crash | Not written |

The backend must treat a scan as ingestible only if the file exists, parses as JSON, and
`scan_id` matches the job. Exit code alone is not sufficient.

---

## 3. Output contract

### Envelope

```json
{
  "schema_version": "1.0.0",
  "scanner_name": "AegisASM Scanner Engine",
  "scanner_version": "0.1.0",
  "scan_id": "0e3c9a52-7b1d-4f5e-9c2a-6d8f1e4b7a30",
  "scan_timestamp": "2026-11-17T10:15:03Z",
  "target_domain": "example.com",
  "scan_configuration": {},
  "summary": {},
  "phase_results": [],
  "assets": []
}
```

- All timestamps are ISO-8601 UTC with `Z`.
- `scan_configuration` records the effective settings (including `authorized: true`,
  `lab_mode`, enabled modules, timeouts, port selection, tools used/disabled). Secrets such
  as `NVD_API_KEY` are never included.
- `assets` is the merged, current-state view. `phase_results` is the auditable stage trail.
  The backend should persist both: use `assets` for the dashboard and `phase_results` for
  stage-level history ("DNS changed", "new host in enumeration", "new CVE match").
- Every hostname discovered becomes an asset, even if it never resolves. This keeps
  unresolved hosts visible in history.

### `phase_results` (array, ordered by execution)

```json
{
  "phase": "dns_resolver",
  "phase_order": 2,
  "status": "ok",
  "started_at": "2026-11-17T10:15:16Z",
  "finished_at": "2026-11-17T10:15:21Z",
  "duration_seconds": 5.2,
  "counts": { "resolved": 5, "unresolved": 0 },
  "warnings": [],
  "errors": [],
  "findings": {
    "ast_3f9c1a7d2e5b4806": {
      "hostname": "www.example.com",
      "status": "resolved",
      "records": { "A": ["192.0.2.10"], "AAAA": [], "CNAME": [], "MX": [], "NS": [] },
      "ip_addresses": ["192.0.2.10"],
      "error_code": null,
      "errors": {},
      "blocked_ip_addresses": []
    }
  },
  "metadata": {}
}
```

| Field | Values |
|---|---|
| `phase` | `subdomain_enum` (1), `dns_resolver` (2), `port_scanner` (3), `http_probe` (4), `tech_fingerprint` (5), `ssl_analyzer` (6), `cve_correlator` (7) |
| `status` | `ok`, `partial`, `skipped`, `failed` |
| `started_at` / `finished_at` | ISO-8601 UTC strings, or `null` for phases skipped before execution |
| `errors` | Array of `{ message, ...context }`; safe to display or log |
| `metadata` | Phase-specific summary, e.g. CVE feed state or selected port backend |
| `findings` | Object keyed by stable `asset_id`; shape is phase-specific |

Phase `findings` shapes (summarized):

- `subdomain_enum`: `{ hostname, sources: [...], validated: true }`
- `dns_resolver`: `{ hostname, status, records, ip_addresses, error_code, errors, blocked_ip_addresses }`
- `port_scanner`: `{ hostname, ip_addresses, backend_used, open_ports[], detected_services[] }`
- `http_probe`: `{ hostname, observations[] }`
- `tech_fingerprint`: `{ hostname, technologies[] }`
- `ssl_analyzer`: `{ hostname, endpoints[] }`
- `cve_correlator`: `{ hostname, vulnerabilities[] }`; feed state is in `metadata`
  (`feed_available`, `kev_available`, `kev_snapshot_date`, `kev_stale`, `api_key_used`)
  and `summary.cve_feed_available`.

### Asset

```json
{
  "asset_id": "ast_3f9c1a7d2e5b4806",
  "hostname": "www.example.com",
  "discovery_sources": ["subfinder", "crt.sh"],
  "dns_records": { "A": [], "AAAA": [], "CNAME": [], "MX": [], "NS": [] },
  "ip_addresses": [],
  "http_information": [],
  "open_ports": [],
  "detected_services": [],
  "technologies": [],
  "ssl_information": [],
  "vulnerabilities": []
}
```

- `asset_id` is deterministic: `ast_` + first 16 hex chars of `sha256(lowercase(hostname))`.
  It depends **only** on the hostname, never on IPs, ports, or scan time. The backend must
  use it as the asset key across scans.
- Arrays are always present and may be empty. Object shapes are stable within a major
  schema version.
- `http_information` includes: `scheme`, `url`, `port`, `status_code`, `final_url`,
  `page_title`, `server_header`, `content_type`, `response_time_ms`, lower-cased `headers`,
  `redirect_chain[]` with `{ url, status, location, in_scope }` (blocked redirects also carry
  `blocked_reason`), `error`, and `redirect_blocked`.
- `technologies[]`: `{ name, version|null, detection_method, evidence, confidence, cpe }`
  where confidence is `high` (header/banner with version), `medium` (body pattern with
  version), `low` (product only / inferred).
- `ssl_information[]`: `port`, issuer, subject, `valid_from`, `valid_to`, `days_remaining`,
  `subject_alt_names[]`, `is_valid`, `hostname_matches`, `tls_version`, `cipher`, `expired`,
  `not_yet_valid`, `expiring_soon`, `chain_valid`, `verification_error`,
  `legacy_protocols_supported[]`, `error`.
- Out-of-scope redirect destinations are recorded with `in_scope: false` but are **not**
  followed or analyzed.

### Vulnerability object

```json
{
  "cve_id": "CVE-2021-42013",
  "description": "Apache HTTP Server path traversal and RCE.",
  "cvss_score": 9.8,
  "severity": "critical",
  "affected_product": "apache:http_server",
  "detected_version": "2.4.49",
  "affected_version_range": ">= 2.4.49, <= 2.4.50",
  "kev_status": true,
  "match_status": "confirmed",
  "confidence": "high",
  "evidence": "Server header and nmap banner both report Apache/2.4.49",
  "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-42013"],
  "published": "2021-10-05T14:15:00Z",
  "last_modified": "2024-08-13T18:20:00Z",
  "kev_due_date": "2021-11-17T00:00:00Z"
}
```

| Field | Rules |
|---|---|
| `match_status` | `confirmed` = detected version inside an explicit affected range; `potential` = product matched but range ambiguous; `inferred` = product detected, version unknown |
| `severity` | `critical`, `high`, `medium`, `low`, `unknown` (from CVSS base score) |
| `kev_status` | CISA KEV membership **at scan time** |
| `cvss_score` | `null` if NVD has no base score |
| `confidence` | `high`, `medium`, `low` — reflects fingerprint + version evidence quality |

The scanner never reports a CVE as `confirmed` when the version is unknown or the match is
uncertain. `inferred` findings must be visually separated in the dashboard.

### Summary

`summary` contains counts used for list pages and badges:
`hosts_discovered`, `hosts_resolved`, `hosts_unresolved`, `hosts_live`, `open_ports_total`,
`technologies_total`, `vulnerabilities_total`,
`vulnerabilities_by_severity{critical,high,medium,low,unknown}`,
`vulnerabilities_by_match_status{confirmed,potential,inferred}`,
`kev_findings_total`, `module_status{}`, `cve_checked`, `cve_feed_available`,
`duration_seconds`, `aborted`.

### Schema versioning

- SemVer. Backend stores `schema_version` and rejects unknown majors.
- Additive fields can appear in minor versions; the backend must ignore unknown fields.
- Field names and semantics are frozen within a major version.

---

## 4. What the backend must implement

1. **Authorization gate**: record who requested the scan, the asserted authorization, and
   only allow domains the platform's scope policy permits.
2. **Job execution**: queue scans, one active scan per domain, enforce a hard timeout,
   capture stdout/stderr for diagnostics only (never parse logs as data).
3. **Ingestion**:
   - Validate the report against the contract (JSON parse, required fields, `scan_id` match).
   - Store the raw report plus normalized rows.
   - Upsert assets by `asset_id`; update `first_seen`/`last_seen`.
4. **History**:
   - New asset: `asset_id` absent in all previous scans for that root domain.
   - Removed asset: previously present, absent in the current scan (do not delete history).
   - DNS/port/tech/SSL changes: diff current vs previous snapshot; optionally use phase
     findings to attribute the change to a stage.
   - New CVE: `(asset_id, cve_id)` absent in the previous scan.
   - Resolved CVE: present previously, absent now. Also record changes in `match_status`,
     `kev_status`, `cvss_score`, and `severity`.
5. **Risk prioritization**: organization/business context lives here, using scanner
   severity/KEV/confidence as technical inputs.
6. **Notifications and dashboard**.
7. **Retention policy** for raw reports.

### Suggested tables (PostgreSQL example)

```sql
CREATE TABLE scans (
  scan_id         uuid PRIMARY KEY,
  target_domain   text NOT NULL,
  schema_version  text NOT NULL,
  scanner_version text NOT NULL,
  scan_timestamp  timestamptz NOT NULL,
  status          text NOT NULL,            -- ok | partial | aborted
  raw_report      jsonb NOT NULL,
  created_at      timestamptz DEFAULT now()
);

CREATE TABLE scan_phases (
  scan_id       uuid REFERENCES scans(scan_id) ON DELETE CASCADE,
  phase         text NOT NULL,
  phase_order   int NOT NULL,
  status        text NOT NULL,
  started_at    timestamptz,
  finished_at   timestamptz,
  counts        jsonb,
  findings      jsonb NOT NULL,
  PRIMARY KEY (scan_id, phase)
);

CREATE TABLE assets (
  asset_id    text PRIMARY KEY,
  hostname    text UNIQUE NOT NULL,
  first_seen  timestamptz NOT NULL,
  last_seen   timestamptz NOT NULL,
  last_scan_id uuid REFERENCES scans(scan_id)
);

CREATE TABLE vulnerabilities (
  scan_id       uuid REFERENCES scans(scan_id) ON DELETE CASCADE,
  asset_id      text NOT NULL,
  cve_id        text NOT NULL,
  cvss_score    numeric(3,1),
  severity      text,
  kev_status    boolean NOT NULL,
  match_status  text NOT NULL,
  confidence    text NOT NULL,
  evidence      text,
  detail        jsonb NOT NULL,
  PRIMARY KEY (scan_id, asset_id, cve_id)
);
```

A separate current-state table/view should be derived, not hand-edited.

---

## 5. Security requirements for the backend

- Escape all scanner-derived strings (`page_title`, headers, evidence, certificate
  subject/SANs, CVE descriptions) in the UI — this is attacker-controlled content.
- Never expose NVD/KEV cache paths or `NVD_API_KEY` in the UI, logs, or API responses.
- Validate the requested domain before spawning the process; reject wildcards, IPs,
  schemes, ports, Unicode homographs outside IDNA rules.
- Store reports outside the web root; write paths are backend-controlled.
- Restrict who can start scans (authenticated dashboard users only).
- Do not auto-scan arbitrary domains submitted by unauthenticated users. AegisASM is for
  authorized assets only; record the authorization reference per scan.
- Treat the scanner as untrusted for output safety but trusted for scope: the backend must
  not "fix up" out-of-scope data or promote `inferred` matches to `confirmed`.

---

## 6. Integration test checklist (before demo)

- [ ] Run against the local lab domain (`aegis-lab.test` overrides) and validate the report
      with `python -m jsonschema` or the scanner's contract test.
- [ ] Ingest a report, confirm asset IDs match a second run with changed IPs.
- [ ] Add a new lab hostname, rerun, confirm backend flags it as new.
- [ ] Remove a hostname, rerun, confirm it is marked removed, not deleted.
- [ ] Simulate NVD/KEV offline: scanner exits 1 with `cve_feed_available: false`, report
      still ingests.
- [ ] Simulate a missing Nmap binary: port phase falls back to the native TCP scanner
      and reports `backend_used: native`; confirm the backend still shows the phase.
- [ ] Reject a scan without `--authorized`.
- [ ] Verify out-of-scope redirect is recorded with `in_scope: false` and not followed.
- [ ] Confirm a timeout terminates active subprocess work and no invalid partial file is
      ingested without a valid schema.
- [ ] Confirm retry with the same `scan_id` upserts rather than duplicating.

---

## 7. What the backend must not do

- No direct calls to NVD or KEV for scan findings; the scanner is the only correlation engine.
- No re-parsing of stderr/stdout to reconstruct results.
- No changing `asset_id`, hostnames, or vulnerability `match_status`.
- No historical diffing inside the scanner.
- No storing API keys inside scan reports.

---

## 8. Open items

- Final approval of schema `1.0.0` (including `phase_results`).
- Confirm backend database engine (PostgreSQL assumed above).
- Scan-id ownership is resolved: the backend generates UUIDs and passes `--scan-id`.
