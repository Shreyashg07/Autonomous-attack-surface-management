"""CVE correlation against NVD 2.0 and the CISA KEV catalog.

Rules:
- A CVE is `confirmed` only when a detected version falls inside an explicit
  NVD affected range (or equals the exact CPE version).
- `potential` means the product matches but the version/range is ambiguous.
- `inferred` means the product was fingerprinted but its version is unknown.
No exploitation or active verification is performed.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml
from packaging.version import InvalidVersion, Version

from core.base import BaseModule, ScanAborted
from core.models import ModuleOutcome, Technology, Vulnerability, confidence_min
from core.result_merger import AssetStore
from utils.validators import (
    iso_from_datetime,
    severity_from_score,
)

_SEVERITIES = {"critical", "high", "medium", "low", "unknown"}
_PREFERRED_METRICS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


# --------------------------------------------------------------------------- #
# CPE helpers
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CpeParts:
    part: str
    vendor: str
    product: str
    version: str
    base: str


def normalize_cpe(value: str | None) -> CpeParts | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("cpe:2.3:"):
        fields = text.split(":")
        if len(fields) < 5:
            return None
        part = fields[2] or "*"
        vendor = fields[3] or "*"
        product = fields[4] or "*"
        version = fields[5] if len(fields) > 5 and fields[5] else "*"
    elif text.startswith("cpe:/"):
        fields = text[len("cpe:/") :].split(":")
        if len(fields) < 3:
            return None
        part = fields[0] or "*"
        vendor = fields[1] or "*"
        product = fields[2] or "*"
        version = fields[3] if len(fields) > 3 and fields[3] else "*"
    else:
        return None
    if not vendor or not product:
        return None
    base = f"cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*"
    return CpeParts(part=part, vendor=vendor, product=product, version=version, base=base)


def _parse_version(value: str | None) -> Version | None:
    if not value:
        return None
    try:
        return Version(value.strip())
    except InvalidVersion:
        return None


def _versions_equal(detected: Version, candidate: str) -> bool:
    parsed = _parse_version(candidate)
    if parsed is not None:
        return detected == parsed
    return str(detected).lower() == candidate.strip().lower()


def _describe_range(match: dict[str, Any], criteria_version: str) -> str:
    clauses: list[str] = []
    if criteria_version not in ("", "*", "-"):
        clauses.append(f"= {criteria_version}")
    if match.get("versionStartIncluding"):
        clauses.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        clauses.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        clauses.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        clauses.append(f"< {match['versionEndExcluding']}")
    return ", ".join(clauses) if clauses else "* (all versions)"


def evaluate_cpe_match(
    detected_version: str | None, match: dict[str, Any]
) -> tuple[str | None, str]:
    """Return (match_status or None, readable affected range)."""
    criteria = normalize_cpe(str(match.get("criteria") or ""))
    if criteria is None or not match.get("vulnerable", True):
        return None, ""
    criteria_version = criteria.version
    range_text = _describe_range(match, criteria_version)

    if not detected_version:
        return "inferred", range_text
    detected = _parse_version(detected_version)
    if detected is None:
        return "potential", range_text

    if criteria_version not in ("", "*", "-"):
        if not _versions_equal(detected, criteria_version):
            return None, range_text

    lower_including = match.get("versionStartIncluding")
    lower_excluding = match.get("versionStartExcluding")
    upper_including = match.get("versionEndIncluding")
    upper_excluding = match.get("versionEndExcluding")
    has_bounds = any(
        value is not None
        for value in (lower_including, lower_excluding, upper_including, upper_excluding)
    )
    if has_bounds:
        try:
            if lower_including and detected < Version(str(lower_including)):
                return None, range_text
            if lower_excluding and detected <= Version(str(lower_excluding)):
                return None, range_text
            if upper_including and detected > Version(str(upper_including)):
                return None, range_text
            if upper_excluding and detected >= Version(str(upper_excluding)):
                return None, range_text
        except InvalidVersion:
            return "potential", range_text
        return "confirmed", range_text

    if criteria_version not in ("", "*", "-"):
        return "confirmed", range_text
    return "potential", range_text


def _iter_cpe_matches(cve: dict[str, Any]) -> Iterable[dict[str, Any]]:
    for configuration in cve.get("configurations") or []:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes") or []:
            yield from _walk_node(node)


def _walk_node(node: dict[str, Any]) -> Iterable[dict[str, Any]]:
    if not isinstance(node, dict):
        return
    for match in node.get("cpeMatch") or []:
        if isinstance(match, dict):
            yield match
    for child in node.get("children") or []:
        yield from _walk_node(child)


def _metric(cve: dict[str, Any]) -> tuple[float | None, str]:
    metrics = cve.get("metrics") or {}
    for key in _PREFERRED_METRICS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next(
            (item for item in entries if item.get("type") == "Primary"), entries[0]
        )
        data = entry.get("cvssData") or {}
        raw_score = data.get("baseScore")
        if raw_score is None:
            continue
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            continue
        raw_severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or "").lower()
        severity = raw_severity if raw_severity in _SEVERITIES else severity_from_score(score)
        return score, severity
    return None, "unknown"


def _format_timestamp(value: str | None) -> str | None:
    if not value:
        return None
    try:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return iso_from_datetime(parsed)
    except ValueError:
        return value


def _english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        if isinstance(item, dict) and item.get("lang") == "en":
            return str(item.get("value") or "")
    if descriptions and isinstance(descriptions[0], dict):
        return str(descriptions[0].get("value") or "")
    return ""


def _references(cve: dict[str, Any]) -> list[str]:
    result = []
    for item in cve.get("references") or []:
        if isinstance(item, dict) and item.get("url"):
            url = str(item["url"])
            if url not in result:
                result.append(url)
    return result[:20]


# --------------------------------------------------------------------------- #
# Cache + rate limiting
# --------------------------------------------------------------------------- #


class SqliteCache:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS cache "
            "(key TEXT PRIMARY KEY, fetched_at REAL NOT NULL, payload TEXT NOT NULL)"
        )
        self._conn.commit()
        self._lock = threading.Lock()

    def _get(self, key: str) -> tuple[float, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT fetched_at, payload FROM cache WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            return None
        try:
            return float(row[0]), json.loads(row[1])
        except (TypeError, ValueError, json.JSONDecodeError):
            return None

    def get(self, key: str, ttl_hours: float) -> Any | None:
        row = self._get(key)
        if row is None:
            return None
        fetched_at, payload = row
        if ttl_hours > 0 and (time.time() - fetched_at) > ttl_hours * 3600:
            return None
        return payload

    def get_stale(self, key: str) -> Any | None:
        row = self._get(key)
        return row[1] if row else None

    def put(self, key: str, payload: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO cache (key, fetched_at, payload) VALUES (?, ?, ?)",
                (key, time.time(), json.dumps(payload, ensure_ascii=False)),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _NullCache:
    def get(self, key: str, ttl_hours: float) -> Any | None:
        return None

    def get_stale(self, key: str) -> Any | None:
        return None

    def put(self, key: str, payload: Any) -> None:
        return None

    def close(self) -> None:
        return None


class _RateLimiter:
    def __init__(self, requests: int, window: float = 30.0, buffer: float = 1.0) -> None:
        self._lock = asyncio.Lock()
        self._window = window
        self._buffer = buffer
        self._next = 0.0
        self.set_requests(requests)

    def set_requests(self, requests: int) -> None:
        requests = max(1, requests)
        self._interval = (self._window / requests) * (1.0 + self._buffer)

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = time.monotonic() + self._interval


@dataclass(frozen=True)
class ProductQuery:
    key: str
    cpe_base: str | None
    keyword: str | None
    label: str


@dataclass
class KevData:
    records: dict[str, dict[str, Any]]
    snapshot_date: str | None
    available: bool
    stale: bool


# --------------------------------------------------------------------------- #
# Module
# --------------------------------------------------------------------------- #


class CveCorrelatorModule(BaseModule):
    name = "cve_correlator"
    phase_order = 7
    requires = ("tech_fingerprint",)

    def _project_file(self, relative: str) -> Path:
        cwd_candidate = Path.cwd() / relative
        if cwd_candidate.is_file():
            return cwd_candidate
        return Path(__file__).resolve().parent.parent / relative

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        cfg = ctx.config
        outcome = ModuleOutcome()
        self._cpe_alias_map = self._load_cpe_alias_map(outcome)
        cache: SqliteCache | _NullCache
        try:
            cache = SqliteCache(cfg.scan.cache_dir / "cve_cache.sqlite3")
        except (OSError, sqlite3.Error) as exc:
            outcome.warn(f"vulnerability cache unavailable, continuing without cache: {exc}")
            cache = _NullCache()
        self._cache = cache
        self._key_valid = bool(cfg.cve.api_key)
        self._limiter = _RateLimiter(50 if self._key_valid else 5, buffer=cfg.cve.rate_limit_buffer)
        self._api_requests = 0
        self._cache_hits = 0
        self._feed_ok = True
        self._stale_cache_used = False

        queries = self._collect_queries(outcome)
        parsed: dict[str, list[dict[str, Any]]] = {}
        kev = KevData(records={}, snapshot_date=None, available=False, stale=False)

        try:
            timeout = httpx.Timeout(cfg.cve.request_timeout)
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=True,
                trust_env=True,
                headers={
                    "User-Agent": cfg.scan.user_agent,
                    "Accept": "application/json",
                },
            ) as client:
                kev = await self._load_kev(client, outcome)
                for query in queries.values():
                    ctx.check_deadline()
                    try:
                        parsed[query.key] = await self._fetch_product(client, query, outcome)
                    except ScanAborted:
                        raise
                    except Exception as exc:
                        self._feed_ok = False
                        outcome.error(
                            f"NVD query failed for {query.label}: {exc}",
                            product=query.label,
                        )
                        self.log.warning("NVD query failed for %s: %s", query.label, exc)
        finally:
            cache.close()

        vulnerabilities_by_asset = self._correlate(ctx.store, parsed, kev, queries, outcome)
        total = 0
        assets_with_findings = 0
        for asset_id, findings in vulnerabilities_by_asset.items():
            asset = ctx.store.get_by_id(asset_id)
            if asset is None:
                continue
            asset.vulnerabilities = findings
            total += len(findings)
            if findings:
                assets_with_findings += 1
                outcome.findings[asset_id] = {
                    "hostname": asset.hostname,
                    "vulnerabilities": [item.to_dict() for item in findings],
                }
            for finding in findings:
                outcome.counts[finding.match_status] = (
                    outcome.counts.get(finding.match_status, 0) + 1
                )
                if finding.kev_status:
                    outcome.counts["kev"] = outcome.counts.get("kev", 0) + 1

        feed_available = bool(self._feed_ok and kev.available and not kev.stale)
        outcome.counts.update(
            {
                "products_queried": len(queries),
                "vulnerabilities_found": total,
                "assets_with_findings": assets_with_findings,
                "api_requests": self._api_requests,
                "cache_hits": self._cache_hits,
                "unmapped_technologies": outcome.counts.get("unmapped_technologies", 0),
            }
        )
        if not kev.available:
            outcome.warn("CISA KEV catalog unavailable; kev_status is incomplete")
        elif kev.stale:
            outcome.warn("Using stale CISA KEV cache; refresh was not possible")
        if not self._feed_ok:
            outcome.warn("One or more NVD queries failed; CVE results may be incomplete")
        if outcome.counts.get("truncated_findings"):
            outcome.warn(
                f"vulnerability findings were capped at {cfg.cve.max_findings_per_asset} "
                "per asset"
            )
        if not self._feed_ok or not kev.available or kev.stale:
            outcome.status = "partial"
        outcome.metadata.update(
            {
                "feed_available": feed_available,
                "kev_available": kev.available,
                "kev_snapshot_date": kev.snapshot_date,
                "kev_stale": kev.stale,
                "stale_cache_used": self._stale_cache_used,
                "api_requests": self._api_requests,
                "cache_hits": self._cache_hits,
                "api_key_used": bool(cfg.cve.api_key and self._key_valid),
            }
        )
        return outcome

    # ------------------------------------------------------------------ #
    # Query collection + fetching
    # ------------------------------------------------------------------ #

    def _load_cpe_alias_map(self, outcome: ModuleOutcome) -> dict[str, str]:
        path = self._project_file("data/cpe_map.yaml")
        mapping: dict[str, str] = {}
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            outcome.warn(f"CPE map unavailable: {exc}")
            return mapping
        if not isinstance(payload, dict):
            return mapping
        for entry in payload.get("products") or []:
            if not isinstance(entry, dict):
                continue
            parts = normalize_cpe(entry.get("cpe"))
            if parts is None:
                continue
            keys = [entry.get("name")] + list(entry.get("aliases") or [])
            for key in keys:
                if key:
                    mapping[_norm(str(key))] = parts.base
        return mapping

    def _tech_cpe(self, technology: Technology) -> str | None:
        parts = normalize_cpe(technology.cpe)
        if parts is not None:
            return parts.base
        return self._cpe_alias_map.get(_norm(technology.name))

    def _query_for_tech(self, technology: Technology) -> ProductQuery | None:
        if not technology.version and not self.ctx.config.cve.include_inferred:
            return None
        cpe_base = self._tech_cpe(technology)
        if cpe_base:
            return ProductQuery(
                key=f"cpe:{cpe_base}",
                cpe_base=cpe_base,
                keyword=None,
                label=f"{technology.name} ({cpe_base})",
            )
        if self.ctx.config.cve.keyword_fallback:
            keyword = technology.name.strip()
            if keyword:
                return ProductQuery(
                    key=f"kw:{keyword.lower()}",
                    cpe_base=None,
                    keyword=keyword,
                    label=f"{technology.name} (keyword)",
                )
        return None

    def _collect_queries(self, outcome: ModuleOutcome) -> dict[str, ProductQuery]:
        queries: dict[str, ProductQuery] = {}
        unmapped = 0
        for asset in self.ctx.store.assets():
            for technology in asset.technologies:
                query = self._query_for_tech(technology)
                if query is None:
                    unmapped += 1
                    continue
                queries.setdefault(query.key, query)
        max_queries = 30
        if len(queries) > max_queries:
            outcome.warn(
                f"more than {max_queries} distinct products; only the first {max_queries} "
                "will be queried"
            )
            queries = dict(list(queries.items())[:max_queries])
        if unmapped:
            outcome.counts["unmapped_technologies"] = unmapped
            outcome.warn(
                f"{unmapped} technology fingerprint(s) had no CPE mapping and were not queried"
            )
        return queries

    async def _fetch_product(
        self, client: httpx.AsyncClient, query: ProductQuery, outcome: ModuleOutcome
    ) -> list[dict[str, Any]]:
        cfg = self.ctx.config
        collected: list[dict[str, Any]] = []
        start = 0
        for _page in range(cfg.cve.max_pages):
            if start:
                self.ctx.check_deadline()
            cache_key = f"nvd:{query.key}:{start}"
            payload: Any | None = None
            if not self.ctx.refresh_cache:
                payload = self._cache.get(cache_key, cfg.cve.nvd_cache_ttl_hours)
                if payload is not None:
                    self._cache_hits += 1
            if payload is None:
                params: dict[str, Any] = {
                    "resultsPerPage": 2000,
                    "startIndex": start,
                }
                if query.cpe_base:
                    params["virtualMatchString"] = query.cpe_base
                else:
                    params["keywordSearch"] = query.keyword
                try:
                    payload = await self._request_json(client, params)
                    self._cache.put(cache_key, payload)
                except Exception:
                    stale = self._cache.get_stale(cache_key)
                    if stale is None:
                        raise
                    payload = stale
                    self._stale_cache_used = True
                    self._feed_ok = False
                    outcome.warn(f"using stale NVD cache for {query.label}")
            if not isinstance(payload, dict):
                raise ValueError("unexpected NVD response payload")
            vulnerabilities = payload.get("vulnerabilities") or []
            collected.extend(vulnerabilities)
            total_results = int(payload.get("totalResults") or 0)
            start += len(vulnerabilities)
            if not vulnerabilities or start >= total_results:
                break
            if start < total_results and _page == cfg.cve.max_pages - 1:
                outcome.counts["truncated_queries"] = (
                    outcome.counts.get("truncated_queries", 0) + 1
                )
                outcome.warn(
                    f"NVD results for {query.label} truncated at "
                    f"{start} of {total_results}"
                )
        return collected

    async def _request_json(
        self, client: httpx.AsyncClient, params: dict[str, Any], attempts: int = 3
    ) -> dict[str, Any]:
        cfg = self.ctx.config
        last_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            self.ctx.check_deadline()
            await self._limiter.wait()
            headers = {"Accept": "application/json"}
            if self._key_valid and cfg.cve.api_key:
                headers["apiKey"] = cfg.cve.api_key
            try:
                response = await client.get(
                    cfg.cve.nvd_base_url, params=params, headers=headers
                )
            except httpx.HTTPError as exc:
                last_error = exc
                await asyncio.sleep(min(2 ** attempt, 10))
                continue
            self._api_requests += 1
            if response.status_code in (401, 403) and self._key_valid and cfg.cve.api_key:
                self._key_valid = False
                self._limiter.set_requests(5)
                self.log.warning(
                    "NVD rejected the API key; falling back to unauthenticated rate limits"
                )
                last_error = RuntimeError(f"NVD HTTP {response.status_code}")
                continue
            if response.status_code == 429 or response.status_code == 403:
                retry_after = response.headers.get("retry-after")
                try:
                    delay = float(retry_after) if retry_after else 10.0
                except ValueError:
                    delay = 10.0
                last_error = RuntimeError(f"NVD rate limited (HTTP {response.status_code})")
                await asyncio.sleep(min(max(delay, 1.0), 30.0))
                continue
            if response.status_code >= 500:
                last_error = RuntimeError(f"NVD server error HTTP {response.status_code}")
                await asyncio.sleep(min(2 ** attempt, 10))
                continue
            try:
                response.raise_for_status()
                data = response.json()
            except (httpx.HTTPStatusError, ValueError) as exc:
                last_error = exc
                continue
            if not isinstance(data, dict):
                raise ValueError("NVD returned a non-object JSON payload")
            return data
        raise RuntimeError(f"NVD request failed after {attempts} attempts: {last_error}")

    async def _load_kev(
        self, client: httpx.AsyncClient, outcome: ModuleOutcome
    ) -> KevData:
        cfg = self.ctx.config
        payload: Any | None = None
        stale = False
        if not self.ctx.refresh_cache:
            payload = self._cache.get("kev", cfg.cve.kev_cache_ttl_hours)
            if payload is not None:
                self._cache_hits += 1
        if payload is None:
            try:
                await self._limiter.wait()
                response = await client.get(cfg.cve.kev_url)
                self._api_requests += 1
                response.raise_for_status()
                payload = response.json()
                self._cache.put("kev", payload)
            except Exception as exc:
                payload = self._cache.get_stale("kev")
                if payload is None:
                    outcome.warn(f"CISA KEV download failed: {exc}")
                    return KevData({}, None, False, False)
                stale = True
                self._feed_ok = False
                outcome.warn(f"using stale CISA KEV cache: {exc}")
        if not isinstance(payload, dict):
            return KevData({}, None, False, stale)
        records = {}
        for item in payload.get("vulnerabilities") or []:
            if isinstance(item, dict) and item.get("cveID"):
                records[str(item["cveID"]).upper()] = item
        snapshot = payload.get("dateReleased") or payload.get("catalogVersion")
        return KevData(records, snapshot, bool(records), stale)

    # ------------------------------------------------------------------ #
    # Correlation
    # ------------------------------------------------------------------ #

    def _correlate(
        self,
        store: AssetStore,
        parsed: dict[str, list[dict[str, Any]]],
        kev: KevData,
        queries: dict[str, ProductQuery],
        outcome: ModuleOutcome,
    ) -> dict[str, list[Vulnerability]]:
        result: dict[str, list[Vulnerability]] = {}
        for asset in store.assets():
            best: dict[str, Vulnerability] = {}
            for technology in asset.technologies:
                query = self._query_for_tech(technology)
                if query is None or query.key not in parsed:
                    continue
                base_parts = normalize_cpe(query.cpe_base)
                for wrapper in parsed[query.key]:
                    if not isinstance(wrapper, dict):
                        continue
                    cve = wrapper.get("cve") if "cve" in wrapper else wrapper
                    if not isinstance(cve, dict):
                        continue
                    finding = self._build_vulnerability(
                        cve, technology, query, base_parts, kev
                    )
                    if finding is None:
                        continue
                    existing = best.get(finding.cve_id)
                    if existing is None or _finding_rank(finding) > _finding_rank(existing):
                        best[finding.cve_id] = finding
                    else:
                        existing.references = list(
                            dict.fromkeys(existing.references + finding.references)
                        )[:20]

            findings = sorted(best.values(), key=lambda item: item.sort_key(), reverse=True)
            cap = self.ctx.config.cve.max_findings_per_asset
            if len(findings) > cap:
                outcome.counts["truncated_findings"] = (
                    outcome.counts.get("truncated_findings", 0) + 1
                )
                findings = findings[:cap]
            result[asset.asset_id] = findings
        return result

    def _build_vulnerability(
        self,
        cve: dict[str, Any],
        technology: Technology,
        query: ProductQuery,
        base_parts: CpeParts | None,
        kev: KevData,
    ) -> Vulnerability | None:
        status = str(cve.get("vulnStatus") or "")
        if status.lower() == "rejected":
            return None
        cve_id = str(cve.get("id") or "").upper()
        if not cve_id.startswith("CVE-"):
            return None

        candidates: list[tuple[int, str, str, CpeParts]] = []
        priority = {"confirmed": 3, "potential": 2, "inferred": 1}
        for match in _iter_cpe_matches(cve):
            parts = normalize_cpe(str(match.get("criteria") or ""))
            if parts is None:
                continue
            if base_parts is not None and query.cpe_base:
                if base_parts.vendor.lower() not in ("*", parts.vendor.lower()):
                    continue
                if base_parts.product.lower() not in ("*", parts.product.lower()):
                    continue
            match_status, range_text = evaluate_cpe_match(technology.version, match)
            if match_status is None:
                continue
            candidates.append(
                (priority.get(match_status, 0), match_status, range_text, parts)
            )
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, match_status, affected_range, parts = candidates[0]

        if match_status == "inferred" and not self.ctx.config.cve.include_inferred:
            return None

        cvss_score, severity = _metric(cve)
        kev_record = kev.records.get(cve_id)
        kev_status = kev_record is not None
        description = _english_description(cve)
        if not description:
            description = f"{cve_id} (no English description available)"
        evidence_parts = [technology.evidence or technology.detection_method]
        evidence_parts.append(f"NVD CPE: {parts.vendor}:{parts.product}")
        if affected_range:
            evidence_parts.append(f"affected range: {affected_range}")
        if match_status == "inferred":
            evidence_parts.append("detected version unknown")
        confidence = technology.confidence if match_status == "confirmed" else (
            "low" if match_status == "inferred" else confidence_min(technology.confidence, "medium")
        )
        return Vulnerability(
            cve_id=cve_id,
            description=description,
            cvss_score=cvss_score,
            severity=severity,
            affected_product=f"{parts.vendor}:{parts.product}",
            detected_version=technology.version,
            affected_version_range=affected_range or None,
            kev_status=kev_status,
            match_status=match_status,
            confidence=confidence,
            evidence="; ".join(evidence_parts),
            references=_references(cve)[:10],
            published=_format_timestamp(cve.get("published")),
            last_modified=_format_timestamp(cve.get("lastModified")),
            kev_due_date=(
                str(kev_record.get("dueDate"))
                if kev_record and kev_record.get("dueDate")
                else None
            ),
        )


def _norm(value: str) -> str:
    return " ".join(value.strip().lower().split())


def _finding_rank(finding: Vulnerability) -> tuple[int, int, int, float]:
    from utils.validators import CONFIDENCE_RANK, MATCH_RANK, SEVERITY_RANK

    return (
        MATCH_RANK.get(finding.match_status, 0),
        1 if finding.kev_status else 0,
        CONFIDENCE_RANK.get(finding.confidence, 0) * 10
        + SEVERITY_RANK.get(finding.severity, 0),
        finding.cvss_score or 0.0,
    )
