"""Read-only HTTP/HTTPS probing with redirect validation and IP pinning."""

from __future__ import annotations

import asyncio
import html
import re
import time
from urllib.parse import urljoin

import httpx

from core.base import BaseModule, ScanAborted, ScanContext
from core.models import HttpObservation, ModuleOutcome
from core.net_guard import PinnedHTTPTransport
from core.scope_validator import ScopeError
from utils.validators import (
    TLS_PORTS,
    WEB_PORTS,
    ValidationError,
    build_url,
    normalize_whitespace,
    truncate,
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def extract_title(body: str) -> str | None:
    match = _TITLE_RE.search(body)
    if not match:
        return None
    value = html.unescape(match.group(1))
    value = re.sub(r"<[^>]+>", " ", value)
    title = normalize_whitespace(value, 300)
    return title or None


def _headers_dict(headers: httpx.Headers) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in headers.multi_items():
        if len(result) >= 100 and key.lower() not in result:
            continue
        key = key.lower()
        cleaned = truncate(" ".join(str(value).split()), 2048)
        if key in result:
            result[key] = truncate(f"{result[key]}, {cleaned}", 4096)
        else:
            result[key] = cleaned
    return result


class HttpProbeModule(BaseModule):
    name = "http_probe"
    phase_order = 4
    requires = ("dns_resolver",)

    async def run(self) -> ModuleOutcome:
        ctx = self.ctx
        cfg = ctx.config
        outcome = ModuleOutcome()
        semaphore = asyncio.Semaphore(cfg.scan.concurrency)
        limits = httpx.Limits(
            max_connections=max(10, cfg.scan.concurrency),
            max_keepalive_connections=max(5, cfg.scan.concurrency // 2),
        )
        transport = PinnedHTTPTransport(
            ctx.resolver, limits=limits, verify=cfg.http.verify_tls, http2=False
        )
        tasks: list[asyncio.Task[None]] = []
        probed: set[tuple[str, str, int]] = set()

        async with httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(cfg.http.timeout),
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": cfg.scan.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Connection": "close",
            },
        ) as client:
            for asset in ctx.store.assets():
                if not asset.ip_addresses:
                    outcome.warn(f"{asset.hostname}: no resolved IPs; HTTP probe skipped")
                    continue
                for scheme, port in self._targets(asset, ctx):
                    key = (asset.hostname, scheme, port)
                    if key in probed:
                        continue
                    probed.add(key)
                    tasks.append(
                        asyncio.create_task(
                            self._probe(client, semaphore, asset.hostname, scheme, port, outcome)
                        )
                    )
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, ScanAborted):
                    raise result
                if isinstance(result, BaseException):
                    outcome.error(f"unexpected HTTP probe error: {result}")

        findings: dict[str, object] = {}
        live_assets = 0
        for asset in ctx.store.assets():
            observations = [item.to_dict() for item in asset.http_information]
            if asset.http_information:
                findings[asset.asset_id] = {
                    "hostname": asset.hostname,
                    "observations": observations,
                }
            if any(item.status_code is not None for item in asset.http_information):
                live_assets += 1

        outcome.findings = findings
        outcome.counts.update(
            {
                "endpoints_probed": len(probed),
                "hosts_with_http": live_assets,
                "live_endpoints": sum(
                    1
                    for asset in ctx.store.assets()
                    for item in asset.http_information
                    if item.status_code is not None
                ),
            }
        )
        if (
            outcome.counts.get("blocked_endpoints")
            or outcome.counts.get("blocked_redirects")
            or outcome.counts.get("probe_errors")
            or outcome.errors
        ):
            outcome.status = "partial"
        return outcome

    async def _read_limited(self, response: httpx.Response, limit: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_bytes():
            if not chunk or total >= limit:
                continue
            remaining = limit - total
            piece = chunk[:remaining]
            chunks.append(piece)
            total += len(piece)
            if total >= limit:
                break
        return b"".join(chunks)

    def _targets(self, asset, ctx: ScanContext) -> list[tuple[str, int]]:
        cfg = ctx.config
        ports: set[int] = set(cfg.http.ports)
        webish = WEB_PORTS | set(cfg.http.extra_web_ports)
        for open_port in asset.open_ports:
            if open_port.state == "open" and open_port.port in webish:
                ports.add(open_port.port)
        targets = []
        for port in sorted(ports):
            scheme = "https" if port in TLS_PORTS else "http"
            targets.append((scheme, port))
        return targets

    async def _probe(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        hostname: str,
        scheme: str,
        port: int,
        outcome: ModuleOutcome,
    ) -> None:
        ctx = self.ctx
        cfg = ctx.config
        async with semaphore:
            ctx.check_deadline()
            initial_url = build_url(scheme, hostname, port)
            observation = HttpObservation(scheme=scheme, url=initial_url, port=port)
            current_url = initial_url
            visited: set[str] = set()
            chain: list[dict[str, object]] = []
            started = time.perf_counter()

            for hop in range(cfg.http.max_redirects + 1):
                try:
                    parsed = ctx.scope.validate_url(current_url)
                    ctx.check_deadline()
                    await ctx.resolver.resolve_validated(parsed.host)
                except ScopeError as exc:
                    observation.error = f"blocked_destination: {exc}"
                    observation.final_url = current_url
                    outcome.counts["blocked_endpoints"] = (
                        outcome.counts.get("blocked_endpoints", 0) + 1
                    )
                    break
                except ValidationError as exc:
                    observation.error = f"invalid_url: {exc}"
                    outcome.counts["probe_errors"] = outcome.counts.get("probe_errors", 0) + 1
                    break

                visited.add(current_url)
                try:
                    async with client.stream("GET", current_url) as response:
                        status = response.status_code
                        headers = _headers_dict(response.headers)
                        content_type = response.headers.get("content-type")
                        encoding = response.charset_encoding or "utf-8"
                        location = response.headers.get("location")
                        body_sample = ""
                        if status not in _REDIRECT_STATUSES or not location:
                            raw = await self._read_limited(response, cfg.http.max_body_bytes)
                            try:
                                body_sample = raw.decode(encoding, errors="replace")
                            except LookupError:
                                body_sample = raw.decode("utf-8", errors="replace")
                except httpx.TimeoutException:
                    observation.error = "timeout"
                    observation.final_url = current_url
                    outcome.counts["probe_errors"] = outcome.counts.get("probe_errors", 0) + 1
                    break
                except httpx.HTTPError as exc:
                    observation.error = f"{type(exc).__name__}: {exc}"
                    observation.final_url = current_url
                    outcome.counts["probe_errors"] = outcome.counts.get("probe_errors", 0) + 1
                    break
                except (OSError, ValueError) as exc:
                    observation.error = f"{type(exc).__name__}: {exc}"
                    observation.final_url = current_url
                    outcome.counts["probe_errors"] = outcome.counts.get("probe_errors", 0) + 1
                    break

                observation.status_code = status
                observation.final_url = current_url
                observation.headers = headers
                observation.content_type = content_type
                observation.server_header = headers.get("server")
                observation.page_title = extract_title(body_sample) if body_sample else None
                observation.body_sample = body_sample
                observation.response_time_ms = int((time.perf_counter() - started) * 1000)

                if status in _REDIRECT_STATUSES and location:
                    next_url = urljoin(current_url, location)
                    entry: dict[str, object] = {
                        "url": current_url,
                        "status": status,
                        "location": next_url,
                        "in_scope": False,
                    }
                    try:
                        next_parsed = ctx.scope.validate_url(next_url)
                    except (ScopeError, ValidationError) as exc:
                        entry["in_scope"] = False
                        entry["blocked_reason"] = str(exc)
                        chain.append(entry)
                        observation.redirect_chain = chain
                        observation.redirect_blocked = True
                        observation.final_url = next_url
                        outcome.counts["blocked_redirects"] = (
                            outcome.counts.get("blocked_redirects", 0) + 1
                        )
                        outcome.warn(
                            f"{hostname}: redirect to out-of-scope URL blocked: {next_url}"
                        )
                        break
                    entry["in_scope"] = True
                    chain.append(entry)
                    observation.redirect_chain = chain
                    if next_parsed.url in visited:
                        observation.error = "redirect_loop"
                        observation.final_url = next_parsed.url
                        outcome.counts["probe_errors"] = (
                            outcome.counts.get("probe_errors", 0) + 1
                        )
                        break
                    if hop >= cfg.http.max_redirects:
                        observation.error = "too_many_redirects"
                        observation.final_url = next_parsed.url
                        outcome.counts["probe_errors"] = (
                            outcome.counts.get("probe_errors", 0) + 1
                        )
                        break
                    current_url = next_parsed.url
                    continue
                break

            observation.redirect_chain = chain
            ctx.store.add_http(hostname, observation)
