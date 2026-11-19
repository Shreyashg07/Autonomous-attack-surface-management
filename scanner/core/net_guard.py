"""SSRF / DNS-rebinding resistant networking.

The HTTP client never resolves a hostname itself. A custom httpcore network
backend resolves through `SafeResolver`, validates every returned address via
`ScopeValidator`, and connects to the validated IP. The original hostname is
still used for TLS SNI and the Host header.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from collections.abc import Iterable
from dataclasses import dataclass

import certifi
import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver
import httpcore
import httpx

from core.scope_validator import BlockedAddressError, ScopeError, ScopeValidator
from utils.validators import ValidationError, normalize_hostname


class ResolutionError(ScopeError):
    pass


@dataclass
class _CacheEntry:
    expires_at: float
    addresses: tuple[str, ...]


class SafeResolver:
    """Resolver used before every connection, with a short-lived cache."""

    def __init__(
        self,
        scope: ScopeValidator,
        overrides: dict[str, list[str]] | None = None,
        nameservers: Iterable[str] = (),
        timeout: float = 5.0,
        lifetime: float = 10.0,
        cache_ttl: float = 30.0,
    ) -> None:
        self.scope = scope
        self.overrides = {key.lower(): list(value) for key, value in (overrides or {}).items()}
        self._cache: dict[str, _CacheEntry] = {}
        self._lock = asyncio.Lock()
        self._resolver = dns.asyncresolver.Resolver(configure=True)
        self._resolver.timeout = timeout
        self._resolver.lifetime = lifetime
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._cache_ttl = max(1.0, cache_ttl)

    async def close(self) -> None:
        self._cache.clear()

    def _lookup_override(self, host: str) -> list[str] | None:
        return self.overrides.get(host.lower())

    async def _query(self, host: str, rdtype: str) -> tuple[list[str], float]:
        try:
            answer = await self._resolver.resolve(host, rdtype)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            return [], 0.0
        values: list[str] = []
        ttl = 300.0
        for record in answer:
            values.append(record.address)
            ttl = min(ttl, float(getattr(record, "ttl", 300)))
        return values, ttl

    async def resolve_addresses(self, hostname: str) -> list[str]:
        try:
            host = normalize_hostname(hostname)
        except ValidationError as exc:
            raise ResolutionError(str(exc)) from exc

        override = self._lookup_override(host)
        if override is not None:
            return list(override)

        now = time.monotonic()
        async with self._lock:
            cached = self._cache.get(host)
            if cached and cached.expires_at > now:
                return list(cached.addresses)

        a_records, a_ttl = await self._query(host, "A")
        aaaa_records, aaaa_ttl = await self._query(host, "AAAA")
        addresses = list(dict.fromkeys(a_records + aaaa_records))
        if not addresses:
            raise ResolutionError(f"no A/AAAA records for {host}")

        ttl = min(value for value in (a_ttl, aaaa_ttl) if value > 0) if (a_ttl or aaaa_ttl) else 60.0
        ttl = min(max(ttl, 5.0), self._cache_ttl)
        async with self._lock:
            self._cache[host] = _CacheEntry(expires_at=now + ttl, addresses=tuple(addresses))
        return addresses

    async def resolve_validated(self, hostname: str) -> list[str]:
        """Resolve and enforce scope/IP policy. Any blocked address fails closed."""
        try:
            host = self.scope.require_in_scope(hostname)
        except ScopeError:
            raise
        addresses = await self.resolve_addresses(host)
        try:
            return self.scope.require_allowed_ips(addresses)
        except BlockedAddressError:
            raise


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects to validated IPs while preserving the hostname for TLS/SNI."""

    def __init__(self, resolver: SafeResolver, backend: httpcore.AsyncNetworkBackend | None = None):
        self._resolver = resolver
        self._backend = backend or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[tuple[int, int, int]] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            addresses = await self._resolver.resolve_validated(host)
        except ScopeError as exc:
            raise httpcore.ConnectError(f"blocked destination {host}: {exc}") from exc
        except Exception as exc:  # pragma: no cover - defensive
            raise httpcore.ConnectError(f"resolution failed for {host}: {exc}") from exc

        last_error: Exception | None = None
        for address in addresses:
            try:
                return await self._backend.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:  # try remaining validated addresses
                last_error = exc
        raise httpcore.ConnectError(
            f"could not connect to {host} ({', '.join(addresses)}): {last_error}"
        ) from last_error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[tuple[int, int, int]] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are not permitted")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class PinnedHTTPTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose TCP connections are pinned to validated IPs."""

    def __init__(
        self,
        resolver: SafeResolver,
        limits: httpx.Limits | None = None,
        verify: bool = False,
        http2: bool = False,
    ) -> None:
        limits = limits or httpx.Limits(max_connections=100, max_keepalive_connections=20)
        super().__init__(verify=verify, limits=limits, trust_env=False, http2=http2, retries=0)

        if verify:
            ssl_context = ssl.create_default_context(cafile=certifi.where())
        else:
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=http2,
            retries=0,
            network_backend=PinnedNetworkBackend(resolver),
        )
