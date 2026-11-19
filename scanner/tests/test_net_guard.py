from __future__ import annotations

import http.server
import threading

import httpx
import pytest

from core.net_guard import PinnedHTTPTransport, ResolutionError, SafeResolver
from core.scope_validator import BlockedAddressError, ScopeValidator


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"<html><head><title>Pinned</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture
def local_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


async def test_safe_resolver_uses_overrides() -> None:
    scope = ScopeValidator("lab.test", lab_mode=True, allowed_cidrs=["127.0.0.0/8"])
    resolver = SafeResolver(
        scope,
        overrides={"app.lab.test": ["127.0.0.1"]},
        nameservers=["127.0.0.1"],
        timeout=0.2,
        lifetime=0.2,
    )
    try:
        assert await resolver.resolve_validated("app.lab.test") == ["127.0.0.1"]
        with pytest.raises(ResolutionError):
            await resolver.resolve_addresses("missing.lab.test")
    finally:
        await resolver.close()


async def test_metadata_address_is_blocked() -> None:
    scope = ScopeValidator("lab.test", lab_mode=True, allowed_cidrs=["169.254.0.0/16"])
    resolver = SafeResolver(
        scope,
        overrides={"app.lab.test": ["169.254.169.254"]},
        nameservers=["127.0.0.1"],
        timeout=0.2,
        lifetime=0.2,
    )
    try:
        with pytest.raises(BlockedAddressError):
            await resolver.resolve_validated("app.lab.test")
    finally:
        await resolver.close()


async def test_pinned_transport_connects_to_validated_ip(local_server) -> None:
    port = local_server.server_address[1]
    scope = ScopeValidator("lab.test", lab_mode=True, allowed_cidrs=["127.0.0.0/8"])
    resolver = SafeResolver(
        scope,
        overrides={"app.lab.test": ["127.0.0.1"]},
        nameservers=["127.0.0.1"],
        timeout=0.2,
        lifetime=0.2,
    )
    transport = PinnedHTTPTransport(resolver, verify=False)
    try:
        async with httpx.AsyncClient(
            transport=transport, timeout=5.0, trust_env=False
        ) as client:
            response = await client.get(f"http://app.lab.test:{port}/")
        assert response.status_code == 200
        assert "Pinned" in response.text
    finally:
        await transport.aclose()
        await resolver.close()


async def test_pinned_transport_blocks_out_of_scope_host() -> None:
    scope = ScopeValidator("lab.test", lab_mode=True, allowed_cidrs=["127.0.0.0/8"])
    resolver = SafeResolver(
        scope,
        overrides={"evil.test": ["127.0.0.1"]},
        nameservers=["127.0.0.1"],
        timeout=0.2,
        lifetime=0.2,
    )
    transport = PinnedHTTPTransport(resolver, verify=False)
    try:
        async with httpx.AsyncClient(
            transport=transport, timeout=2.0, trust_env=False
        ) as client:
            with pytest.raises(httpx.ConnectError):
                await client.get("http://evil.test:9/")
    finally:
        await transport.aclose()
        await resolver.close()
