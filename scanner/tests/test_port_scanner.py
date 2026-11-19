from __future__ import annotations

import http.server
import shutil
import threading

import pytest

from config import Config
from core.scanner import run_scan


class _PortHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


async def _scan_local_port(port: int, backend: str):
    config = Config()
    config.safety.authorized = True
    config.safety.lab_mode = True
    config.safety.allowed_cidrs = ["127.0.0.0/8"]
    config.lab.seed_hostnames = ["port.lab.test"]
    config.lab.host_overrides = {"port.lab.test": ["127.0.0.1"]}
    config.subdomain.sources = []
    config.dns.nameservers = ["127.0.0.1"]
    config.dns.timeout = 0.2
    config.dns.lifetime = 0.3
    config.ports.backend = backend
    config.ports.selection = str(port)
    config.ports.native_timeout = 0.5
    config.ports.host_timeout = 20
    config.scan.max_duration = 30
    return await run_scan(
        config,
        "port.lab.test",
        ["subdomain_enum", "dns_resolver", "port_scanner"],
        scan_id="33333333-3333-4333-8333-333333333333",
    )


async def test_native_backend_detects_open_local_port() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PortHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        result = await _scan_local_port(port, "native")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    assert result.exit_code in (0, 1)
    asset = next(item for item in result.report["assets"] if item["hostname"] == "port.lab.test")
    assert any(item["port"] == port for item in asset["open_ports"])
    assert result.report["summary"]["open_ports_total"] >= 1


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap is not installed")
async def test_nmap_backend_detects_open_local_port() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PortHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        result = await _scan_local_port(port, "nmap")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    assert result.exit_code in (0, 1)
    assert result.phase_results[2].metadata.get("backend") == "nmap"
    asset = next(item for item in result.report["assets"] if item["hostname"] == "port.lab.test")
    assert any(item["port"] == port for item in asset["open_ports"])
