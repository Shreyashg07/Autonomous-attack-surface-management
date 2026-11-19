from __future__ import annotations

import http.server
import threading

from config import Config
from core.scanner import run_scan


class _BadCharsetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b"<html><title>charset</title><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=not-a-real-charset")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    request_count = 0

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_count += 1
        self.send_response(302)
        self.send_header("Location", "https://evil.invalid/landing")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


async def test_out_of_scope_redirect_is_recorded_not_followed() -> None:
    _RedirectHandler.request_count = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        config = Config()
        config.safety.authorized = True
        config.safety.lab_mode = True
        config.safety.allowed_cidrs = ["127.0.0.0/8"]
        config.lab.seed_hostnames = ["redirect.lab.test"]
        config.lab.host_overrides = {"redirect.lab.test": ["127.0.0.1"]}
        config.subdomain.sources = []
        config.dns.nameservers = ["127.0.0.1"]
        config.dns.timeout = 0.2
        config.dns.lifetime = 0.3
        config.http.ports = [port]
        config.http.extra_web_ports = []
        config.scan.max_duration = 20

        result = await run_scan(
            config,
            "redirect.lab.test",
            ["subdomain_enum", "dns_resolver", "http_probe"],
            scan_id="44444444-4444-4444-8444-444444444444",
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    assert _RedirectHandler.request_count == 1
    asset = next(
        item for item in result.report["assets"] if item["hostname"] == "redirect.lab.test"
    )
    observation = asset["http_information"][0]
    assert observation["status_code"] == 302
    assert observation["redirect_blocked"] is True
    assert observation["final_url"] == "https://evil.invalid/landing"
    assert observation["redirect_chain"][0]["in_scope"] is False
    assert "blocked_reason" in observation["redirect_chain"][0]


async def test_invalid_response_charset_falls_back_to_utf8() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BadCharsetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        config = Config()
        config.safety.authorized = True
        config.safety.lab_mode = True
        config.safety.allowed_cidrs = ["127.0.0.0/8"]
        config.lab.seed_hostnames = ["charset.lab.test"]
        config.lab.host_overrides = {"charset.lab.test": ["127.0.0.1"]}
        config.subdomain.sources = []
        config.dns.nameservers = ["127.0.0.1"]
        config.dns.timeout = 0.2
        config.dns.lifetime = 0.3
        config.http.ports = [port]
        config.http.extra_web_ports = []
        config.scan.max_duration = 20

        result = await run_scan(
            config,
            "charset.lab.test",
            ["subdomain_enum", "dns_resolver", "http_probe"],
            scan_id="55555555-5555-4555-8555-555555555555",
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    asset = next(
        item for item in result.report["assets"] if item["hostname"] == "charset.lab.test"
    )
    observation = asset["http_information"][0]
    assert observation["status_code"] == 200
    assert observation["page_title"] == "charset"
    assert observation["error"] is None
