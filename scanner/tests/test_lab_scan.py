from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import jsonschema

from config import Config
from core.scanner import run_scan

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "report.schema.json"


class _LabHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = (
            b"<html><head><title>Acme Lab</title>"
            b'<meta name="generator" content="WordPress 6.4.3">'
            b"</head><body>wp-content</body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "PHP/8.1.12")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def _start_server() -> tuple[http.server.ThreadingHTTPServer, threading.Thread]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


async def test_lab_scan_end_to_end_writes_contract_report(tmp_path: Path) -> None:
    server, thread = _start_server()
    port = server.server_address[1]
    try:
        config = Config()
        config.safety.authorized = True
        config.safety.lab_mode = True
        config.safety.allowed_cidrs = ["127.0.0.0/8"]
        config.lab.seed_hostnames = ["lab.test", "www.lab.test"]
        config.lab.host_overrides = {
            "lab.test": ["127.0.0.1"],
            "www.lab.test": ["127.0.0.1"],
        }
        config.subdomain.sources = []
        config.dns.nameservers = ["127.0.0.1"]
        config.dns.timeout = 0.2
        config.dns.lifetime = 0.3
        config.http.ports = [port]
        config.http.extra_web_ports = []
        config.scan.max_duration = 20.0
        config.scan.concurrency = 4

        result = await run_scan(
            config,
            "lab.test",
            ["subdomain_enum", "dns_resolver", "http_probe", "tech_fingerprint"],
            scan_id="11111111-1111-4111-8111-111111111111",
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    assert result.report["scan_id"] == "11111111-1111-4111-8111-111111111111"
    assert result.exit_code in (0, 1)
    assets = {asset["hostname"]: asset for asset in result.report["assets"]}
    assert "www.lab.test" in assets
    www = assets["www.lab.test"]
    observation = www["http_information"][0]
    assert observation["status_code"] == 200
    assert observation["page_title"] == "Acme Lab"
    technologies = {item["name"]: item for item in www["technologies"]}
    assert technologies["WordPress"]["version"] == "6.4.3"
    assert technologies["PHP"]["version"] == "8.1.12"

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(result.report)
