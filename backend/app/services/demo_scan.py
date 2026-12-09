"""Deterministic scanner reports for simulated demo scans.

The worker uses this module when a scan job carries ``simulate: true``. It lets a
user type any domain and immediately see several discovered hosts with findings at
every severity. Reports match contracts/scanner-report-1.0.0.json and flow through
the normal validation, diff, risk, alert and history pipeline.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from app.services.normalization import asset_id_for_hostname

SCHEMA_VERSION = "1.0.0"
SCANNER_NAME = "AegisASM Scanner Engine"
SCANNER_VERSION = "0.1.0"
DEMO_VARIANT_COUNT = 3
_DEMO_AUTHORIZATION = "authorized demo simulation"

_VARIANT_LABELS: tuple[tuple[str, ...], ...] = (
    ("root", "www", "api", "mail", "vpn"),
    ("root", "www", "api", "mail", "admin", "staging"),
    ("root", "www", "api", "portal", "admin", "staging"),
)

_IPS = {
    "root": "45.33.12.20",
    "www": "104.18.32.7",
    "api": "52.84.150.39",
    "mail": "185.199.108.153",
    "vpn": "34.117.59.81",
    "admin": "151.101.1.69",
    "staging": "76.76.21.21",
    "portal": "13.107.42.14",
}

_VULNERABILITIES: dict[str, dict[str, Any]] = {
    "CVE-2021-44228": {
        "description": (
            "Apache Log4j2 2.0-beta9 through 2.15.0 does not protect against attacker-controlled "
            "LDAP and other JNDI related endpoints, allowing remote code execution."
        ),
        "cvss_score": 10.0,
        "severity": "critical",
        "affected_product": "Apache Log4j",
        "affected_version_range": ">=2.0-beta9, <2.15.0",
        "kev_status": True,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
        "published": "2021-12-10T10:15:09.143",
        "last_modified": "2025-11-03T18:16:40.380",
        "kev_due_date": "2021-12-24",
    },
    "CVE-2022-22965": {
        "description": (
            "Spring Framework before 5.3.18 and 5.2.20 allows remote code execution through data "
            "binding when running on JDK 9 or later."
        ),
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Spring Framework",
        "affected_version_range": ">=5.3.0, <5.3.18",
        "kev_status": True,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
        "published": "2022-04-01T23:15:09.290",
        "last_modified": "2025-10-21T00:35:32.250",
        "kev_due_date": "2022-04-25",
    },
    "CVE-2024-3400": {
        "description": (
            "A command injection vulnerability in the GlobalProtect feature of PAN-OS allows an "
            "unauthenticated attacker to execute arbitrary code with root privileges."
        ),
        "cvss_score": 10.0,
        "severity": "critical",
        "affected_product": "Palo Alto Networks PAN-OS",
        "affected_version_range": ">=10.2.0, <10.2.9-h1",
        "kev_status": True,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-3400"],
        "published": "2024-04-12T08:15:11.883",
        "last_modified": "2025-10-29T18:25:27.210",
        "kev_due_date": "2024-04-19",
    },
    "CVE-2022-42475": {
        "description": (
            "A heap-based buffer overflow in FortiOS SSL-VPN allows a remote unauthenticated "
            "attacker to execute arbitrary code or commands."
        ),
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Fortinet FortiOS",
        "affected_version_range": ">=7.0.0, <7.0.9",
        "kev_status": True,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-42475"],
        "published": "2023-01-10T23:15:10.187",
        "last_modified": "2025-06-27T15:17:46.167",
        "kev_due_date": "2023-01-16",
    },
    "CVE-2023-44487": {
        "description": (
            "The HTTP/2 protocol allows a denial of service because request cancellation can reset "
            "many streams in a short time frame, exhausting server resources."
        ),
        "cvss_score": 7.5,
        "severity": "high",
        "affected_product": "nginx",
        "affected_version_range": "<1.25.3",
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
        "published": "2023-10-10T14:15:10.840",
        "last_modified": "2025-10-31T16:29:29.200",
        "kev_due_date": None,
    },
    "CVE-2021-41773": {
        "description": (
            "A path traversal and remote code execution vulnerability exists in Apache HTTP Server "
            "2.4.49 when files outside the document root are served through alias directives."
        ),
        "cvss_score": 7.5,
        "severity": "high",
        "affected_product": "Apache HTTP Server",
        "affected_version_range": "==2.4.49",
        "kev_status": True,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
        "published": "2021-10-05T21:15:07.247",
        "last_modified": "2025-09-18T16:59:31.550",
        "kev_due_date": "2021-11-17",
    },
    "CVE-2021-43798": {
        "description": (
            "Grafana before 8.3.1 allows directory traversal through plugin paths, exposing "
            "arbitrary files to unauthenticated users."
        ),
        "cvss_score": 7.5,
        "severity": "high",
        "affected_product": "Grafana",
        "affected_version_range": ">=8.0.0, <8.3.1",
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "medium",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-43798"],
        "published": "2021-12-07T21:15:07.687",
        "last_modified": "2025-07-01T18:32:29.943",
        "kev_due_date": None,
    },
    "CVE-2020-11022": {
        "description": (
            "jQuery before 3.5.0 may execute untrusted HTML passed to DOM manipulation methods, "
            "leading to cross-site scripting."
        ),
        "cvss_score": 6.1,
        "severity": "medium",
        "affected_product": "jQuery",
        "affected_version_range": ">=1.2.0, <3.5.0",
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "high",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-11022"],
        "published": "2020-04-29T21:15:11.590",
        "last_modified": "2024-11-21T05:53:29.150",
        "kev_due_date": None,
    },
    "CVE-2018-15473": {
        "description": (
            "OpenSSH through 7.7 allows remote attackers to enumerate valid usernames because "
            "authentication responses differ for invalid accounts."
        ),
        "cvss_score": 5.3,
        "severity": "medium",
        "affected_product": "OpenSSH",
        "affected_version_range": "<=7.7",
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "medium",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2018-15473"],
        "published": "2018-08-17T02:29:02.087",
        "last_modified": "2024-11-25T20:40:14.930",
        "kev_due_date": None,
    },
    "CVE-2023-48795": {
        "description": (
            "The SSH transport protocol with certain extensions allows a man-in-the-middle attacker "
            "to bypass integrity checks during algorithm negotiation, weakening security."
        ),
        "cvss_score": 5.9,
        "severity": "medium",
        "affected_product": "OpenSSH",
        "affected_version_range": ">=8.2, <9.6",
        "kev_status": False,
        "match_status": "confirmed",
        "confidence": "medium",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-48795"],
        "published": "2023-12-18T14:15:08.697",
        "last_modified": "2024-11-21T08:39:41.287",
        "kev_due_date": None,
    },
    "CVE-2021-36368": {
        "description": (
            "OpenSSH before 8.5 exposes a security weakness in the ssh-agent PKCS#11 interaction "
            "when authentication is not explicitly bound to the intended destination."
        ),
        "cvss_score": 3.7,
        "severity": "low",
        "affected_product": "OpenSSH",
        "affected_version_range": ">=1.0, <8.5",
        "kev_status": False,
        "match_status": "potential",
        "confidence": "low",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-36368"],
        "published": "2021-07-23T00:15:07.583",
        "last_modified": "2024-11-21T06:22:36.643",
        "kev_due_date": None,
    },
}


def _hostname(domain: str, label: str) -> str:
    return domain if label == "root" else f"{label}.{domain}"


def _host_spec(label: str, domain: str, variant: int) -> dict[str, Any]:
    hostname = _hostname(domain, label)
    spec: dict[str, Any] = {
        "ip": _IPS[label],
        "ports": [],
        "services": [],
        "technologies": [],
        "vulnerabilities": [],
        "title": f"{hostname} demo surface",
    }
    if label == "root":
        spec["ports"] = [80, 443]
        spec["services"] = [
            _service(80, "http", "nginx", "1.24.0", "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"),
            _service(443, "https", "nginx", "1.24.0", "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("nginx", "1.24.0", "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*", "header"),
            _tech("React", "19.1.0", None, "body"),
        ]
        spec["vulnerabilities"] = []
    elif label == "www":
        version = ("1.18.0", "1.20.1", "1.24.0")[variant]
        jquery = "3.4.1" if variant < 2 else "3.6.4"
        if variant == 2:
            spec["ip"] = "104.18.33.8"
        spec["ports"] = [80, 443]
        spec["services"] = [
            _service(80, "http", "nginx", version, f"cpe:2.3:a:nginx:nginx:{version}:*:*:*:*:*:*:*"),
            _service(443, "https", "nginx", version, f"cpe:2.3:a:nginx:nginx:{version}:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("nginx", version, f"cpe:2.3:a:nginx:nginx:{version}:*:*:*:*:*:*:*", "header"),
            _tech("PHP", "7.4.3", "cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*", "body"),
            _tech("WordPress", "6.4.3", "cpe:2.3:a:wordpress:wordpress:6.4.3:*:*:*:*:*:*:*", "body"),
            _tech("jQuery", jquery, f"cpe:2.3:a:jquery:jquery:{jquery}:*:*:*:*:*:*:*", "script"),
        ]
        spec["vulnerabilities"] = [("CVE-2023-44487", version)]
        if variant < 2:
            spec["vulnerabilities"].append(("CVE-2020-11022", jquery))
    elif label == "api":
        ports = [443, 8443]
        if variant == 1:
            ports.append(8080)
        spec["ports"] = ports
        spec["services"] = [
            _service(443, "https", "Spring Boot", "2.7.5", "cpe:2.3:a:pivotal_software:spring_boot:2.7.5:*:*:*:*:*:*:*"),
            _service(8443, "https", "Spring Boot", "2.7.5", "cpe:2.3:a:pivotal_software:spring_boot:2.7.5:*:*:*:*:*:*:*"),
        ]
        if variant == 1:
            spec["services"].append(
                _service(8080, "http", "Apache Tomcat", "9.0.45", "cpe:2.3:a:apache:tomcat:9.0.45:*:*:*:*:*:*:*")
            )
        log4j = "2.14.1" if variant < 2 else "2.17.1"
        spec["technologies"] = [
            _tech("Java", "11", None, "header"),
            _tech("Spring Framework", "5.3.15", "cpe:2.3:a:vmware:spring_framework:5.3.15:*:*:*:*:*:*:*", "body"),
            _tech("Apache Log4j", log4j, f"cpe:2.3:a:apache:log4j:{log4j}:*:*:*:*:*:*:*", "jar"),
        ]
        spec["vulnerabilities"] = [("CVE-2022-22965", "5.3.15")]
        if variant < 2:
            spec["vulnerabilities"].append(("CVE-2021-44228", log4j))
    elif label == "mail":
        spec["ports"] = [25, 587, 993, 22]
        spec["services"] = [
            _service(25, "smtp", "Postfix", "3.5.6", "cpe:2.3:a:postfix:postfix:3.5.6:*:*:*:*:*:*:*"),
            _service(587, "submission", "Postfix", "3.5.6", "cpe:2.3:a:postfix:postfix:3.5.6:*:*:*:*:*:*:*"),
            _service(993, "imaps", "Dovecot", "2.3.13", "cpe:2.3:a:dovecot:dovecot:2.3.13:*:*:*:*:*:*:*"),
            _service(22, "ssh", "OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("Postfix", "3.5.6", "cpe:2.3:a:postfix:postfix:3.5.6:*:*:*:*:*:*:*", "banner"),
            _tech("Dovecot", "2.3.13", "cpe:2.3:a:dovecot:dovecot:2.3.13:*:*:*:*:*:*:*", "banner"),
            _tech("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "banner"),
        ]
        spec["vulnerabilities"] = [
            ("CVE-2018-15473", "8.2p1"),
            ("CVE-2021-36368", "8.2p1"),
        ]
    elif label == "vpn":
        spec["ports"] = [443, 22]
        spec["services"] = [
            _service(443, "https", "Fortinet FortiOS", "7.0.0", "cpe:2.3:o:fortinet:fortios:7.0.0:*:*:*:*:*:*:*"),
            _service(22, "ssh", "OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("FortiOS", "7.0.0", "cpe:2.3:o:fortinet:fortios:7.0.0:*:*:*:*:*:*:*", "header"),
            _tech("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "banner"),
        ]
        spec["vulnerabilities"] = [("CVE-2022-42475", "7.0.0")]
    elif label == "admin":
        spec["ports"] = [8443, 22]
        spec["services"] = [
            _service(8443, "https", "Palo Alto PAN-OS", "10.2.0", "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*"),
            _service(22, "ssh", "OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("PAN-OS", "10.2.0", "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*", "header"),
            _tech("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "banner"),
        ]
        spec["vulnerabilities"] = [("CVE-2024-3400", "10.2.0")]
        if variant == 2:
            spec["vulnerabilities"].append(("CVE-2021-36368", "8.2p1"))
    elif label == "staging":
        ports = [80, 22]
        if variant == 2:
            ports.append(443)
        spec["ports"] = sorted(ports)
        spec["services"] = [
            _service(80, "http", "Apache httpd", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
            _service(22, "ssh", "OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"),
        ]
        if variant == 2:
            spec["services"].append(
                _service(443, "https", "Apache httpd", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
            )
        spec["technologies"] = [
            _tech("Apache HTTP Server", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "header"),
            _tech("PHP", "7.2.34", "cpe:2.3:a:php:php:7.2.34:*:*:*:*:*:*:*", "body"),
            _tech("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "banner"),
        ]
        spec["vulnerabilities"] = [("CVE-2021-41773", "2.4.49")]
        if variant == 2:
            spec["vulnerabilities"].append(("CVE-2018-15473", "8.2p1"))
    elif label == "portal":
        spec["ports"] = [80, 443, 22]
        spec["services"] = [
            _service(80, "http", "nginx", "1.20.1", "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*"),
            _service(443, "https", "nginx", "1.20.1", "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*"),
            _service(22, "ssh", "OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"),
        ]
        spec["technologies"] = [
            _tech("nginx", "1.20.1", "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*", "header"),
            _tech("Node.js", "16.13.0", "cpe:2.3:a:nodejs:node.js:16.13.0:*:*:*:*:*:*:*", "header"),
            _tech("OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*", "banner"),
        ]
        spec["vulnerabilities"] = [
            ("CVE-2023-48795", "8.2p1"),
            ("CVE-2021-36368", "8.2p1"),
        ]
    return spec


def _service(port: int, service: str, product: str, version: str, cpe: str) -> dict[str, Any]:
    return {
        "port": port,
        "service": service,
        "product": product,
        "version": version,
        "extra_info": None,
        "cpe": cpe,
    }


def _tech(name: str, version: str | None, cpe: str | None, method: str) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "detection_method": method,
        "evidence": f"{name} {version}" if version else name,
        "confidence": "high" if version else "medium",
        "cpe": cpe,
    }


def _vulnerability(cve_id: str, detected_version: str | None) -> dict[str, Any]:
    base = dict(_VULNERABILITIES[cve_id])
    return {
        "cve_id": cve_id,
        "description": base["description"],
        "cvss_score": base["cvss_score"],
        "severity": base["severity"],
        "affected_product": base["affected_product"],
        "detected_version": detected_version,
        "affected_version_range": base["affected_version_range"],
        "kev_status": base["kev_status"],
        "match_status": base["match_status"],
        "confidence": base["confidence"],
        "evidence": (
            f"{base['affected_product']} {detected_version} matched {base['affected_version_range']}"
            if detected_version
            else f"{base['affected_product']} fingerprinted"
        ),
        "references": list(base["references"]),
        "published": base["published"],
        "last_modified": base["last_modified"],
        "kev_due_date": base["kev_due_date"],
    }


def _http_information(hostname: str, spec: dict[str, Any], variant: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for service in spec["services"]:
        port = service["port"]
        if port not in (80, 443, 8080, 8443):
            continue
        scheme = "https" if port in (443, 8443) else "http"
        server = service["product"]
        rows.append(
            {
                "scheme": scheme,
                "url": f"{scheme}://{hostname}:{port}" if port not in (80, 443) else f"{scheme}://{hostname}/",
                "port": port,
                "status_code": 200 if variant != 1 or port != 80 else 301,
                "final_url": f"{scheme}://{hostname}/",
                "page_title": spec["title"],
                "server_header": f"{server}",
                "content_type": "text/html; charset=utf-8",
                "response_time_ms": 42 + port % 60,
                "headers": {"server": server, "content-type": "text/html; charset=utf-8"},
                "redirect_chain": [],
                "error": None,
                "redirect_blocked": False,
            }
        )
    return rows


def _ssl_information(hostname: str, spec: dict[str, Any], variant: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for port in spec["ports"]:
        if port not in (443, 8443):
            continue
        fingerprint = hashlib.sha256(f"{hostname}:{port}".encode()).hexdigest()
        rows.append(
            {
                "port": port,
                "issuer": "C=US, O=Let's Encrypt, CN=R3",
                "subject": f"CN={hostname}",
                "valid_from": "2026-09-01T00:00:00+00:00",
                "valid_to": "2026-12-30T23:59:59+00:00" if variant < 2 else "2026-12-18T23:59:59+00:00",
                "days_remaining": 21 if variant < 2 else 9,
                "subject_alt_names": [hostname, f"www.{hostname}"],
                "is_valid": True,
                "hostname_matches": True,
                "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "expired": False,
                "not_yet_valid": False,
                "expiring_soon": variant == 2,
                "chain_valid": True,
                "verification_error": None,
                "legacy_protocols_supported": [],
                "error": None,
                "fingerprint_sha256": fingerprint,
                "serial_number": fingerprint[:16],
            }
        )
    return rows


def _asset(domain: str, label: str, variant: int) -> dict[str, Any]:
    hostname = _hostname(domain, label)
    spec = _host_spec(label, domain, variant)
    services = [dict(item) for item in spec["services"]]
    return {
        "asset_id": asset_id_for_hostname(hostname),
        "hostname": hostname,
        "discovery_sources": ["demo_simulation", "root_domain"] if label == "root" else ["demo_simulation"],
        "dns_records": {
            "A": [spec["ip"]],
            "AAAA": [],
            "CNAME": [] if label == "root" else [f"{label}.cdn.demo.invalid"],
            "MX": [f"10 mail.{domain}"] if label == "root" else [],
            "NS": ["ns1.demo.invalid", "ns2.demo.invalid"] if label == "root" else [],
        },
        "ip_addresses": [spec["ip"]],
        "http_information": _http_information(hostname, spec, variant),
        "open_ports": [
            {"port": port, "protocol": "tcp", "state": "open", "ip": spec["ip"]} for port in spec["ports"]
        ],
        "detected_services": [
            {**service, "ip": spec["ip"]} for service in services
        ],
        "technologies": [dict(item) for item in spec["technologies"]],
        "ssl_information": _ssl_information(hostname, spec, variant),
        "vulnerabilities": [
            _vulnerability(cve_id, detected_version)
            for cve_id, detected_version in spec["vulnerabilities"]
        ],
    }


def _phase(
    name: str,
    order: int,
    started: datetime,
    duration: float,
    counts: dict[str, int],
    findings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    finished = started + timedelta(seconds=duration)
    return {
        "phase": name,
        "phase_order": order,
        "status": "ok",
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "duration_seconds": duration,
        "counts": counts,
        "warnings": [],
        "errors": [],
        "findings": findings or {},
        "metadata": {"demo_simulation": True},
    }


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def build_demo_report(
    *,
    domain: str,
    scan_id: uuid.UUID,
    timestamp: datetime,
    variant: int,
) -> dict[str, Any]:
    variant = variant % DEMO_VARIANT_COUNT
    labels = _VARIANT_LABELS[variant]
    assets = [_asset(domain, label, variant) for label in labels]

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    match_counts = {"confirmed": 0, "potential": 0, "inferred": 0}
    kev_total = 0
    for asset in assets:
        for vulnerability in asset["vulnerabilities"]:
            severity = vulnerability["severity"]
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            match_counts[vulnerability["match_status"]] += 1
            if vulnerability["kev_status"]:
                kev_total += 1

    vulnerability_total = sum(severity_counts.values())
    open_ports_total = sum(len(asset["open_ports"]) for asset in assets)
    technologies_total = sum(len(asset["technologies"]) for asset in assets)
    certificate_total = sum(len(asset["ssl_information"]) for asset in assets)
    endpoint_total = sum(len(asset["http_information"]) for asset in assets)

    started = timestamp - timedelta(seconds=8)
    return {
        "schema_version": SCHEMA_VERSION,
        "scanner_name": SCANNER_NAME,
        "scanner_version": SCANNER_VERSION,
        "scan_id": str(scan_id),
        "scan_timestamp": _iso(timestamp),
        "target_domain": domain,
        "scan_configuration": {
            "scan": {
                "timeout": 10.0,
                "concurrency": 10,
                "max_duration": 900.0,
                "user_agent": f"{SCANNER_NAME}/{SCANNER_VERSION}",
            },
            "safety": {"authorized": True, "lab_mode": False, "allowed_cidrs": []},
            "subdomain": {"sources": ["demo_simulation"], "passive_only": True, "active_bruteforce": False},
            "dns": {"timeout": 5.0, "lifetime": 10.0, "custom_nameservers": False},
            "http": {"timeout": 10.0, "verify_tls": False, "max_redirects": 5},
            "ports": {"selection": "top-100", "backend": "native", "service_detection": True},
            "ssl": {"expiring_days": 30, "check_legacy_protocols": False},
            "cve": {
                "include_inferred": True,
                "keyword_fallback": False,
                "nvd_api_key_used": False,
                "nvd_cache_ttl_hours": 168.0,
                "kev_cache_ttl_hours": 24.0,
            },
            "demo": {
                "simulated": True,
                "authorization": _DEMO_AUTHORIZATION,
                "variant": variant,
            },
        },
        "summary": {
            "hosts_discovered": len(assets),
            "hosts_resolved": len(assets),
            "hosts_unresolved": 0,
            "hosts_live": sum(1 for asset in assets if asset["http_information"]),
            "open_ports_total": open_ports_total,
            "technologies_total": technologies_total,
            "vulnerabilities_total": vulnerability_total,
            "vulnerabilities_by_severity": severity_counts,
            "vulnerabilities_by_match_status": match_counts,
            "kev_findings_total": kev_total,
            "module_status": {
                "subdomain_enum": "ok",
                "dns_resolver": "ok",
                "port_scanner": "ok",
                "http_probe": "ok",
                "tech_fingerprint": "ok",
                "ssl_analyzer": "ok",
                "cve_correlator": "ok",
            },
            "cve_checked": True,
            "cve_feed_available": True,
            "duration_seconds": 8.0,
            "aborted": False,
        },
        "phase_results": [
            _phase("subdomain_enum", 1, started, 0.9, {"hosts_discovered": len(assets)}),
            _phase("dns_resolver", 2, started + timedelta(seconds=1), 0.7, {"hosts_resolved": len(assets)}),
            _phase(
                "port_scanner",
                3,
                started + timedelta(seconds=2),
                1.4,
                {"hosts_scanned": len(assets), "open_ports": open_ports_total},
            ),
            _phase(
                "http_probe",
                4,
                started + timedelta(seconds=3.5),
                1.2,
                {"endpoints": endpoint_total, "live": endpoint_total},
            ),
            _phase(
                "tech_fingerprint",
                5,
                started + timedelta(seconds=4.8),
                0.8,
                {"technologies": technologies_total},
            ),
            _phase(
                "ssl_analyzer",
                6,
                started + timedelta(seconds=5.7),
                0.9,
                {"certificates": certificate_total},
            ),
            _phase(
                "cve_correlator",
                7,
                started + timedelta(seconds=6.7),
                1.3,
                {"findings": vulnerability_total, "kev": kev_total},
                {"vulnerabilities_total": vulnerability_total, "kev_findings_total": kev_total},
            ),
        ],
        "assets": assets,
    }


def demo_variant_for_run(existing_runs: int) -> int:
    return existing_runs % DEMO_VARIANT_COUNT
