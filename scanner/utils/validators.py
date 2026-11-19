"""Pure validation helpers used across the scanner.

No network access, no scanner state, easy to unit-test.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Nmap-style commonly exposed TCP ports. Used by the native fallback backend.
TOP_100_PORTS: tuple[int, ...] = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
    6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000,
    32768, 49152, 49153, 49154, 49155, 49156, 49157,
)

WEB_PORTS: frozenset[int] = frozenset(
    {80, 81, 443, 3000, 5000, 8000, 8008, 8009, 8080, 8081, 8088, 8443, 8888, 9000, 9443}
)
TLS_PORTS: frozenset[int] = frozenset({443, 8443, 9443})


class ValidationError(ValueError):
    """Raised when user or target supplied data is invalid."""


def normalize_hostname(value: str) -> str:
    """Lower-case, strip trailing dot, IDNA-encode and validate a hostname."""
    if not isinstance(value, str):
        raise ValidationError("hostname must be a string")
    host = value.strip().rstrip(".").lower()
    if not host:
        raise ValidationError("hostname is empty")
    if any(char in host for char in "/:@?#[]\\"):
        raise ValidationError(f"hostname contains illegal characters: {value!r}")
    if len(host) > 253:
        raise ValidationError("hostname is longer than 253 characters")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError(f"hostname is not valid IDNA: {value!r}") from exc
    labels = ascii_host.split(".")
    if len(labels) < 2:
        raise ValidationError("hostname must contain at least two labels")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValidationError(f"invalid hostname label: {label!r}")
    if labels[-1].isdigit():
        raise ValidationError("hostname has an all-numeric TLD")
    return ascii_host


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return True


def host_in_scope(hostname: str, root_domain: str) -> bool:
    """Strict suffix match. `evil-example.com` is NOT in scope for `example.com`."""
    host = hostname.strip().rstrip(".").lower()
    root = root_domain.strip().rstrip(".").lower()
    return host == root or host.endswith("." + root)


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: str
    port: int
    path: str
    url: str


def validate_http_url(url: str) -> ParsedUrl:
    """Validate and canonicalize an http(s) URL. IP literals and userinfo are rejected."""
    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        raise ValidationError(f"invalid URL: {url!r}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError(f"unsupported URL scheme: {parts.scheme!r}")
    if parts.username is not None or parts.password is not None:
        raise ValidationError("URLs with embedded credentials are not allowed")
    if not parts.hostname:
        raise ValidationError(f"URL has no hostname: {url!r}")
    host = normalize_hostname(parts.hostname)
    if is_ip_literal(host):
        raise ValidationError("IP-literal URLs are not allowed")
    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise ValidationError(f"invalid URL port: {url!r}") from exc
    port = explicit_port or (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValidationError(f"invalid URL port: {port}")
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    netloc = host if explicit_port is None else f"{host}:{port}"
    canonical = urlunsplit((scheme, netloc, path, parts.query, ""))
    return ParsedUrl(scheme=scheme, host=host, port=port, path=path, url=canonical)


def build_url(scheme: str, host: str, port: int) -> str:
    default = 443 if scheme == "https" else 80
    authority = host if port == default else f"{host}:{port}"
    return f"{scheme}://{authority}/"


@dataclass(frozen=True)
class PortSelection:
    """Parsed port selection. `top` is set when a top-N preset is used."""

    label: str
    ports: tuple[int, ...]
    top: int | None = None

    def resolve(self, fallback_ports: Iterable[int] = TOP_100_PORTS) -> tuple[int, ...]:
        if self.top is None:
            return self.ports
        return tuple(fallback_ports) if self.top <= 100 else tuple(self.ports)


def parse_port_selection(spec: str | int | None, max_ports: int = 5000) -> PortSelection:
    """Parse `top-100`, `top-1000`, `80,443,8000-8100` or a single port."""
    if spec is None:
        if len(TOP_100_PORTS) > max_ports:
            raise ValidationError(f"more than {max_ports} ports requested")
        return PortSelection(label="top-100", ports=TOP_100_PORTS, top=100)
    if isinstance(spec, int):
        if not 1 <= spec <= 65535:
            raise ValidationError(f"invalid port: {spec}")
        return PortSelection(label=str(spec), ports=(spec,))
    text = spec.strip().lower()
    if text in ("common", "default", "top-100"):
        if len(TOP_100_PORTS) > max_ports:
            raise ValidationError(f"more than {max_ports} ports requested")
        return PortSelection(label="top-100", ports=TOP_100_PORTS, top=100)
    if text in ("top-1000", "top1000"):
        if 1000 > max_ports:
            raise ValidationError(f"more than {max_ports} ports requested")
        return PortSelection(label="top-1000", ports=(), top=1000)
    ports: set[int] = set()
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            try:
                start, end = int(start_text), int(end_text)
            except ValueError as exc:
                raise ValidationError(f"invalid port range: {chunk!r}") from exc
            if start > end or start < 1 or end > 65535:
                raise ValidationError(f"invalid port range: {chunk!r}")
            if end - start + 1 > max_ports:
                raise ValidationError(f"port range too large: {chunk!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise ValidationError(f"invalid port: {chunk!r}") from exc
            if not 1 <= port <= 65535:
                raise ValidationError(f"invalid port: {port}")
            ports.add(port)
        if len(ports) > max_ports:
            raise ValidationError(f"more than {max_ports} ports requested")
    if not ports:
        raise ValidationError("port selection is empty")
    ordered = tuple(sorted(ports))
    return PortSelection(label=spec.strip(), ports=ordered)


def match_hostname(pattern: str, hostname: str) -> bool:
    """RFC 6125-style DNS name matching with single-label wildcards."""
    try:
        pat = pattern.strip().rstrip(".").lower().encode("idna").decode("ascii")
        host = hostname.strip().rstrip(".").lower().encode("idna").decode("ascii")
    except UnicodeError:
        return False
    if pat == host:
        return True
    if not pat.startswith("*."):
        return False
    if "*" in pat[1:]:
        return False
    suffix = pat[1:]
    if not host.endswith(suffix):
        return False
    prefix = host[: -len(suffix)]
    return bool(prefix) and "." not in prefix


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "unknown"


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
MATCH_RANK = {"confirmed": 3, "potential": 2, "inferred": 1}
CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso_now() -> str:
    return iso_from_datetime(utc_now())


def iso_from_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso_datetime(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "\u2026"


def normalize_whitespace(value: str, limit: int = 300) -> str:
    return truncate(" ".join(value.split()), limit)
