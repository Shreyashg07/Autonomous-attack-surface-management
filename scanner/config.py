"""Configuration loading and validation.

Precedence: CLI overrides (applied by main.py) > AEGIS_* environment variables
> YAML config file > built-in defaults. `.env` is loaded for secrets only and is
never written into reports.
"""

from __future__ import annotations

import ipaddress
import math
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.version import SCANNER_VERSION
from utils.validators import (
    ValidationError,
    normalize_hostname,
    parse_port_selection,
)

KNOWN_SECTION_KEYS = {
    "scan",
    "safety",
    "lab",
    "subdomain",
    "dns",
    "http",
    "ports",
    "tech",
    "ssl",
    "cve",
}
ALLOWED_SUBDOMAIN_SOURCES = {"crtsh", "subfinder", "amass"}
ALLOWED_PORT_BACKENDS = {"auto", "nmap", "native"}
LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class ConfigError(ValueError):
    """Raised for invalid configuration or missing prerequisites."""


def _as_bool(value: Any, context: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "yes", "1", "on"):
            return True
        if lowered in ("false", "no", "0", "off"):
            return False
    raise ConfigError(f"{context} must be a boolean")


def _as_int(value: Any, context: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{context} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ConfigError(f"{context} must be an integer") from exc
    if minimum is not None and number < minimum:
        raise ConfigError(f"{context} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise ConfigError(f"{context} must be <= {maximum}")
    return number


def _as_float(value: Any, context: str, minimum: float | None = None) -> float:
    if isinstance(value, bool):
        raise ConfigError(f"{context} must be a number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{context} must be a number") from exc
    if not math.isfinite(number):
        raise ConfigError(f"{context} must be finite")
    if minimum is not None and number < minimum:
        raise ConfigError(f"{context} must be >= {minimum}")
    return number


def _as_str(value: Any, context: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{context} must be a string")
    return value.strip()


def _as_str_list(value: Any, context: str) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise ConfigError(f"{context} must be a list")
    result = []
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{context} must contain only strings")
        result.append(item.strip())
    return result


def _as_path(value: Any, context: str) -> Path:
    text = _as_str(value, context)
    if not text:
        raise ConfigError(f"{context} must not be empty")
    return Path(text).expanduser()


def _as_int_list(value: Any, context: str) -> list[int]:
    if not isinstance(value, (list, tuple)):
        raise ConfigError(f"{context} must be a list of integers")
    result = []
    for item in value:
        result.append(_as_int(item, context, minimum=1, maximum=65535))
    return result


@dataclass
class ScanSettings:
    timeout: float = 10.0
    concurrency: int = 10
    max_duration: float = 900.0
    output_dir: Path = Path("output/reports")
    cache_dir: Path = Path("cache")
    user_agent: str = f"AegisASM-Scanner/{SCANNER_VERSION}"
    log_level: str = "INFO"


@dataclass
class SafetySettings:
    authorized: bool = False
    lab_mode: bool = False
    allowed_cidrs: list[str] = field(default_factory=list)


@dataclass
class LabSettings:
    seed_hostnames: list[str] = field(default_factory=list)
    host_overrides: dict[str, list[str]] = field(default_factory=dict)
    host_overrides_file: Path | None = None


@dataclass
class SubdomainSettings:
    sources: list[str] = field(default_factory=lambda: ["crtsh", "subfinder", "amass"])
    passive_only: bool = True
    active_bruteforce: bool = False
    wordlist: Path | None = None
    tool_timeout: float = 120.0
    max_results: int = 5000


@dataclass
class DnsSettings:
    timeout: float = 5.0
    lifetime: float = 10.0
    nameservers: list[str] = field(default_factory=list)


@dataclass
class HttpSettings:
    timeout: float = 10.0
    max_redirects: int = 5
    verify_tls: bool = False
    ports: list[int] = field(default_factory=lambda: [80, 443])
    extra_web_ports: list[int] = field(default_factory=lambda: [8000, 8080, 8443, 8888])
    max_body_bytes: int = 262144


@dataclass
class PortSettings:
    selection: str = "top-100"
    backend: str = "auto"
    service_detection: bool = True
    host_timeout: int = 300
    max_rate: int = 500
    max_ports: int = 5000
    max_ips_per_asset: int = 5
    native_timeout: float = 2.0


@dataclass
class TechSettings:
    catalog: Path = Path("data/fingerprints.yaml")
    max_body_bytes: int = 262144


@dataclass
class SslSettings:
    expiring_days: int = 30
    check_legacy_protocols: bool = False
    timeout: float = 10.0


@dataclass
class CveSettings:
    include_inferred: bool = True
    keyword_fallback: bool = False
    max_findings_per_asset: int = 100
    nvd_cache_ttl_hours: float = 168.0
    kev_cache_ttl_hours: float = 24.0
    request_timeout: float = 30.0
    max_pages: int = 3
    rate_limit_buffer: float = 1.0
    api_key: str | None = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )


@dataclass
class Config:
    scan: ScanSettings = field(default_factory=ScanSettings)
    safety: SafetySettings = field(default_factory=SafetySettings)
    lab: LabSettings = field(default_factory=LabSettings)
    subdomain: SubdomainSettings = field(default_factory=SubdomainSettings)
    dns: DnsSettings = field(default_factory=DnsSettings)
    http: HttpSettings = field(default_factory=HttpSettings)
    ports: PortSettings = field(default_factory=PortSettings)
    tech: TechSettings = field(default_factory=TechSettings)
    ssl: SslSettings = field(default_factory=SslSettings)
    cve: CveSettings = field(default_factory=CveSettings)

    def snapshot(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {
            "scan": {
                "timeout": self.scan.timeout,
                "concurrency": self.scan.concurrency,
                "max_duration": self.scan.max_duration,
                "user_agent": self.scan.user_agent,
            },
            "safety": {
                "authorized": self.safety.authorized,
                "lab_mode": self.safety.lab_mode,
                "allowed_cidrs": list(self.safety.allowed_cidrs),
            },
            "subdomain": {
                "sources": list(self.subdomain.sources),
                "passive_only": self.subdomain.passive_only,
                "active_bruteforce": self.subdomain.active_bruteforce,
            },
            "dns": {
                "timeout": self.dns.timeout,
                "lifetime": self.dns.lifetime,
                "custom_nameservers": bool(self.dns.nameservers),
            },
            "http": {
                "timeout": self.http.timeout,
                "verify_tls": self.http.verify_tls,
                "max_redirects": self.http.max_redirects,
            },
            "ports": {
                "selection": self.ports.selection,
                "backend": self.ports.backend,
                "service_detection": self.ports.service_detection,
            },
            "ssl": {
                "expiring_days": self.ssl.expiring_days,
                "check_legacy_protocols": self.ssl.check_legacy_protocols,
            },
            "cve": {
                "include_inferred": self.cve.include_inferred,
                "keyword_fallback": self.cve.keyword_fallback,
                "nvd_api_key_used": bool(self.cve.api_key),
                "nvd_cache_ttl_hours": self.cve.nvd_cache_ttl_hours,
                "kev_cache_ttl_hours": self.cve.kev_cache_ttl_hours,
            },
        }
        if extra:
            data.update(extra)
        return data


def _load_dotenv(candidates: Iterable[Path]) -> None:
    for path in candidates:
        if not path.is_file():
            continue
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and value and key not in os.environ:
                    os.environ[key] = value
        except OSError:
            continue


def _unknown_keys(data: dict[str, Any], known: set[str], context: str, warnings: list[str]) -> None:
    for key in data:
        if key not in known:
            warnings.append(f"unknown configuration key ignored: {context}.{key}")


def _section(data: Any, name: str) -> dict[str, Any]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"configuration section '{name}' must be a mapping")
    return data


def load_config(config_path: str | Path | None = None) -> tuple[Config, list[str]]:
    warnings: list[str] = []
    project_root = Path(__file__).resolve().parent
    _load_dotenv((Path.cwd() / ".env", project_root / ".env"))

    raw: dict[str, Any] = {}
    if config_path:
        path = Path(config_path).expanduser()
        if not path.is_file():
            raise ConfigError(f"config file not found: {path}")
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - dependency is required
            raise ConfigError("PyYAML is required to read configuration files") from exc
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"failed to read config file {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("config file must contain a mapping at the top level")
        raw = loaded
    elif (project_root / "config.yaml").is_file():
        return load_config(project_root / "config.yaml")

    _unknown_keys(raw, KNOWN_SECTION_KEYS, "root", warnings)
    cfg = Config()

    scan = _section(raw.get("scan"), "scan")
    _unknown_keys(scan, set(ScanSettings.__dataclass_fields__), "scan", warnings)
    generic_timeout: float | None = None
    if "timeout" in scan:
        cfg.scan.timeout = _as_float(scan["timeout"], "scan.timeout", 0.1)
        generic_timeout = cfg.scan.timeout
    if "concurrency" in scan:
        cfg.scan.concurrency = _as_int(scan["concurrency"], "scan.concurrency", 1, 100)
    if "max_duration" in scan:
        cfg.scan.max_duration = _as_float(scan["max_duration"], "scan.max_duration", 1.0)
    if "output_dir" in scan:
        cfg.scan.output_dir = _as_path(scan["output_dir"], "scan.output_dir")
    if "cache_dir" in scan:
        cfg.scan.cache_dir = _as_path(scan["cache_dir"], "scan.cache_dir")
    if "user_agent" in scan:
        cfg.scan.user_agent = _as_str(scan["user_agent"], "scan.user_agent")
    if "log_level" in scan:
        level = _as_str(scan["log_level"], "scan.log_level").upper()
        if level not in LOG_LEVELS:
            raise ConfigError(f"scan.log_level must be one of {sorted(LOG_LEVELS)}")
        cfg.scan.log_level = level

    safety = _section(raw.get("safety"), "safety")
    _unknown_keys(safety, set(SafetySettings.__dataclass_fields__), "safety", warnings)
    if "authorized" in safety:
        cfg.safety.authorized = _as_bool(safety["authorized"], "safety.authorized")
    if "lab_mode" in safety:
        cfg.safety.lab_mode = _as_bool(safety["lab_mode"], "safety.lab_mode")
    if "allowed_cidrs" in safety:
        networks = _as_str_list(safety["allowed_cidrs"], "safety.allowed_cidrs")
        normalized = []
        for network in networks:
            try:
                normalized.append(str(ipaddress.ip_network(network, strict=False)))
            except ValueError as exc:
                raise ConfigError(f"invalid CIDR in safety.allowed_cidrs: {network!r}") from exc
        cfg.safety.allowed_cidrs = normalized

    lab = _section(raw.get("lab"), "lab")
    _unknown_keys(lab, set(LabSettings.__dataclass_fields__), "lab", warnings)
    if "seed_hostnames" in lab:
        seeds = []
        for item in _as_str_list(lab["seed_hostnames"], "lab.seed_hostnames"):
            try:
                seeds.append(normalize_hostname(item))
            except ValidationError as exc:
                raise ConfigError(f"invalid lab.seed_hostnames entry: {item!r}") from exc
        cfg.lab.seed_hostnames = sorted(set(seeds))
    if "host_overrides" in lab:
        cfg.lab.host_overrides = _parse_host_overrides(lab["host_overrides"])
    if "host_overrides_file" in lab and lab["host_overrides_file"]:
        cfg.lab.host_overrides_file = _as_path(lab["host_overrides_file"], "lab.host_overrides_file")

    subdomain = _section(raw.get("subdomain"), "subdomain")
    _unknown_keys(subdomain, set(SubdomainSettings.__dataclass_fields__), "subdomain", warnings)
    if "sources" in subdomain:
        sources = [item.lower() for item in _as_str_list(subdomain["sources"], "subdomain.sources")]
        unknown = sorted(set(sources) - ALLOWED_SUBDOMAIN_SOURCES)
        if unknown:
            raise ConfigError(f"unknown subdomain sources: {', '.join(unknown)}")
        cfg.subdomain.sources = sources
    if "passive_only" in subdomain:
        cfg.subdomain.passive_only = _as_bool(subdomain["passive_only"], "subdomain.passive_only")
    if "active_bruteforce" in subdomain:
        cfg.subdomain.active_bruteforce = _as_bool(
            subdomain["active_bruteforce"], "subdomain.active_bruteforce"
        )
    if "wordlist" in subdomain and subdomain["wordlist"]:
        cfg.subdomain.wordlist = _as_path(subdomain["wordlist"], "subdomain.wordlist")
    if "tool_timeout" in subdomain:
        cfg.subdomain.tool_timeout = _as_float(
            subdomain["tool_timeout"], "subdomain.tool_timeout", 1.0
        )
    if "max_results" in subdomain:
        cfg.subdomain.max_results = _as_int(
            subdomain["max_results"], "subdomain.max_results", 1
        )

    dns = _section(raw.get("dns"), "dns")
    _unknown_keys(dns, set(DnsSettings.__dataclass_fields__), "dns", warnings)
    if "timeout" in dns:
        cfg.dns.timeout = _as_float(dns["timeout"], "dns.timeout", 0.1)
    elif generic_timeout is not None:
        cfg.dns.timeout = generic_timeout
    if "lifetime" in dns:
        cfg.dns.lifetime = _as_float(dns["lifetime"], "dns.lifetime", 0.1)
    if "nameservers" in dns:
        nameservers = _as_str_list(dns["nameservers"], "dns.nameservers")
        for server in nameservers:
            try:
                ipaddress.ip_address(server)
            except ValueError as exc:
                raise ConfigError(f"invalid DNS nameserver: {server!r}") from exc
        cfg.dns.nameservers = nameservers

    http = _section(raw.get("http"), "http")
    _unknown_keys(http, set(HttpSettings.__dataclass_fields__), "http", warnings)
    if "timeout" in http:
        cfg.http.timeout = _as_float(http["timeout"], "http.timeout", 0.1)
    elif generic_timeout is not None:
        cfg.http.timeout = generic_timeout
    if "max_redirects" in http:
        cfg.http.max_redirects = _as_int(http["max_redirects"], "http.max_redirects", 0, 20)
    if "verify_tls" in http:
        cfg.http.verify_tls = _as_bool(http["verify_tls"], "http.verify_tls")
    if "ports" in http:
        cfg.http.ports = _as_int_list(http["ports"], "http.ports")
    if "extra_web_ports" in http:
        cfg.http.extra_web_ports = _as_int_list(http["extra_web_ports"], "http.extra_web_ports")
    if "max_body_bytes" in http:
        cfg.http.max_body_bytes = _as_int(
            http["max_body_bytes"], "http.max_body_bytes", 4096
        )

    ports = _section(raw.get("ports"), "ports")
    _unknown_keys(ports, set(PortSettings.__dataclass_fields__), "ports", warnings)
    if "max_ports" in ports:
        cfg.ports.max_ports = _as_int(ports["max_ports"], "ports.max_ports", 1, 65535)
    if "selection" in ports:
        selection = _as_str(ports["selection"], "ports.selection")
        try:
            parse_port_selection(selection, cfg.ports.max_ports)
        except ValidationError as exc:
            raise ConfigError(str(exc)) from exc
        cfg.ports.selection = selection
    if "backend" in ports:
        backend = _as_str(ports["backend"], "ports.backend").lower()
        if backend not in ALLOWED_PORT_BACKENDS:
            raise ConfigError(f"ports.backend must be one of {sorted(ALLOWED_PORT_BACKENDS)}")
        cfg.ports.backend = backend
    if "service_detection" in ports:
        cfg.ports.service_detection = _as_bool(
            ports["service_detection"], "ports.service_detection"
        )
    if "host_timeout" in ports:
        cfg.ports.host_timeout = _as_int(ports["host_timeout"], "ports.host_timeout", 1)
    if "max_rate" in ports:
        cfg.ports.max_rate = _as_int(ports["max_rate"], "ports.max_rate", 1)
    if "max_ips_per_asset" in ports:
        cfg.ports.max_ips_per_asset = _as_int(
            ports["max_ips_per_asset"], "ports.max_ips_per_asset", 1, 50
        )
    if "native_timeout" in ports:
        cfg.ports.native_timeout = _as_float(
            ports["native_timeout"], "ports.native_timeout", 0.1
        )

    tech = _section(raw.get("tech"), "tech")
    _unknown_keys(tech, set(TechSettings.__dataclass_fields__), "tech", warnings)
    if "catalog" in tech:
        cfg.tech.catalog = _as_path(tech["catalog"], "tech.catalog")
    if "max_body_bytes" in tech:
        cfg.tech.max_body_bytes = _as_int(tech["max_body_bytes"], "tech.max_body_bytes", 4096)

    ssl_section = _section(raw.get("ssl"), "ssl")
    _unknown_keys(ssl_section, set(SslSettings.__dataclass_fields__), "ssl", warnings)
    if "expiring_days" in ssl_section:
        cfg.ssl.expiring_days = _as_int(ssl_section["expiring_days"], "ssl.expiring_days", 0)
    if "check_legacy_protocols" in ssl_section:
        cfg.ssl.check_legacy_protocols = _as_bool(
            ssl_section["check_legacy_protocols"], "ssl.check_legacy_protocols"
        )
    if "timeout" in ssl_section:
        cfg.ssl.timeout = _as_float(ssl_section["timeout"], "ssl.timeout", 0.1)
    elif generic_timeout is not None:
        cfg.ssl.timeout = generic_timeout

    cve = _section(raw.get("cve"), "cve")
    _unknown_keys(cve, set(CveSettings.__dataclass_fields__), "cve", warnings)
    if "api_key" in cve:
        raise ConfigError(
            "cve.api_key is not read from config files; set NVD_API_KEY in the environment or .env"
        )
    if "include_inferred" in cve:
        cfg.cve.include_inferred = _as_bool(cve["include_inferred"], "cve.include_inferred")
    if "keyword_fallback" in cve:
        cfg.cve.keyword_fallback = _as_bool(cve["keyword_fallback"], "cve.keyword_fallback")
    if "max_findings_per_asset" in cve:
        cfg.cve.max_findings_per_asset = _as_int(
            cve["max_findings_per_asset"], "cve.max_findings_per_asset", 1
        )
    if "nvd_cache_ttl_hours" in cve:
        cfg.cve.nvd_cache_ttl_hours = _as_float(
            cve["nvd_cache_ttl_hours"], "cve.nvd_cache_ttl_hours", 0.0
        )
    if "kev_cache_ttl_hours" in cve:
        cfg.cve.kev_cache_ttl_hours = _as_float(
            cve["kev_cache_ttl_hours"], "cve.kev_cache_ttl_hours", 0.0
        )
    if "request_timeout" in cve:
        cfg.cve.request_timeout = _as_float(
            cve["request_timeout"], "cve.request_timeout", 1.0
        )
    if "max_pages" in cve:
        cfg.cve.max_pages = _as_int(cve["max_pages"], "cve.max_pages", 1, 10)
    if "rate_limit_buffer" in cve:
        cfg.cve.rate_limit_buffer = _as_float(
            cve["rate_limit_buffer"], "cve.rate_limit_buffer", 0.0
        )
    if "nvd_base_url" in cve:
        cfg.cve.nvd_base_url = _as_str(cve["nvd_base_url"], "cve.nvd_base_url")
    if "kev_url" in cve:
        cfg.cve.kev_url = _as_str(cve["kev_url"], "cve.kev_url")

    # Environment overrides (secrets and deployment paths).
    if os.environ.get("NVD_API_KEY"):
        cfg.cve.api_key = os.environ["NVD_API_KEY"].strip()
    if os.environ.get("AEGIS_CACHE_DIR"):
        cfg.scan.cache_dir = Path(os.environ["AEGIS_CACHE_DIR"]).expanduser()
    if os.environ.get("AEGIS_OUTPUT_DIR"):
        cfg.scan.output_dir = Path(os.environ["AEGIS_OUTPUT_DIR"]).expanduser()
    if os.environ.get("AEGIS_LOG_LEVEL"):
        level = os.environ["AEGIS_LOG_LEVEL"].upper()
        if level not in LOG_LEVELS:
            raise ConfigError(f"AEGIS_LOG_LEVEL must be one of {sorted(LOG_LEVELS)}")
        cfg.scan.log_level = level
    if os.environ.get("AEGIS_TIMEOUT"):
        configured_timeout = _as_float(
            os.environ["AEGIS_TIMEOUT"], "AEGIS_TIMEOUT", 0.1
        )
        cfg.scan.timeout = configured_timeout
        cfg.dns.timeout = configured_timeout
        cfg.http.timeout = configured_timeout
        cfg.ssl.timeout = configured_timeout
    if os.environ.get("AEGIS_CONCURRENCY"):
        cfg.scan.concurrency = _as_int(
            os.environ["AEGIS_CONCURRENCY"], "AEGIS_CONCURRENCY", 1, 100
        )

    _validate_config(cfg)
    return cfg, warnings


def _parse_host_overrides(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        raise ConfigError("lab.host_overrides must be a mapping of hostname to IP(s)")
    overrides: dict[str, list[str]] = {}
    for raw_host, raw_ips in value.items():
        if not isinstance(raw_host, str):
            raise ConfigError("lab.host_overrides keys must be hostnames")
        try:
            host = normalize_hostname(raw_host)
        except ValidationError as exc:
            raise ConfigError(f"invalid lab host override: {raw_host!r}") from exc
        if isinstance(raw_ips, str):
            ips = [raw_ips]
        elif isinstance(raw_ips, (list, tuple)):
            ips = list(raw_ips)
        else:
            raise ConfigError(f"lab.host_overrides[{host}] must be an IP string or list")
        parsed: list[str] = []
        for item in ips:
            if not isinstance(item, str):
                raise ConfigError(f"lab.host_overrides[{host}] contains a non-string IP")
            try:
                parsed.append(str(ipaddress.ip_address(item.strip())))
            except ValueError as exc:
                raise ConfigError(f"invalid override IP for {host}: {item!r}") from exc
        if not parsed:
            raise ConfigError(f"lab.host_overrides[{host}] has no IPs")
        overrides[host] = sorted(set(parsed))
    return overrides


def _validate_config(cfg: Config) -> None:
    for context, url in (
        ("cve.nvd_base_url", cfg.cve.nvd_base_url),
        ("cve.kev_url", cfg.cve.kev_url),
    ):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ConfigError(f"{context} must be an absolute HTTPS URL")
    if cfg.safety.lab_mode and not cfg.safety.allowed_cidrs:
        raise ConfigError("lab_mode requires at least one explicit safety.allowed_cidrs entry")
    if not cfg.safety.lab_mode:
        if cfg.lab.seed_hostnames or cfg.lab.host_overrides or cfg.lab.host_overrides_file:
            raise ConfigError("lab host seeds/overrides require safety.lab_mode: true")
    if cfg.subdomain.active_bruteforce:
        if cfg.subdomain.passive_only:
            raise ConfigError(
                "subdomain.active_bruteforce requires subdomain.passive_only: false"
            )
        if cfg.subdomain.wordlist is None:
            raise ConfigError("subdomain.active_bruteforce requires subdomain.wordlist")
        if not cfg.subdomain.wordlist.is_file():
            raise ConfigError(f"subdomain wordlist not found: {cfg.subdomain.wordlist}")
    try:
        parse_port_selection(cfg.ports.selection, cfg.ports.max_ports)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
