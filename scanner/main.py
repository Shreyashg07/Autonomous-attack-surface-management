"""AegisASM Scanner Engine command-line entry point."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import math
import signal
import sys
import threading
from pathlib import Path

from config import Config, ConfigError, load_config
from core.output_generator import default_report_path, write_report
from core.scanner import (
    ALL_MODULES,
    DEFAULT_MODULES,
    ScanSetupError,
    ensure_scan_id,
    run_scan,
)
from core.scope_validator import ScopeError
from core.version import SCANNER_NAME, SCANNER_VERSION, SCHEMA_VERSION
from utils.logger import setup_logging
from utils.validators import ValidationError, normalize_hostname

EXAMPLES = """
examples:
  python main.py --domain example.com --output results.json
  python main.py --domain example.com --passive
  python main.py --domain example.com --ports
  python main.py --domain example.com --tech-detect
  python main.py --domain example.com --cve-check
  python main.py --domain example.com --all --output results.json

safety:
  Active scanning requires --authorized (or safety.authorized: true in config).
  Private addresses and .test hostnames require --lab-mode with explicit CIDRs
  and host overrides. Only scan domains you own or are permitted to assess.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="AegisASM Scanner Engine - authorized external attack surface scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )
    parser.add_argument("--domain", required=True, help="authorized root domain")
    parser.add_argument("--output", help="JSON report path")
    parser.add_argument("--config", help="YAML configuration file")
    parser.add_argument("--scan-id", help="backend-supplied UUID for this scan")
    parser.add_argument("--all", action="store_true", help="run every module")
    parser.add_argument(
        "--passive",
        action="store_true",
        help="passive discovery only (subdomain enumeration + DNS)",
    )

    modules = parser.add_argument_group("module selection")
    modules.add_argument("--subdomain", action="store_true", help="subdomain enumeration")
    modules.add_argument("--dns", action="store_true", help="DNS resolution")
    modules.add_argument("--http", action="store_true", help="HTTP/HTTPS probing")
    modules.add_argument(
        "--ports",
        nargs="?",
        const="top-100",
        metavar="SPEC",
        help='port scan (default top-100); SPEC like "22,80,443,8000-8100"',
    )
    modules.add_argument("--tech-detect", action="store_true", help="technology fingerprinting")
    modules.add_argument("--ssl", action="store_true", help="TLS certificate analysis")
    modules.add_argument("--cve-check", action="store_true", help="NVD + KEV correlation")

    safety = parser.add_argument_group("authorization and lab")
    safety.add_argument(
        "--authorized",
        action="store_true",
        help="confirm you are authorized to assess the target",
    )
    safety.add_argument(
        "--lab-mode",
        action="store_true",
        help="enable private-IP lab targets (requires allowed CIDRs)",
    )
    safety.add_argument(
        "--host-overrides",
        metavar="FILE",
        help="JSON mapping of hostname to IP(s) for lab testing",
    )
    safety.add_argument(
        "--seed-host",
        action="append",
        default=[],
        metavar="HOST",
        help="extra in-scope hostname for lab testing (repeatable)",
    )

    tuning = parser.add_argument_group("tuning")
    tuning.add_argument("--timeout", type=float, help="network timeout in seconds")
    tuning.add_argument("--concurrency", type=int, help="global concurrency (1-100)")
    tuning.add_argument("--max-duration", type=float, help="hard scan deadline in seconds")
    tuning.add_argument("--refresh-cache", action="store_true", help="bypass NVD/KEV cache")
    tuning.add_argument("--log-jsonl", metavar="FILE", help="write structured JSONL logs")
    tuning.add_argument("--verbose", action="store_true", help="debug logging")
    parser.add_argument(
        "--version",
        action="version",
        version=f"{SCANNER_NAME} {SCANNER_VERSION} (schema {SCHEMA_VERSION})",
    )
    return parser


def _load_override_file(path: Path) -> dict[str, list[str]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read host overrides file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid host overrides JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ConfigError("host overrides file must contain an object")
    result: dict[str, list[str]] = {}
    for raw_host, raw_ips in payload.items():
        try:
            host = normalize_hostname(str(raw_host))
        except ValidationError as exc:
            raise ConfigError(f"invalid host override hostname: {raw_host!r}") from exc
        values = [raw_ips] if isinstance(raw_ips, str) else raw_ips
        if not isinstance(values, list):
            raise ConfigError(f"host overrides for {host} must be a string or list")
        ips: list[str] = []
        for value in values:
            try:
                ips.append(str(ipaddress.ip_address(str(value).strip())))
            except ValueError as exc:
                raise ConfigError(f"invalid override IP for {host}: {value!r}") from exc
        if not ips:
            raise ConfigError(f"host overrides for {host} must contain at least one IP")
        result[host] = sorted(set(ips))
    return result


def apply_overrides(args: argparse.Namespace, cfg: Config) -> None:
    if args.authorized:
        cfg.safety.authorized = True
    if args.lab_mode:
        cfg.safety.lab_mode = True
        if not cfg.safety.allowed_cidrs:
            cfg.safety.allowed_cidrs = ["127.0.0.0/8", "::1/128"]
    if args.timeout is not None:
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ConfigError("--timeout must be a positive finite number")
        cfg.scan.timeout = args.timeout
        cfg.http.timeout = args.timeout
        cfg.dns.timeout = args.timeout
        cfg.ssl.timeout = args.timeout
    if args.concurrency is not None:
        if not 1 <= args.concurrency <= 100:
            raise ConfigError("--concurrency must be between 1 and 100")
        cfg.scan.concurrency = args.concurrency
    if args.max_duration is not None:
        if not math.isfinite(args.max_duration) or args.max_duration <= 0:
            raise ConfigError("--max-duration must be a positive finite number")
        cfg.scan.max_duration = args.max_duration

    overrides = dict(cfg.lab.host_overrides)
    if cfg.lab.host_overrides_file is not None:
        overrides.update(_load_override_file(cfg.lab.host_overrides_file))
    if args.host_overrides:
        overrides.update(_load_override_file(Path(args.host_overrides)))
    if overrides:
        cfg.lab.host_overrides = overrides

    seeds = list(cfg.lab.seed_hostnames)
    for raw_host in args.seed_host:
        try:
            host = normalize_hostname(raw_host)
        except ValidationError as exc:
            raise ConfigError(f"invalid --seed-host value: {raw_host!r}") from exc
        if host not in seeds:
            seeds.append(host)
    cfg.lab.seed_hostnames = sorted(set(seeds))

    if not cfg.safety.lab_mode and (
        cfg.lab.host_overrides or cfg.lab.seed_hostnames or args.host_overrides
    ):
        raise ConfigError(
            "host overrides/seeds require lab mode (--lab-mode and safety.allowed_cidrs)"
        )


def select_modules(args: argparse.Namespace) -> tuple[list[str], bool]:
    if args.passive:
        conflicts = any(
            (
                args.all,
                args.subdomain,
                args.dns,
                args.http,
                args.ports is not None,
                args.tech_detect,
                args.ssl,
                args.cve_check,
            )
        )
        if conflicts:
            raise ConfigError("--passive cannot be combined with active module flags or --all")
        return ["subdomain_enum", "dns_resolver"], True

    selected: list[str] = []
    if args.all:
        selected = list(ALL_MODULES)
    else:
        if args.subdomain:
            selected.append("subdomain_enum")
        if args.dns:
            selected.append("dns_resolver")
        if args.http:
            selected.append("http_probe")
        if args.ports is not None:
            selected.append("port_scanner")
        if args.tech_detect:
            selected.append("tech_fingerprint")
        if args.ssl:
            selected.append("ssl_analyzer")
        if args.cve_check:
            selected.append("cve_correlator")
        if not selected:
            selected = list(DEFAULT_MODULES)
    return list(dict.fromkeys(selected)), False


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cfg, config_warnings = load_config(args.config)
        apply_overrides(args, cfg)
        requested_modules, passive = select_modules(args)
        if args.ports is not None and not passive:
            from utils.validators import parse_port_selection

            cfg.ports.selection = args.ports
            parse_port_selection(cfg.ports.selection, cfg.ports.max_ports)
        if passive:
            cfg.subdomain.passive_only = True
            cfg.subdomain.active_bruteforce = False
        if not cfg.safety.authorized:
            raise ConfigError(
                "authorization required: pass --authorized only for domains you own "
                "or have explicit permission to assess"
            )
    except (ConfigError, ValidationError, ScopeError) as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[error] scan interrupted", file=sys.stderr)
        return 3

    try:
        setup_logging(
            "DEBUG" if args.verbose else cfg.scan.log_level,
            jsonl_path=args.log_jsonl,
        )
    except OSError as exc:
        print(f"[error] failed to initialize logging: {exc}", file=sys.stderr)
        return 2
    log = logging.getLogger("aegisasm.main")
    for warning in config_warnings:
        log.warning(warning)
    if cfg.safety.lab_mode:
        log.warning(
            "lab mode enabled; allowed CIDRs: %s",
            ", ".join(cfg.safety.allowed_cidrs) or "(none)",
        )

    try:
        scan_id = ensure_scan_id(args.scan_id)
    except ValueError:
        print("[error] --scan-id must be a valid UUID", file=sys.stderr)
        return 2
    abort_event = threading.Event()
    previous_handler = None
    try:
        previous_handler = signal.signal(
            signal.SIGINT, lambda signum, frame: abort_event.set()
        )
    except (ValueError, OSError):
        previous_handler = None
    try:
        result = asyncio.run(
            run_scan(
                cfg,
                args.domain,
                requested_modules,
                scan_id=scan_id,
                refresh_cache=args.refresh_cache,
                abort_event=abort_event,
            )
        )
    except (ScanSetupError, ConfigError, ScopeError) as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[error] scan interrupted", file=sys.stderr)
        return 3
    except Exception as exc:  # pragma: no cover - last-resort guard
        logging.getLogger("aegisasm").exception("unexpected scan failure: %s", exc)
        return 5
    finally:
        if previous_handler is not None:
            signal.signal(signal.SIGINT, previous_handler)

    output_path = (
        Path(args.output)
        if args.output
        else default_report_path(
            cfg.scan.output_dir,
            result.report["target_domain"],
            result.report["scan_id"],
            result.report["scan_timestamp"],
        )
    )
    try:
        written = write_report(result.report, output_path)
    except (OSError, TypeError, ValueError) as exc:
        print(f"[error] failed to write report: {exc}", file=sys.stderr)
        return 4

    summary = result.report["summary"]
    print(f"{SCANNER_NAME} {SCANNER_VERSION}")
    print(f"Scan ID:     {result.report['scan_id']}")
    print(f"Target:      {result.report['target_domain']}")
    print(f"Report:      {written}")
    print(
        "Assets: {discovered} | Live: {live} | Ports: {ports} | "
        "Technologies: {tech} | Vulnerabilities: {vulns} (KEV: {kev})".format(
            discovered=summary["hosts_discovered"],
            live=summary["hosts_live"],
            ports=summary["open_ports_total"],
            tech=summary["technologies_total"],
            vulns=summary["vulnerabilities_total"],
            kev=summary["kev_findings_total"],
        )
    )
    if result.aborted:
        print("[warning] scan aborted before completion; partial report written")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
