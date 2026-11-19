"""Scan orchestration: dependency resolution, staged execution, report assembly."""

from __future__ import annotations

import asyncio
import logging
import shutil
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any

from config import Config
from core.base import ScanAborted, ScanContext
from core.models import ModuleOutcome, PhaseResult
from core.net_guard import SafeResolver
from core.output_generator import build_report
from core.result_merger import AssetStore
from core.scope_validator import ScopeError, ScopeValidator
from modules.cve_correlator import CveCorrelatorModule
from modules.dns_resolver import DnsResolverModule
from modules.http_probe import HttpProbeModule
from modules.port_scanner import PortScannerModule
from modules.ssl_analyzer import SslAnalyzerModule
from modules.subdomain_enum import SubdomainEnumModule
from modules.tech_fingerprint import TechnologyFingerprintModule
from utils.logger import get_logger
from utils.validators import iso_now, normalize_hostname

MODULE_CLASSES = (
    SubdomainEnumModule,
    DnsResolverModule,
    PortScannerModule,
    HttpProbeModule,
    TechnologyFingerprintModule,
    SslAnalyzerModule,
    CveCorrelatorModule,
)
MODULE_BY_NAME = {module.name: module for module in MODULE_CLASSES}
DEFAULT_MODULES = (
    "subdomain_enum",
    "dns_resolver",
    "http_probe",
    "tech_fingerprint",
    "ssl_analyzer",
)
ALL_MODULES = tuple(MODULE_BY_NAME)
ACTIVE_MODULES = {
    "port_scanner",
    "http_probe",
    "tech_fingerprint",
    "ssl_analyzer",
    "cve_correlator",
}


class ScanSetupError(ValueError):
    """Raised before the scan starts (authorization, scope, config)."""


@dataclass
class ScanRunResult:
    report: dict[str, Any]
    exit_code: int
    aborted: bool
    phase_results: list[PhaseResult]


def resolve_module_names(requested: list[str] | tuple[str, ...] | set[str]) -> list[str]:
    unknown = sorted(set(requested) - set(MODULE_BY_NAME))
    if unknown:
        raise ScanSetupError(f"unknown modules requested: {', '.join(unknown)}")
    selected = set(requested)
    changed = True
    while changed:
        changed = False
        for name in list(selected):
            for dependency in MODULE_BY_NAME[name].requires:
                if dependency not in selected:
                    selected.add(dependency)
                    changed = True
    return [
        module.name
        for module in sorted(MODULE_CLASSES, key=lambda item: item.phase_order)
        if module.name in selected
    ]


async def run_scan(
    config: Config,
    target_domain: str,
    requested_modules: list[str],
    *,
    scan_id: str | None = None,
    refresh_cache: bool = False,
    abort_event: threading.Event | None = None,
) -> ScanRunResult:
    if not config.safety.authorized:
        raise ScanSetupError(
            "authorization is not confirmed; pass --authorized or set safety.authorized: true "
            "only for domains you are permitted to assess"
        )
    try:
        scan_identifier = str(uuid.UUID(scan_id)) if scan_id else str(uuid.uuid4())
    except ValueError as exc:
        raise ScanSetupError("scan_id must be a valid UUID") from exc

    try:
        scope = ScopeValidator(
            target_domain,
            lab_mode=config.safety.lab_mode,
            allowed_cidrs=config.safety.allowed_cidrs,
        )
    except ScopeError as exc:
        raise ScanSetupError(str(exc)) from exc

    for host in list(config.lab.seed_hostnames) + list(config.lab.host_overrides):
        try:
            scope.require_in_scope(host)
        except ScopeError as exc:
            raise ScanSetupError(f"lab host is outside scope: {host}") from exc

    resolved_modules = resolve_module_names(requested_modules)
    if not resolved_modules:
        raise ScanSetupError("at least one module must be selected")
    base_logger = get_logger("scanner")
    logger = logging.LoggerAdapter(base_logger, {"scan_id": scan_identifier})
    logger.info(
        "starting scan for %s (modules: %s)",
        scope.root_domain,
        ", ".join(resolved_modules),
    )

    store = AssetStore()
    store.ensure(scope.root_domain, "scope")
    resolver = SafeResolver(
        scope,
        overrides=config.lab.host_overrides,
        nameservers=config.dns.nameservers,
        timeout=config.dns.timeout,
        lifetime=config.dns.lifetime,
    )
    started_at = iso_now()
    started_monotonic = time.monotonic()
    ctx = ScanContext(
        config=config,
        scan_id=scan_identifier,
        root_domain=scope.root_domain,
        scope=scope,
        store=store,
        resolver=resolver,
        logger=logger,  # type: ignore[arg-type]
        started_monotonic=started_monotonic,
        deadline_monotonic=started_monotonic + config.scan.max_duration,
        refresh_cache=refresh_cache,
        abort_event=abort_event,
    )

    phase_results: list[PhaseResult] = []
    executed: list[str] = []
    aborted = False
    cve_checked = False
    cve_feed_available: bool | None = None

    try:
        for index, module_class in enumerate(MODULE_CLASSES):
            if module_class.name not in resolved_modules:
                continue
            if aborted:
                phase_results.append(
                    PhaseResult(
                        phase=module_class.name,
                        phase_order=module_class.phase_order,
                        status="skipped",
                        duration_seconds=0.0,
                        warnings=["scan aborted before this phase"],
                    )
                )
                continue
            phase, outcome, hit_deadline = await _run_phase(ctx, module_class)
            phase_results.append(phase)
            executed.append(module_class.name)
            if module_class.name == "cve_correlator":
                cve_checked = True
                cve_feed_available = bool(outcome.metadata.get("feed_available"))
            if hit_deadline:
                aborted = True
                for remaining_class in MODULE_CLASSES[index + 1 :]:
                    if remaining_class.name not in resolved_modules:
                        continue
                    if all(
                        existing.phase != remaining_class.name
                        for existing in phase_results
                    ):
                        phase_results.append(
                            PhaseResult(
                                phase=remaining_class.name,
                                phase_order=remaining_class.phase_order,
                                status="skipped",
                                duration_seconds=0.0,
                                warnings=["scan aborted before this phase"],
                            )
                        )
                break
    finally:
        await resolver.close()

    finished_at = iso_now()
    duration = time.monotonic() - started_monotonic
    tools = {
        "nmap": shutil.which("nmap") is not None,
        "subfinder": shutil.which("subfinder") is not None,
        "amass": shutil.which("amass") is not None,
    }
    report = build_report(
        scan_id=scan_identifier,
        target_domain=scope.root_domain,
        config=config,
        phase_results=phase_results,
        store=store,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration,
        requested_modules=list(requested_modules),
        executed_modules=executed,
        aborted=aborted,
        cve_checked=cve_checked,
        cve_feed_available=cve_feed_available,
        extra_configuration={
            "resolved_modules": resolved_modules,
            "tools_available": tools,
            "active_modules_selected": any(name in ACTIVE_MODULES for name in resolved_modules),
        },
    )

    statuses = {phase.phase: phase.status for phase in phase_results}
    degraded = any(
        status in ("failed", "partial", "skipped") for status in statuses.values()
    )
    exit_code = 3 if aborted else (1 if degraded else 0)
    logger.info(
        "scan complete: %d assets, %d vulnerabilities, exit=%d",
        report["summary"]["hosts_discovered"],
        report["summary"]["vulnerabilities_total"],
        exit_code,
    )
    return ScanRunResult(
        report=report,
        exit_code=exit_code,
        aborted=aborted,
        phase_results=phase_results,
    )


async def _run_phase(
    ctx: ScanContext, module_class: type
) -> tuple[PhaseResult, ModuleOutcome, bool]:
    started_at = iso_now()
    started = time.monotonic()
    outcome = ModuleOutcome()
    hit_deadline = False
    remaining = ctx.remaining_seconds()
    if remaining <= 0:
        outcome.status = "skipped"
        outcome.warn("global scan deadline exceeded before phase start")
        hit_deadline = True
    else:
        try:
            ctx.check_deadline()
            instance = module_class(ctx)
            outcome = await asyncio.wait_for(instance.run(), timeout=remaining)
        except TimeoutError:
            outcome = ModuleOutcome(status="failed")
            outcome.error("phase exceeded the remaining global scan deadline")
            hit_deadline = True
        except ScanAborted as exc:
            outcome = ModuleOutcome(status="failed")
            outcome.error(str(exc))
            hit_deadline = True
        except Exception as exc:  # one module must never kill the scan
            outcome = ModuleOutcome(status="failed")
            outcome.error(f"{module_class.name} crashed: {exc}")
            ctx.logger.exception(
                "module %s crashed", module_class.name, extra={"module": module_class.name}
            )
    duration = time.monotonic() - started
    if not hit_deadline:
        hit_deadline = ctx.remaining_seconds() <= 0
    phase = PhaseResult(
        phase=module_class.name,
        phase_order=module_class.phase_order,
        status=outcome.status,
        started_at=started_at,
        finished_at=iso_now(),
        duration_seconds=round(duration, 3),
        counts=outcome.counts,
        warnings=outcome.warnings,
        errors=outcome.errors,
        findings=outcome.findings,
        metadata=outcome.metadata,
    )
    ctx.logger.info(
        "phase %s finished with status %s in %.2fs",
        module_class.name,
        outcome.status,
        duration,
        extra={"module": module_class.name},
    )
    return phase, outcome, hit_deadline


def ensure_scan_id(value: str | None) -> str:
    if not value:
        return str(uuid.uuid4())
    return str(uuid.UUID(value))


def validate_domain(value: str) -> str:
    try:
        return normalize_hostname(value)
    except Exception as exc:
        raise ScanSetupError(f"invalid domain: {value!r}") from exc
