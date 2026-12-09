from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import BACKEND_ROOT, settings
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.db.base import ensure_utc, utcnow
from app.db.models import Domain, Organization, ScanJob, ScanRun, User
from app.db.session import AsyncSessionLocal
from app.services.ingestion import IngestResult, ingest_report

logger = logging.getLogger(__name__)

ACTIVE_JOB_STATUSES = ("queued", "running")


def resolve_scanner_root() -> Path:
    if settings.scanner_root and settings.scanner_root != "auto":
        root = Path(settings.scanner_root)
        if not root.is_absolute():
            root = (BACKEND_ROOT / root).resolve()
    else:
        root = (BACKEND_ROOT.parent / "scanner").resolve()
    return root


def resolve_scanner_python(root: Path) -> str:
    if settings.scanner_python and settings.scanner_python != "auto":
        return settings.scanner_python
    candidates = [
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return sys.executable


def compute_next_run(cron: str, timezone_name: str, base: datetime | None = None) -> datetime:
    try:
        from croniter import croniter
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("croniter is required for scan schedules") from exc
    try:
        zone = ZoneInfo(timezone_name)
    except Exception as exc:
        raise ValidationFailedError(f"unknown timezone {timezone_name!r}") from exc
    anchor = (base or utcnow()).astimezone(zone)
    if not croniter.is_valid(cron):
        raise ValidationFailedError(f"invalid cron expression {cron!r}")
    return croniter(cron, anchor).get_next(datetime).astimezone(ZoneInfo("UTC"))


async def enqueue_scan(
    session: AsyncSession,
    *,
    domain: Domain,
    user: User | None = None,
    options: dict,
    trigger_type: str = "manual",
) -> ScanJob:
    if domain.deleted_at is not None:
        raise NotFoundError("domain not found")
    if not domain.authorization_reference:
        raise ConflictError(
            "authorization_reference must be set on the domain before scans can be launched"
        )
    active = await session.scalar(
        select(ScanJob).where(
            ScanJob.domain_id == domain.id,
            ScanJob.status.in_(ACTIVE_JOB_STATUSES),
        )
    )
    if active is not None:
        raise ConflictError("a scan is already queued or running for this domain")
    job = ScanJob(
        organization_id=domain.organization_id,
        domain_id=domain.id,
        scan_id=uuid.uuid4(),
        requested_by=user.id if user else None,
        trigger_type=trigger_type,
        options=options,
        status="queued",
        requested_at=utcnow(),
    )
    session.add(job)
    await session.flush()
    return job


def _module_arguments(modules: list[str]) -> list[str]:
    all_modules = {
        "subdomain_enum",
        "dns_resolver",
        "port_scanner",
        "http_probe",
        "tech_fingerprint",
        "ssl_analyzer",
        "cve_correlator",
    }
    if set(modules) == all_modules:
        return ["--all"]
    arguments: list[str] = []
    if "subdomain_enum" in modules:
        arguments.append("--subdomain")
    if "dns_resolver" in modules:
        arguments.append("--dns")
    if "http_probe" in modules:
        arguments.append("--http")
    if "port_scanner" in modules:
        arguments.extend(["--ports", "top-100"])
    if "tech_fingerprint" in modules:
        arguments.append("--tech-detect")
    if "ssl_analyzer" in modules:
        arguments.append("--ssl")
    if "cve_correlator" in modules:
        arguments.append("--cve-check")
    return arguments


async def claim_job(session: AsyncSession) -> ScanJob | None:
    candidate = await session.scalar(
        select(ScanJob)
        .where(ScanJob.status == "queued")
        .order_by(ScanJob.requested_at)
        .limit(1)
    )
    if candidate is None:
        return None
    now = utcnow()
    result = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == candidate.id, ScanJob.status == "queued")
        .values(
            status="running",
            attempt=ScanJob.attempt + 1,
            started_at=now,
            progress=5,
            current_phase="starting",
            error_code=None,
            error_message=None,
        )
        .returning(ScanJob.id)
    )
    claimed_id = result.scalar_one_or_none()
    await session.commit()
    if claimed_id is None:
        return None
    return await session.get(ScanJob, claimed_id)


async def run_scan_job(job_id: uuid.UUID) -> IngestResult | None:
    async with AsyncSessionLocal() as session:
        job = await session.get(ScanJob, job_id)
        if job is None or job.status != "running":
            return None
        domain = await session.get(Domain, job.domain_id)
        if domain is None:
            await _fail_job(session, job, "domain_missing", "domain no longer exists")
            return None
        simulate = bool((job.options or {}).get("simulate"))
        plan = None if simulate else _build_command(job, domain)
    if simulate:
        return await _run_simulated_scan(job_id)
    if plan is None:
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is not None:
                await _fail_job(
                    session,
                    job,
                    "scanner_not_configured",
                    "scanner root or scanner main.py could not be located",
                )
        return None

    scanner_root, command, output_path, log_path = plan
    log_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    timeout_seconds = float(job.options.get("max_duration") or settings.scanner_default_max_duration)
    timeout_seconds += settings.scanner_timeout_buffer_seconds

    env = dict(os.environ)
    env.setdefault("PYTHONUNBUFFERED", "1")
    process: asyncio.subprocess.Process | None = None
    with log_path.open("ab") as handle:
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                cwd=str(scanner_root),
                stdout=handle,
                stderr=asyncio.subprocess.STDOUT,
                env=env,
            )
        except OSError as exc:
            async with AsyncSessionLocal() as session:
                job = await session.get(ScanJob, job_id)
                if job is not None:
                    await _fail_job(
                        session,
                        job,
                        "scanner_start_failed",
                        f"unable to start scanner: {exc}",
                    )
            return None
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is not None:
                job.pid = process.pid
                job.progress = 10
                job.current_phase = "scanner_running"
                await session.commit()
        timed_out = False
        try:
            await asyncio.wait_for(process.wait(), timeout=timeout_seconds)
        except TimeoutError:
            timed_out = True
            process.kill()
            await process.wait()

    async with AsyncSessionLocal() as session:
        job = await session.get(ScanJob, job_id)
        if job is None:
            return None
        job.pid = None
        if job.status == "cancelled":
            job.finished_at = utcnow()
            job.progress = 100
            job.current_phase = "cancelled"
            await session.commit()
            return None
        if timed_out:
            await _fail_job(
                session,
                job,
                "scan_timeout",
                f"scanner exceeded the {int(timeout_seconds)} second deadline",
            )
            return None
        exit_code = process.returncode
        job.exit_code = exit_code
        if not output_path.exists():
            await _fail_job(
                session,
                job,
                "report_missing",
                f"scanner exited with code {exit_code} without writing a report",
            )
            return None
        job.progress = 80
        job.current_phase = "ingesting"
        await session.commit()

    try:
        raw = output_path.read_bytes()
        report = json.loads(raw.decode("utf-8"))
        if not isinstance(report, dict):
            raise ValueError("scanner report must be a JSON object")
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is None:
                return None
            domain = await session.get(Domain, job.domain_id)
            if domain is None:
                await _fail_job(session, job, "domain_missing", "domain no longer exists")
                return None
            org = await session.get(Organization, domain.organization_id)
            if org is None:
                await _fail_job(session, job, "organization_missing", "organization no longer exists")
                return None
            if job.status == "cancelled":
                job.finished_at = utcnow()
                job.progress = 100
                job.current_phase = "cancelled"
                await session.commit()
                return None
            result = await ingest_report(
                session,
                organization=org,
                domain=domain,
                report=report,
                job=job,
                raw_bytes=raw,
                expected_scan_id=job.scan_id,
            )
            job.status = "completed"
            job.progress = 100
            job.current_phase = "completed"
            job.finished_at = utcnow()
            job.scan_run_id = result.scan_run.id
            job.error_code = None
            job.error_message = None
            await session.commit()
            try:
                output_path.unlink()
            except OSError:
                pass
            return result
    except Exception as exc:
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is not None:
                await _fail_job(session, job, "ingestion_failed", str(exc)[:4000])
        return None


async def _run_simulated_scan(job_id: uuid.UUID) -> IngestResult | None:
    from app.services.demo_scan import build_demo_report, demo_variant_for_run

    try:
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is None or job.status != "running":
                return None
            domain = await session.get(Domain, job.domain_id)
            if domain is None:
                await _fail_job(session, job, "domain_missing", "domain no longer exists")
                return None
            existing_runs = int(
                await session.scalar(
                    select(func.count()).select_from(ScanRun).where(ScanRun.domain_id == domain.id)
                )
                or 0
            )
            latest = await session.scalar(
                select(ScanRun)
                .where(ScanRun.domain_id == domain.id)
                .order_by(ScanRun.scan_timestamp.desc())
                .limit(1)
            )
            job_scan_id = job.scan_id
            latest_timestamp = ensure_utc(latest.scan_timestamp) if latest is not None else None
            job.progress = 20
            job.current_phase = "simulating_findings"
            await session.commit()

        now = datetime.now(UTC)
        steps: list[tuple[int, datetime, uuid.UUID, bool]] = []
        if existing_runs == 0:
            for index, days_ago in enumerate((14, 7, 0)):
                is_final = index == 2
                steps.append(
                    (
                        index,
                        now - timedelta(days=days_ago),
                        job_scan_id if is_final else uuid.uuid4(),
                        is_final,
                    )
                )
        else:
            timestamp = now
            if latest_timestamp is not None and latest_timestamp >= now:
                timestamp = latest_timestamp + timedelta(seconds=1)
            steps.append((demo_variant_for_run(existing_runs), timestamp, job_scan_id, True))

        result: IngestResult | None = None
        for step_index, (variant, timestamp, scan_id, is_final) in enumerate(steps):
            async with AsyncSessionLocal() as session:
                job = await session.get(ScanJob, job_id)
                if job is None or job.status == "cancelled":
                    if job is not None:
                        job.progress = 100
                        job.current_phase = "cancelled"
                        job.finished_at = utcnow()
                        await session.commit()
                    return None
                domain = await session.get(Domain, job.domain_id)
                if domain is None:
                    await _fail_job(session, job, "domain_missing", "domain no longer exists")
                    return None
                organization = await session.get(Organization, domain.organization_id)
                if organization is None:
                    await _fail_job(
                        session, job, "organization_missing", "organization no longer exists"
                    )
                    return None
                report = build_demo_report(
                    domain=domain.name,
                    scan_id=scan_id,
                    timestamp=timestamp,
                    variant=variant,
                )
                result = await ingest_report(
                    session,
                    organization=organization,
                    domain=domain,
                    report=report,
                    job=job if is_final else None,
                    expected_scan_id=scan_id if is_final else None,
                )
                if is_final:
                    job.status = "completed"
                    job.progress = 100
                    job.current_phase = "completed"
                    job.finished_at = utcnow()
                    job.scan_run_id = result.scan_run.id
                    job.error_code = None
                    job.error_message = None
                else:
                    job.progress = 20 + int(60 * (step_index + 1) / len(steps))
                    job.current_phase = "simulating_findings"
                await session.commit()
        return result
    except Exception as exc:
        async with AsyncSessionLocal() as session:
            job = await session.get(ScanJob, job_id)
            if job is not None and job.status not in {"completed", "cancelled", "failed"}:
                await _fail_job(session, job, "simulation_failed", str(exc)[:4000])
        return None


def _build_command(
    job: ScanJob, domain: Domain
) -> tuple[Path, list[str], Path, Path] | None:
    root = resolve_scanner_root()
    main_path = root / settings.scanner_main
    if not main_path.exists():
        return None
    python = resolve_scanner_python(root)
    output_path = settings.storage_path / str(Path(str(job.organization_id)) / "_incoming" / f"{job.scan_id}.json")
    log_path = settings.storage_path / str(Path(str(job.organization_id)) / "_logs" / f"{job.scan_id}.log")
    options = job.options or {}
    modules = [str(item) for item in options.get("modules") or []]
    if not modules:
        modules = [
            "subdomain_enum",
            "dns_resolver",
            "port_scanner",
            "http_probe",
            "tech_fingerprint",
            "ssl_analyzer",
            "cve_correlator",
        ]
    command = [
        python,
        str(main_path),
        "--domain",
        domain.name,
        "--scan-id",
        str(job.scan_id),
        "--output",
        str(output_path),
        "--authorized",
        "--timeout",
        str(options.get("timeout") or settings.scanner_default_timeout),
        "--concurrency",
        str(options.get("concurrency") or settings.scanner_default_concurrency),
        "--max-duration",
        str(options.get("max_duration") or settings.scanner_default_max_duration),
    ]
    command.extend(_module_arguments(modules))
    if options.get("lab_mode"):
        command.append("--lab-mode")
    return root, command, output_path, log_path


async def _fail_job(session: AsyncSession, job: ScanJob, code: str, message: str) -> None:
    from app.services.alerts import scan_failure_alert

    job.status = "failed"
    job.error_code = code
    job.error_message = message[:4000]
    job.finished_at = utcnow()
    job.current_phase = "failed"
    domain = await session.get(Domain, job.domain_id)
    await scan_failure_alert(
        session,
        organization_id=job.organization_id,
        domain_id=job.domain_id,
        job_id=job.id,
        domain_name=domain.name if domain else "unknown domain",
        reason=f"{code}: {message}"[:4000],
    )
    await session.commit()


def terminate_process(pid: int) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return
        return
    try:
        os.kill(pid, 15)
    except OSError:
        return


async def run_scheduler_tick(session: AsyncSession) -> int:
    from app.db.models import ScanSchedule
    from app.schemas.domain import ScanOptions

    now = utcnow()
    schedules = list(
        await session.scalars(
            select(ScanSchedule).where(
                ScanSchedule.enabled.is_(True),
                ScanSchedule.next_run_at.is_not(None),
                ScanSchedule.next_run_at <= now,
            )
        )
    )
    launched = 0
    for schedule in schedules:
        domain = await session.get(Domain, schedule.domain_id)
        schedule.last_run_at = now
        if domain is None or domain.deleted_at is not None or not domain.monitoring_enabled:
            schedule.next_run_at = compute_next_run(schedule.cron, schedule.timezone, now)
            continue
        try:
            options = ScanOptions(**dict(schedule.options or {})).model_dump()
            await enqueue_scan(
                session,
                domain=domain,
                options=options,
                trigger_type="scheduled",
            )
            launched += 1
        except ConflictError:
            pass
        except Exception:
            logger.exception("failed to enqueue scheduled scan for domain %s", schedule.domain_id)
        schedule.next_run_at = compute_next_run(schedule.cron, schedule.timezone, now)
    await session.commit()
    return launched
