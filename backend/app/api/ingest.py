from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_scope
from app.api.serializers import scan_run_out
from app.core.config import settings
from app.core.errors import IngestionError, NotFoundError, PayloadTooLargeError
from app.db.models import ApiKey, Domain, Organization
from app.db.session import get_session
from app.services.audit import record_audit
from app.services.ingestion import ingest_report
from app.services.report_validation import validate_report

router = APIRouter(prefix="/ingest", tags=["ingestion"])


@router.post("/scans", status_code=201)
async def ingest_scan(
    request: Request,
    session: AsyncSession = Depends(get_session),
    api_key: ApiKey = Depends(require_scope("scan:ingest")),
):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > settings.max_report_bytes:
                raise PayloadTooLargeError(
                    f"report exceeds the {settings.max_report_bytes} byte limit"
                )
        except ValueError:
            raise IngestionError("invalid Content-Length header") from None
    raw = await request.body()
    if len(raw) > settings.max_report_bytes:
        raise PayloadTooLargeError(f"report exceeds the {settings.max_report_bytes} byte limit")
    if not raw:
        raise IngestionError("request body is empty")
    try:
        report = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngestionError(f"request body is not valid UTF-8 JSON: {exc}") from exc

    validated = validate_report(report)
    domain = await session.scalar(
        select(Domain).where(
            Domain.organization_id == api_key.organization_id,
            Domain.name == validated.target_domain,
            Domain.deleted_at.is_(None),
        )
    )
    if domain is None:
        raise NotFoundError(
            f"domain {validated.target_domain!r} is not registered in this organization"
        )
    organization = await session.get(Organization, api_key.organization_id)
    if organization is None:  # pragma: no cover - defensive
        raise NotFoundError("organization not found")
    result = await ingest_report(
        session,
        organization=organization,
        domain=domain,
        report=report,
        raw_bytes=raw,
        expected_scan_id=validated.scan_id,
    )
    if result.scan_run.organization_id != api_key.organization_id:  # pragma: no cover
        raise IngestionError("scan was ingested under an unexpected organization")
    if not result.duplicate:
        await record_audit(
            session,
            organization_id=api_key.organization_id,
            api_key=api_key,
            action="scan.ingested",
            entity_type="scan_run",
            entity_id=result.scan_run.id,
            after={"scan_id": str(result.scan_run.scan_id), "domain": domain.name},
            request=request,
        )
    await session.commit()
    return {
        "scan_run": scan_run_out(result.scan_run, include_summary=True),
        "diff_id": str(result.diff.id) if result.diff else None,
        "duplicate": result.duplicate,
        "counts": result.counts,
    }
