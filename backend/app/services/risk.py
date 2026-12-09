from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.base import utcnow
from app.db.models import Asset, Organization, Vulnerability

SEVERITY_BASE = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.0,
    "unknown": 4.0,
}
EXPOSURE_MULTIPLIER = {"internet": 1.0, "unknown": 0.90, "internal": 0.75}
CRITICALITY_MULTIPLIER = {
    "critical": 1.30,
    "high": 1.15,
    "medium": 1.00,
    "low": 0.85,
    "info": 0.70,
}
MATCH_MULTIPLIER = {"confirmed": 1.0, "potential": 0.85, "inferred": 0.65}
CONFIDENCE_MULTIPLIER = {"high": 1.0, "medium": 0.92, "low": 0.85}
PRIORITY_THRESHOLDS = (
    (85.0, "P0"),
    (70.0, "P1"),
    (50.0, "P2"),
    (25.0, "P3"),
)
RISK_MODEL_VERSION = "1.0"


@dataclass
class RiskResult:
    score: float
    priority: str
    factors: dict[str, Any]


def priority_for_score(score: float) -> str:
    for threshold, priority in PRIORITY_THRESHOLDS:
        if score >= threshold:
            return priority
    return "P4"


def calculate_risk(
    *,
    cvss_score: float | None,
    severity: str,
    kev_status: bool,
    match_status: str,
    confidence: str,
    evidence: str,
    exposure: str,
    criticality: str,
    is_new: bool,
    organization: Organization | None = None,
) -> RiskResult:
    config = organization.risk_config if organization and organization.risk_config else {}
    kev_bonus = float(config.get("kev_bonus", settings.risk_kev_bonus))
    new_bonus = float(config.get("new_bonus", settings.risk_new_bonus))
    kev_floor = float(config.get("kev_floor", settings.risk_kev_floor))

    severity_key = (severity or "unknown").lower()
    base = float(cvss_score) if cvss_score is not None else SEVERITY_BASE.get(severity_key, 4.0)
    exposure_key = exposure if exposure in EXPOSURE_MULTIPLIER else "unknown"
    criticality_key = criticality if criticality in CRITICALITY_MULTIPLIER else "medium"
    match_key = match_status if match_status in MATCH_MULTIPLIER else "inferred"
    confidence_key = confidence if confidence in CONFIDENCE_MULTIPLIER else "low"
    if not (evidence or "").strip():
        confidence_key = "low"

    exposure_multiplier = EXPOSURE_MULTIPLIER[exposure_key]
    criticality_multiplier = CRITICALITY_MULTIPLIER[criticality_key]
    match_multiplier = MATCH_MULTIPLIER[match_key]
    confidence_multiplier = CONFIDENCE_MULTIPLIER[confidence_key]

    weighted = base * exposure_multiplier * criticality_multiplier * match_multiplier * confidence_multiplier
    raw = weighted + (kev_bonus if kev_status else 0.0) + (new_bonus if is_new else 0.0)
    score = round(min(10.0, max(0.0, raw)) * 10.0, 1)
    floor_applied = False
    if kev_status and match_key in {"confirmed", "potential"} and score < kev_floor:
        score = kev_floor
        floor_applied = True
    priority = priority_for_score(score)

    factors = {
        "model_version": RISK_MODEL_VERSION,
        "inputs": {
            "cvss_score": cvss_score,
            "severity": severity_key,
            "kev_status": bool(kev_status),
            "match_status": match_key,
            "confidence": confidence_key,
            "evidence_present": bool((evidence or "").strip()),
            "exposure": exposure_key,
            "asset_criticality": criticality_key,
            "newly_discovered": bool(is_new),
        },
        "components": {
            "base": round(base, 3),
            "exposure_multiplier": exposure_multiplier,
            "criticality_multiplier": criticality_multiplier,
            "match_multiplier": match_multiplier,
            "confidence_multiplier": confidence_multiplier,
            "weighted": round(weighted, 3),
            "kev_bonus": kev_bonus if kev_status else 0.0,
            "new_bonus": new_bonus if is_new else 0.0,
            "kev_floor_applied": floor_applied,
        },
        "score": score,
        "priority": priority,
    }
    return RiskResult(score=score, priority=priority, factors=factors)


def apply_risk(
    vulnerability: Vulnerability,
    *,
    asset: Asset,
    is_new: bool,
    organization: Organization | None,
) -> RiskResult:
    result = calculate_risk(
        cvss_score=vulnerability.cvss_score,
        severity=vulnerability.severity,
        kev_status=vulnerability.kev_status,
        match_status=vulnerability.match_status,
        confidence=vulnerability.confidence,
        evidence=vulnerability.evidence,
        exposure=asset.exposure,
        criticality=asset.criticality,
        is_new=is_new,
        organization=organization,
    )
    vulnerability.risk_score = result.score
    vulnerability.risk_priority = result.priority
    vulnerability.risk_factors = result.factors
    vulnerability.risk_model_version = RISK_MODEL_VERSION
    vulnerability.risk_computed_at = utcnow()
    return result


async def recalculate_asset_vulnerability_risks(session: AsyncSession, asset: Asset) -> None:
    organization = await session.get(Organization, asset.organization_id)
    for vulnerability in await session.scalars(
        select(Vulnerability).where(
            Vulnerability.asset_id == asset.id,
            Vulnerability.status.in_(["open", "risk_accepted", "false_positive"]),
        )
    ):
        apply_risk(
            vulnerability,
            asset=asset,
            is_new=False,
            organization=organization,
        )
    await recalculate_asset_risk(session, asset)


async def recalculate_asset_risk(session: AsyncSession, asset: Asset) -> None:
    scores = list(
        await session.scalars(
            select(Vulnerability.risk_score).where(
                Vulnerability.asset_id == asset.id,
                Vulnerability.status == "open",
            )
        )
    )
    if scores:
        asset.current_risk_score = max(float(score or 0.0) for score in scores)
        asset.current_risk_priority = priority_for_score(asset.current_risk_score)
    else:
        asset.current_risk_score = 0.0
        asset.current_risk_priority = "P4"
    asset.updated_at = utcnow()
