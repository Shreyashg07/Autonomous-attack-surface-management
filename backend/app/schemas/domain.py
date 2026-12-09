from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class DomainCreate(BaseModel):
    name: str = Field(min_length=3, max_length=253)
    display_name: str = ""
    criticality: Literal["critical", "high", "medium", "low", "info"] = "medium"
    monitoring_enabled: bool = True
    authorization_reference: str | None = None
    tags: list[str] = []

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        from app.services.normalization import normalize_domain

        return normalize_domain(value)


class DomainUpdate(BaseModel):
    display_name: str | None = None
    criticality: Literal["critical", "high", "medium", "low", "info"] | None = None
    monitoring_enabled: bool | None = None
    authorization_reference: str | None = None
    tags: list[str] | None = None


class DomainOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    display_name: str
    criticality: str
    monitoring_enabled: bool
    authorization_reference: str | None
    tags: list[str]
    last_scan_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ScanOptions(BaseModel):
    timeout: float = Field(default=10.0, gt=0, le=120)
    concurrency: int = Field(default=10, ge=1, le=100)
    max_duration: float = Field(default=900.0, gt=0, le=7200)
    modules: list[str] = [
        "subdomain_enum",
        "dns_resolver",
        "port_scanner",
        "http_probe",
        "tech_fingerprint",
        "ssl_analyzer",
        "cve_correlator",
    ]
    lab_mode: bool = False
    simulate: bool = False
    reason: str | None = None

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, value: list[str]) -> list[str]:
        allowed = {
            "subdomain_enum",
            "dns_resolver",
            "port_scanner",
            "http_probe",
            "tech_fingerprint",
            "ssl_analyzer",
            "cve_correlator",
        }
        unknown = set(value) - allowed
        if unknown:
            raise ValueError(f"unknown modules: {', '.join(sorted(unknown))}")
        if not value:
            raise ValueError("at least one module is required")
        return value


class ScheduleIn(BaseModel):
    cron: str = Field(min_length=5, max_length=100)
    timezone: str = "UTC"
    enabled: bool = True
    options: dict[str, Any] = {}


class AssetUpdate(BaseModel):
    criticality: Literal["critical", "high", "medium", "low", "info"] | None = None
    tags: list[str] | None = None
