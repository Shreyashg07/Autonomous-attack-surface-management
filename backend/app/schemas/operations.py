from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class VulnerabilityUpdate(BaseModel):
    status: Literal["open", "resolved", "risk_accepted", "false_positive"] | None = None
    assignee_user_id: str | None = None
    triage_notes: str | None = None


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    type: Literal["webhook", "slack"] = "webhook"
    config: dict[str, Any] = {}
    event_filters: list[str] = []
    min_severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    enabled: bool = True


class NotificationChannelUpdate(BaseModel):
    name: str | None = None
    config: dict[str, Any] | None = None
    event_filters: list[str] | None = None
    min_severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    enabled: bool | None = None


class AlertAction(BaseModel):
    note: str | None = None
