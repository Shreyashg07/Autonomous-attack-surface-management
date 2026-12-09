from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import (
    Base,
    JSONType,
    TimestampMixin,
    UTCDateTime,
    UUIDPrimaryKeyMixin,
    utcnow,
)


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    risk_config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    settings: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    users: Mapped[list[User]] = relationship(back_populates="organization")


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("organization_id", "email", name="uq_users_org_email"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    role: Mapped[str] = mapped_column(String(30), default="viewer", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime())

    organization: Mapped[Organization] = relationship(back_populates="users")


class RefreshToken(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "refresh_tokens"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class ApiKey(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "api_keys"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    scopes: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class AuditLog(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "audit_logs"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    actor_api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("api_keys.id")
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(60), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(80))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class Domain(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "domains"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_domains_org_name"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(253), default="", nullable=False)
    criticality: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    monitoring_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    authorization_reference: Mapped[str | None] = mapped_column(String(500))
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    last_scan_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ScanSchedule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "scan_schedules"

    domain_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    cron: Mapped[str] = mapped_column(String(100), nullable=False)
    timezone: Mapped[str] = mapped_column(String(60), default="UTC", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    next_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ScanJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        Index("ix_scan_jobs_domain_status", "domain_id", "status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), unique=True, nullable=False)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    trigger_type: Mapped[str] = mapped_column(String(30), default="manual", nullable=False)
    options: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="queued", nullable=False, index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_phase: Mapped[str | None] = mapped_column(String(60))
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pid: Mapped[int | None] = mapped_column(Integer)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    output_path: Mapped[str | None] = mapped_column(String(1000))
    log_path: Mapped[str | None] = mapped_column(String(1000))
    error_code: Mapped[str | None] = mapped_column(String(80))
    error_message: Mapped[str | None] = mapped_column(Text)
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class ScanRun(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_runs"
    __table_args__ = (
        Index("ix_scan_runs_domain_time", "domain_id", "scan_timestamp"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), unique=True, nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_jobs.id"), unique=True
    )
    schema_version: Mapped[str] = mapped_column(String(20), nullable=False)
    scanner_name: Mapped[str] = mapped_column(String(200), nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(80), nullable=False)
    scan_timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    aborted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    environment: Mapped[str] = mapped_column(String(20), default="production", nullable=False)
    summary: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    configuration: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    artifact_key: Mapped[str | None] = mapped_column(String(500))
    report_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id")
    )
    diff_status: Mapped[str] = mapped_column(String(30), default="pending", nullable=False)
    risk_status: Mapped[str] = mapped_column(String(30), default="pending", nullable=False)
    validation_status: Mapped[str] = mapped_column(String(20), default="valid", nullable=False)
    validation_errors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONType, default=list, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)

    phases: Mapped[list[ScanPhase]] = relationship(
        back_populates="scan_run", cascade="all, delete-orphan"
    )
    asset_snapshots: Mapped[list[ScanAsset]] = relationship(
        back_populates="scan_run", cascade="all, delete-orphan"
    )


class ScanPhase(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_phases"
    __table_args__ = (UniqueConstraint("scan_run_id", "phase", name="uq_scan_phase"),)

    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False
    )
    phase: Mapped[str] = mapped_column(String(60), nullable=False)
    phase_order: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    duration_seconds: Mapped[float | None] = mapped_column(Float)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    warnings: Mapped[list[Any]] = mapped_column(JSONType, default=list, nullable=False)
    errors: Mapped[list[Any]] = mapped_column(JSONType, default=list, nullable=False)
    findings: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    phase_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONType, default=dict, nullable=False
    )

    scan_run: Mapped[ScanRun] = relationship(back_populates="phases")


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "hostname", name="uq_assets_org_hostname"),
        UniqueConstraint("organization_id", "external_asset_id", name="uq_assets_org_external"),
        Index("ix_assets_org_status", "organization_id", "status"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    external_asset_id: Mapped[str] = mapped_column(String(32), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)
    criticality: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    criticality_source: Mapped[str] = mapped_column(String(20), default="domain", nullable=False)
    exposure: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    current_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    first_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    missing_since: Mapped[datetime | None] = mapped_column(UTCDateTime())
    latest_scan_asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    current_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    current_risk_priority: Mapped[str] = mapped_column(String(4), default="P4", nullable=False)


class AssetDomain(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "asset_domains"
    __table_args__ = (UniqueConstraint("asset_id", "domain_id", name="uq_asset_domain"),)

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)
    first_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())


class IpAddress(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "ip_addresses"
    __table_args__ = (UniqueConstraint("organization_id", "address", name="uq_ips_org_address"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    address: Mapped[str] = mapped_column(String(45), nullable=False)
    is_public: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class AssetIpBinding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "asset_ip_bindings"
    __table_args__ = (UniqueConstraint("asset_id", "ip_id", name="uq_asset_ip"),)

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    ip_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=False
    )
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class DnsRecord(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "dns_records"
    __table_args__ = (
        UniqueConstraint("asset_id", "record_type", "value", name="uq_asset_dns_record"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    record_type: Mapped[str] = mapped_column(String(10), nullable=False)
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))


class Service(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "services"
    __table_args__ = (
        UniqueConstraint("asset_id", "port", "protocol", name="uq_asset_service_port"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    ip_address: Mapped[str | None] = mapped_column(String(45))
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), default="tcp", nullable=False)
    state: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    service: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(100))
    extra_info: Mapped[str | None] = mapped_column(String(500))
    cpe: Mapped[str | None] = mapped_column(String(500))
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))


class HttpEndpoint(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "http_endpoints"
    __table_args__ = (
        UniqueConstraint("asset_id", "scheme", "port", "url", name="uq_asset_http_endpoint"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    scheme: Mapped[str] = mapped_column(String(10), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    url: Mapped[str] = mapped_column(String(2000), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    final_url: Mapped[str | None] = mapped_column(String(2000))
    page_title: Mapped[str | None] = mapped_column(Text)
    server_header: Mapped[str | None] = mapped_column(Text)
    content_type: Mapped[str | None] = mapped_column(Text)
    headers: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    redirect_chain: Mapped[list[Any]] = mapped_column(JSONType, default=list, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    redirect_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))


class Technology(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "technologies"
    __table_args__ = (
        UniqueConstraint("asset_id", "name", "version", name="uq_asset_technology"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str | None] = mapped_column(String(100))
    cpe: Mapped[str | None] = mapped_column(String(500))
    detection_method: Mapped[str | None] = mapped_column(String(100))
    evidence: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[str] = mapped_column(String(20), default="low", nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))


class Certificate(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "certificates"
    __table_args__ = (
        UniqueConstraint("organization_id", "fingerprint_sha256", name="uq_cert_org_fingerprint"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    serial_number: Mapped[str | None] = mapped_column(String(200))
    subject: Mapped[str | None] = mapped_column(String(500))
    issuer: Mapped[str | None] = mapped_column(String(500))
    valid_from: Mapped[str | None] = mapped_column(String(100))
    valid_to: Mapped[str | None] = mapped_column(String(100))
    subject_alt_names: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class TlsEndpoint(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "tls_endpoints"
    __table_args__ = (UniqueConstraint("asset_id", "port", name="uq_asset_tls_port"),)

    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    certificate_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    tls_version: Mapped[str | None] = mapped_column(String(50))
    cipher: Mapped[str | None] = mapped_column(String(200))
    is_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    hostname_matches: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expired: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    not_yet_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expiring_soon: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    chain_valid: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verification_error: Mapped[str | None] = mapped_column(Text)
    legacy_protocols: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))


class Vulnerability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("asset_id", "cve_id", name="uq_asset_cve"),
        Index("ix_vulns_org_status_score", "organization_id", "status", "risk_score"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    cve_id: Mapped[str] = mapped_column(String(30), nullable=False)
    affected_product: Mapped[str | None] = mapped_column(String(300))
    detected_version: Mapped[str | None] = mapped_column(String(100))
    affected_version_range: Mapped[str | None] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(20), default="unknown", nullable=False)
    kev_status: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(100))
    match_status: Mapped[str] = mapped_column(String(20), default="potential", nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), default="low", nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="", nullable=False)
    references: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="open", nullable=False)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    resolved_scan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    resolved_reason: Mapped[str | None] = mapped_column(String(80))
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_priority: Mapped[str] = mapped_column(String(4), default="P4", nullable=False)
    risk_factors: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    risk_model_version: Mapped[str] = mapped_column(String(20), default="1.0", nullable=False)
    risk_computed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    assignee_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id")
    )
    triage_notes: Mapped[str | None] = mapped_column(Text)


class VulnerabilityObservation(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "vulnerability_observations"
    __table_args__ = (
        UniqueConstraint("scan_run_id", "vulnerability_id", name="uq_scan_vulnerability"),
    )

    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    event: Mapped[str] = mapped_column(String(40), nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_priority: Mapped[str] = mapped_column(String(4), default="P4", nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class ScanDiff(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_diffs"

    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False
    )
    previous_scan_run_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id")
    )
    algorithm_version: Mapped[str] = mapped_column(String(20), default="1.0", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="complete", nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class ScanAsset(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "scan_assets"
    __table_args__ = (
        UniqueConstraint("scan_run_id", "external_asset_id", name="uq_scan_asset"),
        Index("ix_scan_assets_scan_run", "scan_run_id"),
        Index("ix_scan_assets_asset", "asset_id"),
    )

    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    external_asset_id: Mapped[str] = mapped_column(String(32), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    canonical_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    presence: Mapped[str] = mapped_column(String(20), default="present", nullable=False)
    is_new: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_modified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)

    scan_run: Mapped[ScanRun] = relationship(back_populates="asset_snapshots")


class DiffEntry(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "diff_entries"
    __table_args__ = (
        Index("ix_diff_entries_diff", "diff_id"),
        Index("ix_diff_entries_asset", "asset_id"),
    )

    diff_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_diffs.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("assets.id"))
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_key: Mapped[str] = mapped_column(String(500), nullable=False)
    change_type: Mapped[str] = mapped_column(String(40), nullable=False)
    before: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSONType)
    after: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSONType)
    field_changes: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class Alert(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_org_status", "organization_id", "status"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    domain_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("domains.id"))
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("scan_runs.id"))
    diff_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("scan_diffs.id"))
    type: Mapped[str] = mapped_column(String(60), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(40))
    entity_id: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(20), default="open", nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id"))
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class NotificationChannel(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "notification_channels"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    type: Mapped[str] = mapped_column(String(30), default="webhook", nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    event_filters: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    min_severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class NotificationDelivery(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "notification_deliveries"

    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False
    )
    channel_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    next_retry_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)


class OutboxEvent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "outbox_events"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    available_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    processed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
