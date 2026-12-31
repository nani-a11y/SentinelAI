from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from sentinelai.database import Base

_JSONVariant = JSON().with_variant(JSONB(), "postgresql")


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class AuditEventRecord(Base):
    """Durable, hash-chained security audit event record."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    sequence_number: Mapped[int] = mapped_column(Integer, unique=True, nullable=False, index=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    # Exact canonical ISO-8601 string preserved for SHA-256 hash-chain verification
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False, default="system", index=True)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    target: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    policy_decision_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    threat_category: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    metadata_json: Mapped[dict[str, Any]] = mapped_column(_JSONVariant, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False)


class SecurityAlertRecord(Base):
    """Durable aggregated security monitoring alert record."""

    __tablename__ = "security_alerts"
    __table_args__ = (
        Index("ix_security_alerts_dedup", "rule_id", "actor_id", "status"),
    )

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False, default="system", index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    related_event_ids: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    first_observed_at: Mapped[str] = mapped_column(String(64), nullable=False)
    last_observed_at: Mapped[str] = mapped_column(String(64), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    acknowledged_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    acknowledged_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolved_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(String(256), nullable=True)


class PolicySetRecord(Base):
    """Versioned policy configuration persisted in database."""

    __tablename__ = "policy_sets"
    __table_args__ = (
        UniqueConstraint("policy_set_id", "version", name="uq_policy_set_id_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    policy_set_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    description: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    default_protected_outcome: Mapped[str] = mapped_column(String(64), nullable=False, default="DENY")
    rules_json: Mapped[list[dict[str, Any]]] = mapped_column(_JSONVariant, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class PolicyDecisionRecord(Base):
    """Durable sanitized policy evaluation decision record."""

    __tablename__ = "policy_decisions"

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    outcome: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    explanation: Mapped[str] = mapped_column(String(512), nullable=False)
    evaluated_principal_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    evaluated_principal_type: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_action: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    relevant_threat_rules: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    matched_policy_ids: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    evidence_refs: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class RegisteredAgentRecord(Base):
    """Durable external agent identity metadata (stores HMAC-SHA256 digest only, never raw tokens)."""

    __tablename__ = "registered_agents"

    agent_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    framework: Mapped[str] = mapped_column(String(64), nullable=False, default="generic_mcp")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active", index=True)
    secret_digest: Mapped[str] = mapped_column(String(128), nullable=False)
    scoped_permissions: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)
    rotated_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False, index=True)


class AuthSessionRecord(Base):
    """Durable owner session & revocation state (stores opaque session IDs only, never raw tokens)."""

    __tablename__ = "auth_sessions"

    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    principal_type: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scoped_permissions: Mapped[list[str]] = mapped_column(_JSONVariant, nullable=False, default=list)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    revoked_at: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    created_at: Mapped[float] = mapped_column(Float, nullable=False)
