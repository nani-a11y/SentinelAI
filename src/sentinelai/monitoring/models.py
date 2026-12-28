from __future__ import annotations

import datetime
from enum import Enum
from typing import Any
import uuid

from pydantic import BaseModel, Field


class AuditSeverity(str, Enum):
    """Normalized severity levels for Phase 6 audit events and security alerts."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuditOutcome(str, Enum):
    """Normalized security event outcomes."""

    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    DENIED = "DENIED"
    REDACTED = "REDACTED"
    FLAGGED = "FLAGGED"
    QUARANTINED = "QUARANTINED"
    ERROR = "ERROR"


class AlertStatus(str, Enum):
    """Lifecycle states for security monitoring alerts."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class AuditEvent(BaseModel):
    """Structured, versioned, hash-chained security audit event."""

    schema_version: str = Field(default="1.0", pattern=r"^1\.0$")
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    sequence_number: int = Field(default=1, ge=1)
    timestamp: str = Field(default_factory=utc_now_iso)
    event_type: str = Field(min_length=1, max_length=128)
    severity: AuditSeverity = AuditSeverity.INFO
    outcome: AuditOutcome = AuditOutcome.ALLOWED
    actor_id: str = Field(default="system", max_length=128)
    correlation_id: str = Field(default="", max_length=128)
    target: str = Field(default="", max_length=256)
    policy_decision_id: str = Field(default="", max_length=64)
    threat_category: str = Field(default="", max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(default="GENESIS", max_length=128)
    record_hash: str = Field(default="", max_length=128)


class SecurityAlert(BaseModel):
    """Aggregated, deduplicated security monitoring alert."""

    alert_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    rule_id: str
    title: str
    severity: AuditSeverity
    description: str
    actor_id: str = "system"
    status: AlertStatus = AlertStatus.OPEN
    related_event_ids: list[str] = Field(default_factory=list)
    first_observed_at: str = Field(default_factory=utc_now_iso)
    last_observed_at: str = Field(default_factory=utc_now_iso)
    occurrence_count: int = Field(default=1, ge=1)
    acknowledged_by: str | None = None
    acknowledged_at: str | None = None
    resolved_by: str | None = None
    resolved_at: str | None = None
    resolution_note: str | None = None


class AuditVerificationResult(BaseModel):
    """Result of verifying hash-chain integrity over stored audit records."""

    valid: bool
    checked_records: int
    broken_sequence: int | None = None
    reason: str


class MonitoringSummary(BaseModel):
    """Aggregate security monitoring and audit storage health summary."""

    total_events: int
    events_by_severity: dict[str, int]
    events_by_outcome: dict[str, int]
    open_alerts: int
    acknowledged_alerts: int
    resolved_alerts: int
    integrity_valid: bool
    storage_mode: str
    storage_degraded: bool
