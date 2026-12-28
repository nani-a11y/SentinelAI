from __future__ import annotations

import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from sentinelai.api.routes.security import get_verified_principal
from sentinelai.monitoring.models import AlertStatus, AuditOutcome, AuditSeverity
from sentinelai.monitoring.service import SecurityMonitoringService, get_monitoring_service
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    PrincipalType,
    VerifiedPrincipal,
)

router = APIRouter(prefix="/v1/monitoring", tags=["Security Monitoring & Audit"])


def _require_owner_admin(principal: VerifiedPrincipal) -> VerifiedPrincipal:
    if not principal.is_authenticated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    if principal.principal_type != PrincipalType.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return principal


def _validate_iso_timestamp(ts: str | None, field_name: str) -> str | None:
    if ts is None:
        return None
    cleaned = ts.strip()
    if not cleaned:
        return None
    try:
        datetime.datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid ISO-8601 timestamp for '{field_name}'.",
        ) from exc
    return cleaned


class ResolveAlertRequest(BaseModel):
    resolution_note: str = Field(default="Resolved by security administrator.", max_length=256)


@router.get("/events")
async def list_audit_events(
    severity: AuditSeverity | None = None,
    event_type: str | None = Query(default=None, max_length=128),
    actor_id: str | None = Query(default=None, max_length=128),
    outcome: AuditOutcome | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Retrieve paginated, filtered security audit events (Owner-only)."""
    _require_owner_admin(principal)
    valid_start = _validate_iso_timestamp(start_time, "start_time")
    valid_end = _validate_iso_timestamp(end_time, "end_time")
    total, events = service.query_events(
        severity=severity,
        event_type=event_type,
        actor_id=actor_id,
        outcome=outcome,
        start_time=valid_start,
        end_time=valid_end,
        limit=limit,
        offset=offset,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "events": [e.model_dump() for e in events],
    }


@router.get("/events/{event_id}")
async def get_audit_event(
    event_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Retrieve a single audit event by ID (Owner-only)."""
    _require_owner_admin(principal)
    ev = service.get_event(event_id)
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit event not found.")
    return ev.model_dump()


@router.get("/integrity")
async def verify_audit_integrity(
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Verify hash-chain integrity across stored audit records (Owner-only)."""
    _require_owner_admin(principal)
    return service.verify_integrity().model_dump()


@router.get("/alerts")
async def list_security_alerts(
    alert_status: AlertStatus | None = Query(default=None, alias="status"),
    severity: AuditSeverity | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """List security monitoring alerts (Owner-only)."""
    _require_owner_admin(principal)
    alerts = service.list_alerts(status=alert_status, severity=severity, limit=limit)
    return {"count": len(alerts), "alerts": [a.model_dump() for a in alerts]}


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_security_alert(
    alert_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Acknowledge an open security alert (Owner-only)."""
    _require_owner_admin(principal)
    al = service.acknowledge_alert(alert_id, actor_id=principal.principal_id)
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return al.model_dump()


@router.post("/alerts/{alert_id}/resolve")
async def resolve_security_alert(
    alert_id: str,
    req: ResolveAlertRequest | None = None,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Resolve a security alert (Owner-only)."""
    _require_owner_admin(principal)
    note = req.resolution_note if req is not None else "Resolved by security administrator."
    al = service.resolve_alert(alert_id, actor_id=principal.principal_id, note=note)
    if al is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return al.model_dump()


@router.get("/summary")
async def get_monitoring_summary(
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: SecurityMonitoringService = Depends(get_monitoring_service),
) -> dict[str, Any]:
    """Retrieve security monitoring summary and audit storage status (Owner-only)."""
    _require_owner_admin(principal)
    return service.get_summary().model_dump()
