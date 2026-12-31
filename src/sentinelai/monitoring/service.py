from __future__ import annotations

import logging
import re
from collections.abc import Callable
from typing import Any

from sentinelai.monitoring.alerts import SecurityAlertManager
from sentinelai.monitoring.models import (
    AlertStatus,
    AuditEvent,
    AuditOutcome,
    AuditSeverity,
    AuditVerificationResult,
    MonitoringSummary,
    SecurityAlert,
)
from sentinelai.monitoring.storage import DurableAuditLog
from sentinelai.security.events import SecurityEvent, _sanitize_event_value

logger = logging.getLogger("sentinelai.monitoring.service")

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_log_string(val: str, max_len: int = 256) -> str:
    """Strip CR/LF and ASCII control characters to prevent log injection."""
    if not val:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(val)).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def _sanitize_recursive(value: Any) -> Any:
    scrubbed = _sanitize_event_value(value)
    if isinstance(scrubbed, str):
        return sanitize_log_string(scrubbed, max_len=512)
    if isinstance(scrubbed, dict):
        return {sanitize_log_string(str(k), max_len=64): _sanitize_recursive(v) for k, v in scrubbed.items()}
    if isinstance(scrubbed, list):
        return [_sanitize_recursive(item) for item in scrubbed]
    return scrubbed


def _map_outcome(action: str) -> AuditOutcome:
    act = (action or "").upper()
    if act in AuditOutcome.__members__:
        return AuditOutcome[act]
    return AuditOutcome.FLAGGED


def _map_severity(severity: str) -> AuditSeverity:
    sev = (severity or "").upper()
    if sev in AuditSeverity.__members__:
        return AuditSeverity[sev]
    return AuditSeverity.INFO


class SecurityMonitoringService:
    """Coordinates durable hash-chained audit logging and deterministic security alerting."""

    def __init__(
        self,
        audit_log: DurableAuditLog | None = None,
        alert_manager: SecurityAlertManager | None = None,
    ) -> None:
        self.audit_log = audit_log or DurableAuditLog()
        self.alert_manager = alert_manager or SecurityAlertManager()
        self._on_event_persist: Callable[[AuditEvent], None] | None = None
        self._on_alert_persist: Callable[[SecurityAlert], None] | None = None

    def set_persistence_hooks(
        self,
        *,
        on_event: Callable[[AuditEvent], None] | None = None,
        on_alert: Callable[[SecurityAlert], None] | None = None,
    ) -> None:
        self._on_event_persist = on_event
        self._on_alert_persist = on_alert

    def hydrate_from_persistence(
        self,
        *,
        events: list[AuditEvent] | None = None,
        alerts: list[SecurityAlert] | None = None,
    ) -> None:
        if events is not None:
            self.audit_log.hydrate_events(events)
        if alerts is not None:
            self.alert_manager.hydrate_alerts(alerts)

    def record_event(
        self,
        *,
        event_type: str,
        severity: AuditSeverity = AuditSeverity.INFO,
        outcome: AuditOutcome = AuditOutcome.ALLOWED,
        actor_id: str = "system",
        correlation_id: str = "",
        target: str = "",
        policy_decision_id: str = "",
        threat_category: str = "",
        metadata: dict[str, Any] | None = None,
        event_id: str | None = None,
        timestamp: str | None = None,
    ) -> AuditEvent | None:
        """Sanitize, chain, persist, and evaluate a structured AuditEvent."""
        kwargs: dict[str, Any] = {
            "event_type": sanitize_log_string(event_type, max_len=128) or "unknown_event",
            "severity": severity,
            "outcome": outcome,
            "actor_id": sanitize_log_string(actor_id, max_len=128) or "system",
            "correlation_id": sanitize_log_string(correlation_id, max_len=128),
            "target": sanitize_log_string(target, max_len=256),
            "policy_decision_id": sanitize_log_string(policy_decision_id, max_len=64),
            "threat_category": sanitize_log_string(threat_category, max_len=64),
            "metadata": _sanitize_recursive(metadata or {}),
        }
        if event_id:
            kwargs["event_id"] = sanitize_log_string(event_id, max_len=64)
        if timestamp:
            kwargs["timestamp"] = sanitize_log_string(timestamp, max_len=64)

        ev = AuditEvent(**kwargs)
        stored = self.audit_log.append(ev)
        if stored is not None:
            if self._on_event_persist is not None:
                self._on_event_persist(stored)
            triggered = self.alert_manager.evaluate_event(stored)
            if self._on_alert_persist is not None:
                for al in triggered:
                    self._on_alert_persist(al)
        return stored

    def ingest_security_event(self, event: SecurityEvent) -> AuditEvent | None:
        """Bridge existing SecurityEvent emissions into Phase 6 audit + alerting."""
        details = event.details if isinstance(event.details, dict) else {}
        actor = str(
            details.get("principal_id")
            or details.get("agent_id")
            or details.get("actor_id")
            or "system"
        )
        target = str(
            details.get("upstream_tool")
            or details.get("tool_name")
            or details.get("resource_name")
            or details.get("resource_uri")
            or details.get("item_id")
            or ""
        )
        policy_id = str(details.get("policy_id") or "")
        return self.record_event(
            event_id=event.event_id,
            timestamp=event.timestamp,
            event_type=event.event_type,
            severity=_map_severity(event.severity),
            outcome=_map_outcome(event.action),
            actor_id=actor,
            target=target,
            policy_decision_id=policy_id,
            threat_category=event.category,
            metadata=details,
        )

    def query_events(
        self,
        *,
        severity: AuditSeverity | None = None,
        event_type: str | None = None,
        actor_id: str | None = None,
        outcome: AuditOutcome | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[AuditEvent]]:
        return self.audit_log.query_events(
            severity=severity,
            event_type=event_type,
            actor_id=actor_id,
            outcome=outcome,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset,
        )

    def get_event(self, event_id: str) -> AuditEvent | None:
        return self.audit_log.get_event(event_id)

    def verify_integrity(self) -> AuditVerificationResult:
        return self.audit_log.verify_integrity()

    def list_alerts(
        self,
        *,
        status: AlertStatus | None = None,
        severity: AuditSeverity | None = None,
        limit: int = 50,
    ) -> list[SecurityAlert]:
        return self.alert_manager.list_alerts(status=status, severity=severity, limit=limit)

    def acknowledge_alert(self, alert_id: str, *, actor_id: str) -> SecurityAlert | None:
        al = self.alert_manager.acknowledge_alert(
            alert_id, actor_id=sanitize_log_string(actor_id, max_len=128)
        )
        if al is not None and self._on_alert_persist is not None:
            self._on_alert_persist(al)
        return al

    def resolve_alert(
        self, alert_id: str, *, actor_id: str, note: str = ""
    ) -> SecurityAlert | None:
        al = self.alert_manager.resolve_alert(
            alert_id,
            actor_id=sanitize_log_string(actor_id, max_len=128),
            note=sanitize_log_string(note, max_len=256),
        )
        if al is not None and self._on_alert_persist is not None:
            self._on_alert_persist(al)
        return al

    def get_summary(self) -> MonitoringSummary:
        total, all_events = self.audit_log.query_events(limit=100, offset=0)
        sev_counts = {s.value: 0 for s in AuditSeverity}
        out_counts = {o.value: 0 for o in AuditOutcome}
        for ev in all_events:
            sev_counts[ev.severity.value] = sev_counts.get(ev.severity.value, 0) + 1
            out_counts[ev.outcome.value] = out_counts.get(ev.outcome.value, 0) + 1

        alert_counts = self.alert_manager.counts_by_status()
        integrity = self.audit_log.verify_integrity()
        return MonitoringSummary(
            total_events=total,
            events_by_severity=sev_counts,
            events_by_outcome=out_counts,
            open_alerts=alert_counts.get(AlertStatus.OPEN.value, 0),
            acknowledged_alerts=alert_counts.get(AlertStatus.ACKNOWLEDGED.value, 0),
            resolved_alerts=alert_counts.get(AlertStatus.RESOLVED.value, 0),
            integrity_valid=integrity.valid,
            storage_mode=self.audit_log.storage_mode,
            storage_degraded=self.audit_log.storage_degraded,
        )

    def clear(self) -> None:
        self.audit_log.clear()
        self.alert_manager.clear()


_monitoring_service_instance: SecurityMonitoringService | None = None


def get_monitoring_service() -> SecurityMonitoringService:
    """Singleton accessor for SecurityMonitoringService."""
    global _monitoring_service_instance
    if _monitoring_service_instance is None:
        _monitoring_service_instance = SecurityMonitoringService()
    return _monitoring_service_instance
