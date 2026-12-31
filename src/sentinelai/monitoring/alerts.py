from __future__ import annotations

from collections import deque
import threading
import time

from sentinelai.monitoring.models import (
    AlertStatus,
    AuditEvent,
    AuditOutcome,
    AuditSeverity,
    SecurityAlert,
    utc_now_iso,
)


class SecurityAlertManager:
    """Deterministic security alert engine with thresholds, deduplication, and cooldowns."""

    def __init__(
        self,
        *,
        window_seconds: int = 300,
        repeat_threshold: int = 3,
        cooldown_seconds: int = 300,
        max_alerts: int = 500,
    ) -> None:
        self.window_seconds = window_seconds
        self.repeat_threshold = repeat_threshold
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._alerts: deque[SecurityAlert] = deque(maxlen=max_alerts)
        self._by_id: dict[str, SecurityAlert] = {}
        self._windows: dict[tuple[str, str], deque[tuple[float, str]]] = {}
        self._resolved_cooldowns: dict[tuple[str, str], float] = {}

    def _upsert_alert(
        self,
        *,
        rule_id: str,
        title: str,
        severity: AuditSeverity,
        description: str,
        actor_id: str,
        event_ids: list[str],
        now_mono: float,
    ) -> SecurityAlert | None:
        key = (rule_id, actor_id)
        # Check cooldown after recent resolution
        resolved_at_mono = self._resolved_cooldowns.get(key)
        if resolved_at_mono is not None and (now_mono - resolved_at_mono) < self.cooldown_seconds:
            return None

        # Deduplicate into active OPEN / ACKNOWLEDGED alert
        for alert in reversed(self._alerts):
            if (
                alert.rule_id == rule_id
                and alert.actor_id == actor_id
                and alert.status in {AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED}
            ):
                alert.occurrence_count += 1
                alert.last_observed_at = utc_now_iso()
                for eid in event_ids:
                    if eid not in alert.related_event_ids:
                        if len(alert.related_event_ids) >= 50:
                            alert.related_event_ids.pop(0)
                        alert.related_event_ids.append(eid)
                return alert.model_copy(deep=True)

        if len(self._alerts) == self._alerts.maxlen and self._alerts:
            evicted = self._alerts[0]
            self._by_id.pop(evicted.alert_id, None)

        new_alert = SecurityAlert(
            rule_id=rule_id,
            title=title,
            severity=severity,
            description=description,
            actor_id=actor_id,
            related_event_ids=list(event_ids[-50:]),
        )
        self._alerts.append(new_alert)
        self._by_id[new_alert.alert_id] = new_alert
        return new_alert.model_copy(deep=True)

    def _record_window_and_check(
        self,
        *,
        rule_id: str,
        actor_id: str,
        event_id: str,
        now_mono: float,
    ) -> list[str] | None:
        key = (rule_id, actor_id)
        dq = self._windows.get(key)
        if dq is None:
            dq = deque(maxlen=self.repeat_threshold * 4)
            self._windows[key] = dq
        dq.append((now_mono, event_id))
        cutoff = now_mono - float(self.window_seconds)
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if len(dq) >= self.repeat_threshold:
            return [item[1] for item in dq]
        return None

    def evaluate_event(self, event: AuditEvent) -> list[SecurityAlert]:
        """Evaluate a single AuditEvent against deterministic monitoring rules."""
        now_mono = time.monotonic()
        ev_type = event.event_type.lower()
        actor = event.actor_id or "system"
        triggered: list[SecurityAlert] = []

        with self._lock:
            # 1. Immediate CRITICAL/HIGH rules
            if "revoked" in ev_type and event.outcome in {AuditOutcome.BLOCKED, AuditOutcome.DENIED}:
                al = self._upsert_alert(
                    rule_id="MON-REVOKED-001",
                    title="Revoked Agent Access Attempt",
                    severity=AuditSeverity.CRITICAL,
                    description="Access attempted using a revoked agent identity.",
                    actor_id=actor,
                    event_ids=[event.event_id],
                    now_mono=now_mono,
                )
                if al:
                    triggered.append(al)

            if event.severity in {AuditSeverity.CRITICAL, AuditSeverity.HIGH} and event.outcome in {
                AuditOutcome.BLOCKED,
                AuditOutcome.QUARANTINED,
            }:
                if any(
                    k in ev_type
                    for k in ("threat", "quarantined", "prompt_injection", "jailbreak", "secret")
                ):
                    al = self._upsert_alert(
                        rule_id="MON-THREAT-001",
                        title="High-Severity Security Threat Detected",
                        severity=event.severity,
                        description=f"Security event '{event.event_type}' resulted in {event.outcome.value}.",
                        actor_id=actor,
                        event_ids=[event.event_id],
                        now_mono=now_mono,
                    )
                    if al:
                        triggered.append(al)

            # 2. Threshold-based sliding window rules
            if "auth" in ev_type and ("fail" in ev_type or "unauthenticated" in ev_type or "rate_limit" in ev_type):
                eids = self._record_window_and_check(
                    rule_id="MON-AUTH-001",
                    actor_id=actor,
                    event_id=event.event_id,
                    now_mono=now_mono,
                )
                if eids:
                    al = self._upsert_alert(
                        rule_id="MON-AUTH-001",
                        title="Repeated Authentication Failures",
                        severity=AuditSeverity.HIGH,
                        description=f"Detected {len(eids)} authentication failures within {self.window_seconds}s.",
                        actor_id=actor,
                        event_ids=eids,
                        now_mono=now_mono,
                    )
                    if al:
                        triggered.append(al)

            if "unauthorized" in ev_type or ("policy" in ev_type and event.outcome in {AuditOutcome.BLOCKED, AuditOutcome.DENIED}):
                rule_id = "MON-POLICY-001" if "policy" in ev_type else "MON-AUTHZ-001"
                title = (
                    "Repeated Policy Violations"
                    if rule_id == "MON-POLICY-001"
                    else "Repeated Authorization Denials"
                )
                eids = self._record_window_and_check(
                    rule_id=rule_id,
                    actor_id=actor,
                    event_id=event.event_id,
                    now_mono=now_mono,
                )
                if eids:
                    al = self._upsert_alert(
                        rule_id=rule_id,
                        title=title,
                        severity=AuditSeverity.HIGH,
                        description=f"Detected {len(eids)} security denials within {self.window_seconds}s.",
                        actor_id=actor,
                        event_ids=eids,
                        now_mono=now_mono,
                    )
                    if al:
                        triggered.append(al)

            if "upstream_connection_error" in ev_type or "timeout" in ev_type:
                eids = self._record_window_and_check(
                    rule_id="MON-UPSTREAM-001",
                    actor_id=actor,
                    event_id=event.event_id,
                    now_mono=now_mono,
                )
                if eids:
                    al = self._upsert_alert(
                        rule_id="MON-UPSTREAM-001",
                        title="Upstream Connection Anomalies",
                        severity=AuditSeverity.MEDIUM,
                        description=f"Detected {len(eids)} upstream connection failures within {self.window_seconds}s.",
                        actor_id=actor,
                        event_ids=eids,
                        now_mono=now_mono,
                    )
                    if al:
                        triggered.append(al)

        return triggered

    def list_alerts(
        self,
        *,
        status: AlertStatus | None = None,
        severity: AuditSeverity | None = None,
        limit: int = 50,
    ) -> list[SecurityAlert]:
        bounded = max(1, min(limit, 100))
        with self._lock:
            items = list(reversed(self._alerts))
            out: list[SecurityAlert] = []
            for al in items:
                if status is not None and al.status != status:
                    continue
                if severity is not None and al.severity != severity:
                    continue
                out.append(al.model_copy(deep=True))
                if len(out) >= bounded:
                    break
            return out

    def get_alert(self, alert_id: str) -> SecurityAlert | None:
        with self._lock:
            al = self._by_id.get(alert_id)
            return al.model_copy(deep=True) if al else None

    def acknowledge_alert(self, alert_id: str, *, actor_id: str) -> SecurityAlert | None:
        with self._lock:
            al = self._by_id.get(alert_id)
            if al is None:
                return None
            if al.status == AlertStatus.RESOLVED:
                return al.model_copy(deep=True)
            al.status = AlertStatus.ACKNOWLEDGED
            al.acknowledged_by = actor_id
            al.acknowledged_at = utc_now_iso()
            return al.model_copy(deep=True)

    def resolve_alert(
        self, alert_id: str, *, actor_id: str, note: str = ""
    ) -> SecurityAlert | None:
        with self._lock:
            al = self._by_id.get(alert_id)
            if al is None:
                return None
            al.status = AlertStatus.RESOLVED
            al.resolved_by = actor_id
            al.resolved_at = utc_now_iso()
            al.resolution_note = note[:256] if note else "Resolved by security administrator."
            self._resolved_cooldowns[(al.rule_id, al.actor_id)] = time.monotonic()
            return al.model_copy(deep=True)

    def counts_by_status(self) -> dict[str, int]:
        with self._lock:
            counts = {s.value: 0 for s in AlertStatus}
            for al in self._alerts:
                counts[al.status.value] = counts.get(al.status.value, 0) + 1
            return counts

    def hydrate_alerts(self, alerts: list[SecurityAlert]) -> None:
        """Load previously persisted security alerts."""
        with self._lock:
            self._alerts.clear()
            self._by_id.clear()
            for al in alerts:
                copy_al = al.model_copy(deep=True)
                self._alerts.append(copy_al)
                self._by_id[copy_al.alert_id] = copy_al

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._by_id.clear()
            self._windows.clear()
            self._resolved_cooldowns.clear()
