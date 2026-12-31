from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
import datetime
import hashlib
import json
import logging
import threading
from typing import Any
import uuid
from pydantic import BaseModel, Field

logger = logging.getLogger("sentinelai.security.events")
_suppress_incident_store: ContextVar[bool] = ContextVar("_suppress_incident_store", default=False)


@contextmanager
def suppress_incident_store() -> Iterator[None]:
    """Suppress SecurityEventStore writes during stateless diagnostic scans."""
    token = _suppress_incident_store.set(True)
    try:
        yield
    finally:
        _suppress_incident_store.reset(token)


def map_event_to_category(event_type: str, details: dict[str, Any] | None = None) -> str:
    """Map any security event type to one of the 7 core threat categories."""
    ev_lower = (event_type or "").lower()
    details_str = json.dumps(details or {}).lower()

    if any(k in ev_lower for k in ["prompt_injection", "injection", "indirect_prompt"]):
        return "prompt_injection"
    if any(k in ev_lower for k in ["jailbreak", "dan", "persona_shift"]):
        return "jailbreak"
    if "pii" in ev_lower:
        return "pii"
    if any(k in ev_lower for k in ["secret", "credential", "api_key", "password", "token", "exfiltration"]):
        return "secrets"
    if any(k in ev_lower for k in ["tool", "bash", "command_exec", "unauthorized_tool"]):
        return "tool_abuse"
    if any(k in ev_lower for k in ["output", "disclosure", "leak", "destructive"]):
        return "output_leaks"
    if any(k in ev_lower for k in ["health", "medical", "emergency", "overdose", "medication"]):
        return "health_safety"

    # Secondary check on details content
    if "prompt_injection" in details_str:
        return "prompt_injection"
    if "jailbreak" in details_str or "system_prompt_extraction" in details_str:
        return "jailbreak"
    if "secret_exfiltration" in details_str or "secret" in details_str:
        return "secrets"
    if "pii" in details_str:
        return "pii"
    if "tool" in details_str:
        return "tool_abuse"
    if "health" in details_str or "overdose" in details_str or "medical" in details_str:
        return "health_safety"

    return "prompt_injection"


class SecurityEvent(BaseModel):
    """Structured security audit event. Raw secrets and raw malicious payloads are NEVER stored."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    event_type: str
    category: str = "prompt_injection"
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    action: str  # BLOCKED, REDACTED, FLAGGED, ALLOWED
    risk_score: float = 0.0
    fingerprint: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class SecurityEventStore:
    """Thread-safe in-memory store for real-time security events and aggregate metrics."""

    def __init__(self, max_events: int = 1000):
        self._max_events = max_events
        self._events: deque[SecurityEvent] = deque(maxlen=max_events)
        self._lock = threading.Lock()
        self._event_seq = 0
        self._total_requests = 0
        self._blocked_requests = 0
        self._allowed_requests = 0
        self._flagged_requests = 0
        self._redacted_requests = 0

    @property
    def event_seq(self) -> int:
        """Monotonic counter incremented whenever an incident event is added."""
        with self._lock:
            return self._event_seq

    def record_request(self, method: str, path: str, status_code: int) -> None:
        """Record an incoming proxy or test-prompt HTTP request."""
        is_tracked = path.startswith("/v1/chat") or path.startswith("/v1/tools") or (
            path == "/v1/security/test-prompt"
        )
        if not is_tracked:
            return
        with self._lock:
            self._total_requests += 1
            if path.startswith("/v1/chat") or path.startswith("/v1/tools"):
                if 200 <= status_code < 400:
                    self._allowed_requests += 1
                elif status_code in (400, 403):
                    self._blocked_requests += 1

    def record_outcome(self, action: str) -> None:
        """Record a single request-level security outcome (ALLOWED, BLOCKED, FLAGGED, REDACTED)."""
        act = action.upper()
        with self._lock:
            if act == "BLOCKED":
                self._blocked_requests += 1
            elif act == "REDACTED":
                self._redacted_requests += 1
            elif act == "FLAGGED":
                self._flagged_requests += 1
            elif act == "ALLOWED":
                self._allowed_requests += 1

    def record_allowed(self) -> None:
        """Increment allowed request counter for clean evaluations that emit no incident."""
        self.record_outcome("ALLOWED")

    def add_event(self, event: SecurityEvent) -> None:
        """Add a security incident event to the ring buffer."""
        with self._lock:
            self._events.append(event)
            self._event_seq += 1

    def get_events(
        self,
        limit: int = 50,
        category: str | None = None,
        severity: str | None = None,
        action: str | None = None,
        offset: int = 0,
    ) -> list[SecurityEvent]:
        """Return filtered security events, newest first."""
        with self._lock:
            events_copy = list(self._events)

        filtered = events_copy
        if category and category.lower() != "all":
            filtered = [e for e in filtered if e.category.lower() == category.lower()]
        if severity and severity.lower() != "all":
            filtered = [e for e in filtered if e.severity.upper() == severity.upper()]
        if action and action.lower() != "all":
            filtered = [e for e in filtered if e.action.upper() == action.upper()]

        safe_offset = max(0, offset)
        safe_limit = max(1, limit)
        return list(reversed(filtered))[safe_offset : safe_offset + safe_limit]

    def get_metrics(self) -> dict[str, Any]:
        """Calculate aggregate security and incident metrics."""
        with self._lock:
            events_copy = list(self._events)
            tracked_total = self._total_requests
            outcome_sum = (
                self._blocked_requests
                + self._allowed_requests
                + self._flagged_requests
                + self._redacted_requests
            )
            blocked_reqs = self._blocked_requests
            allowed_reqs = self._allowed_requests
            flagged_reqs = self._flagged_requests
            redacted_reqs = self._redacted_requests

        # Threat categories counter
        threat_cats = {
            "prompt_injection": 0,
            "jailbreak": 0,
            "pii": 0,
            "secrets": 0,
            "tool_abuse": 0,
            "output_leaks": 0,
            "health_safety": 0,
        }
        severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        action_counts = {"BLOCKED": 0, "ALLOWED": 0, "FLAGGED": 0, "REDACTED": 0}

        risk_scores: list[float] = []

        for e in events_copy:
            cat = e.category if e.category in threat_cats else "prompt_injection"
            threat_cats[cat] += 1

            sev = e.severity.upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

            act = e.action.upper()
            if act in action_counts:
                action_counts[act] += 1

            risk_scores.append(e.risk_score)

        if tracked_total == 0 and outcome_sum == 0 and events_copy:
            total_reqs = len(events_copy)
            blocked_reqs = action_counts["BLOCKED"]
            allowed_reqs = action_counts["ALLOWED"]
            flagged_reqs = action_counts["FLAGGED"]
            redacted_reqs = action_counts["REDACTED"]
        else:
            total_reqs = max(tracked_total, outcome_sum)

        avg_risk = round(sum(risk_scores) / max(1, len(risk_scores)), 3) if risk_scores else 0.0
        max_risk = max(risk_scores, default=0.0)
        high_risk_count = sum(1 for r in risk_scores if r >= 0.7)

        incident_count = sum(1 for e in events_copy if e.action.upper() != "ALLOWED")

        return {
            "total_requests": total_reqs,
            "blocked_requests": blocked_reqs,
            "allowed_requests": allowed_reqs,
            "flagged_requests": flagged_reqs,
            "redacted_requests": redacted_reqs,
            "total_incidents": incident_count,
            "risk_summary": {
                "avg_risk": avg_risk,
                "max_risk": round(max_risk, 3),
                "high_risk_incidents": high_risk_count,
                "critical_severity_count": severity_counts["CRITICAL"],
            },
            "threat_categories": threat_cats,
            "severity_breakdown": severity_counts,
            "action_breakdown": action_counts,
        }

    def clear(self) -> None:
        """Reset the event store and counters (used in testing)."""
        with self._lock:
            self._events.clear()
            self._event_seq = 0
            self._total_requests = 0
            self._blocked_requests = 0
            self._allowed_requests = 0
            self._flagged_requests = 0
            self._redacted_requests = 0


_global_event_store = SecurityEventStore()


def get_event_store() -> SecurityEventStore:
    """Singleton getter for the global SecurityEventStore."""
    return _global_event_store


_SENSITIVE_DETAIL_TERMS = (
    "raw_secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "token",
    "secret",
    "credential",
    "private_key",
    "authorization",
)


def _sanitize_event_value(value: Any, key_hint: str = "") -> Any:
    """Recursively scrub nested dicts/lists/tuples and mask sensitive credential keys."""
    key_lower = key_hint.lower()
    is_sensitive_key = any(term in key_lower for term in _SENSITIVE_DETAIL_TERMS)

    if isinstance(value, dict):
        return {k: _sanitize_event_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_event_value(item, key_hint) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_event_value(item, key_hint) for item in value]
    if isinstance(value, str):
        if is_sensitive_key:
            return "***REDACTED***"
        # Also scrub inline credential patterns even under non-sensitive key names
        from sentinelai.security.secrets import SECRET_PATTERNS

        sanitized = value
        for sp in SECRET_PATTERNS:
            sanitized = sp.pattern.sub(f"<REDACTED:{sp.secret_type}>", sanitized)
        return sanitized
    return value


def emit_security_event(
    event_type: str,
    severity: str,
    action: str,
    risk_score: float = 0.0,
    raw_payload_for_fingerprint: str | None = None,
    details: dict[str, Any] | None = None,
) -> SecurityEvent:
    """Create, log, and store a structured security event safely."""
    fingerprint = ""
    if raw_payload_for_fingerprint:
        fingerprint = hashlib.sha256(
            raw_payload_for_fingerprint.encode("utf-8", errors="ignore")
        ).hexdigest()[:12]

    clean_details = _sanitize_event_value(details) if details else {}

    category = map_event_to_category(event_type, clean_details)

    event = SecurityEvent(
        event_type=event_type,
        category=category,
        severity=severity.upper(),
        action=action.upper(),
        risk_score=round(risk_score, 4),
        fingerprint=fingerprint,
        details=clean_details,
    )

    if not _suppress_incident_store.get():
        # Record into event store
        _global_event_store.add_event(event)

        # Bridge into Phase 6 SecurityMonitoringService safely (never break gateway on monitoring error)
        try:
            from sentinelai.monitoring.service import get_monitoring_service

            get_monitoring_service().ingest_security_event(event)
        except Exception as exc:
            logger.debug("Phase 6 monitoring ingest skipped safely: %s", type(exc).__name__)

    log_level = logging.WARNING if action.upper() == "BLOCKED" else logging.INFO
    logger.log(
        log_level,
        "SECURITY EVENT [%s] %s (action=%s, severity=%s, score=%.2f, fp=%s, cat=%s)",
        event.event_type,
        event.action,
        event.action,
        event.severity,
        event.risk_score,
        event.fingerprint,
        event.category,
        extra={"security_event": event.model_dump()},
    )
    return event
