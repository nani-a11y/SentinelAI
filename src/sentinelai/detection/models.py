from __future__ import annotations

import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ThreatSeverity(str, Enum):
    """Normalized severity levels for threat detection findings."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatCategory(str, Enum):
    """Supported threat detection categories."""

    TOOL_POISONING = "TOOL_POISONING"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    DANGEROUS_ARGUMENT = "DANGEROUS_ARGUMENT"
    SUSPICIOUS_BEHAVIOR = "SUSPICIOUS_BEHAVIOR"
    RESOURCE_INJECTION = "RESOURCE_INJECTION"
    SECRET_EXFILTRATION = "SECRET_EXFILTRATION"


class RecommendedAction(str, Enum):
    """Recommended enforcement action derived from detection findings."""

    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    REQUIRE_CONFIRMATION = "REQUIRE_CONFIRMATION"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class DetectionFinding(BaseModel):
    """Structured, explainable finding produced by a SentinelAI threat detector."""

    rule_id: str
    threat_category: ThreatCategory
    severity: ThreatSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str
    evidence_refs: list[str] = Field(default_factory=list)
    detection_source: str
    timestamp: str = Field(default_factory=_utc_now_iso)
    recommended_action: RecommendedAction


class DetectionConfig(BaseModel):
    """Configuration and bounded resource limits for ThreatDetectionEngine."""

    enabled: bool = True
    block_risk_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    quarantine_risk_threshold: float = Field(default=0.60, ge=0.0, le=1.0)
    confirmation_risk_threshold: float = Field(default=0.40, ge=0.0, le=1.0)
    max_text_chars: int = Field(default=65_536, ge=256, le=1_048_576)
    max_arg_depth: int = Field(default=8, ge=1, le=32)
    max_arg_items: int = Field(default=256, ge=8, le=4096)
    behavior_window_seconds: int = Field(default=300, ge=10, le=3600)
    behavior_failure_threshold: int = Field(default=5, ge=2, le=100)
    behavior_burst_threshold: int = Field(default=20, ge=5, le=1000)
    behavior_max_principals: int = Field(default=2048, ge=16, le=65536)
    ml_enabled: bool = False
    ml_timeout_seconds: float = Field(default=0.5, gt=0.01, le=10.0)
    fail_closed_on_error: bool = True


class DetectionReport(BaseModel):
    """Aggregated threat detection report across one or more detectors."""

    findings: list[DetectionFinding] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    max_severity: ThreatSeverity = ThreatSeverity.INFO
    max_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    recommended_action: RecommendedAction = RecommendedAction.ALLOW
    is_blocked: bool = False
    should_quarantine: bool = False
    summary: str = "No threats detected."
    truncated: bool = False
    signals_evaluated: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0

    def to_safe_dict(self) -> dict[str, Any]:
        """Return a sanitized, secret-free summary dictionary suitable for events/logs."""
        return {
            "risk_score": round(self.risk_score, 4),
            "max_severity": self.max_severity.value,
            "max_confidence": round(self.max_confidence, 4),
            "recommended_action": self.recommended_action.value,
            "is_blocked": self.is_blocked,
            "should_quarantine": self.should_quarantine,
            "finding_count": len(self.findings),
            "rule_ids": [f.rule_id for f in self.findings],
            "categories": sorted({f.threat_category.value for f in self.findings}),
            "truncated": self.truncated,
            "latency_ms": round(self.latency_ms, 3),
        }
