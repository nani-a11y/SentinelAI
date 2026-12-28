from __future__ import annotations

import datetime
from enum import Enum
import uuid

from pydantic import BaseModel, Field

from sentinelai.detection.models import DetectionReport, ThreatCategory, ThreatSeverity
from sentinelai.security.authorization import PrincipalType, VerifiedPrincipal


class PolicyOutcome(str, Enum):
    """Authoritative decision outcomes produced by the Centralized Policy Engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_OWNER_SUDO = "REQUIRE_OWNER_SUDO"
    REQUIRE_EXTERNAL_CONFIRMATION = "REQUIRE_EXTERNAL_CONFIRMATION"
    QUARANTINE = "QUARANTINE"
    ESCALATE = "ESCALATE"


class PolicyOperation(str, Enum):
    """Protected SentinelAI operations evaluated by the Policy Engine."""

    TOOL_DISCOVERY = "TOOL_DISCOVERY"
    RESOURCE_DISCOVERY = "RESOURCE_DISCOVERY"
    TOOL_EXECUTION = "TOOL_EXECUTION"
    RESOURCE_READ = "RESOURCE_READ"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    OUTPUT_INSPECTION = "OUTPUT_INSPECTION"


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class PolicyCondition(BaseModel):
    """Declarative, non-executable match conditions for a PolicyRule."""

    principal_types: list[PrincipalType] | None = None
    principal_ids: list[str] | None = None
    require_authenticated: bool | None = None
    operations: list[PolicyOperation] | None = None
    server_ids: list[str] | None = None
    tool_names: list[str] | None = None
    resource_names: list[str] | None = None
    actions: list[str] | None = None
    sensitive_only: bool | None = None
    min_threat_severity: ThreatSeverity | None = None
    threat_categories: list[ThreatCategory] | None = None
    min_risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    detection_sources: list[str] | None = None
    require_sudo_verified: bool | None = None
    require_explicit_confirmation: bool | None = None


class PolicyRule(BaseModel):
    """Single validated policy rule with explicit ID, priority, and outcome."""

    policy_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    version: str = Field(default="1.0.0", min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=512)
    priority: int = Field(default=100, ge=0, le=1000)
    enabled: bool = True
    effect: PolicyOutcome
    reason_code: str = Field(min_length=1, max_length=64)
    explanation: str = Field(min_length=1, max_length=512)
    conditions: PolicyCondition = Field(default_factory=PolicyCondition)


class PolicySet(BaseModel):
    """Versioned collection of policy rules with default-deny semantics."""

    schema_version: str = Field(default="1.0", pattern=r"^1\.0$")
    policy_set_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(default="", max_length=512)
    default_protected_outcome: PolicyOutcome = PolicyOutcome.DENY
    rules: list[PolicyRule] = Field(default_factory=list)


class PolicyEvaluationRequest(BaseModel):
    """Input context submitted to PolicyEngine.evaluate()."""

    operation: PolicyOperation
    principal: VerifiedPrincipal = Field(default_factory=VerifiedPrincipal)
    server_id: str = ""
    tool_name: str = ""
    resource_type: str = "credentials"
    resource_name: str = ""
    action: str = "read"
    is_sensitive: bool = False
    allowed_servers: list[str] | None = None
    allowed_tools: list[str] | None = None
    allowed_resources: list[str] | None = None
    blocked_tools: list[str] | None = None
    detection_report: DetectionReport | None = None


class PolicyDecision(BaseModel):
    """Structured, explainable, secret-free policy evaluation decision."""

    decision_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    outcome: PolicyOutcome
    policy_id: str
    policy_version: str
    reason_code: str
    explanation: str
    evaluated_principal_id: str
    evaluated_principal_type: str
    requested_action: str
    target: str
    relevant_threat_rules: list[str] = Field(default_factory=list)
    matched_policy_ids: list[str] = Field(default_factory=list)
    timestamp: str = Field(default_factory=_utc_now_iso)
    evidence_refs: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def is_allowed(self) -> bool:
        return self.outcome == PolicyOutcome.ALLOW

    @property
    def is_denied(self) -> bool:
        return self.outcome in {PolicyOutcome.DENY, PolicyOutcome.QUARANTINE}

    @property
    def requires_approval(self) -> bool:
        return self.outcome in {
            PolicyOutcome.REQUIRE_OWNER_SUDO,
            PolicyOutcome.REQUIRE_EXTERNAL_CONFIRMATION,
            PolicyOutcome.ESCALATE,
        }
