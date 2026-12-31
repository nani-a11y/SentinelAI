from __future__ import annotations

import logging
import time

from sentinelai.detection.evidence import sanitize_evidence
from sentinelai.detection.models import RecommendedAction, ThreatSeverity
from sentinelai.detection.scoring import SEVERITY_ORDER
from sentinelai.policy.models import (
    PolicyCondition,
    PolicyDecision,
    PolicyEvaluationRequest,
    PolicyOperation,
    PolicyOutcome,
    PolicyRule,
    PolicySet,
)
from sentinelai.policy.registry import PolicyRegistry
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    PrincipalType,
)

logger = logging.getLogger("sentinelai.policy.engine")

# Strict outcome precedence (higher number = stronger restriction, cannot be overridden)
OUTCOME_PRECEDENCE: dict[PolicyOutcome, int] = {
    PolicyOutcome.ALLOW: 1,
    PolicyOutcome.ESCALATE: 2,
    PolicyOutcome.REQUIRE_EXTERNAL_CONFIRMATION: 3,
    PolicyOutcome.REQUIRE_OWNER_SUDO: 4,
    PolicyOutcome.QUARANTINE: 5,
    PolicyOutcome.DENY: 6,
}

_PROTECTED_OPERATIONS = frozenset(
    {
        PolicyOperation.TOOL_EXECUTION,
        PolicyOperation.RESOURCE_READ,
        PolicyOperation.CREDENTIAL_ACCESS,
    }
)


def _matches_condition(cond: PolicyCondition, req: PolicyEvaluationRequest) -> bool:
    """Deterministically evaluate a declarative PolicyCondition against a request."""
    principal = req.principal

    if cond.principal_types is not None and principal.principal_type not in cond.principal_types:
        return False
    if cond.principal_ids is not None and principal.principal_id not in cond.principal_ids:
        return False
    if cond.require_authenticated is not None and principal.is_authenticated != cond.require_authenticated:
        return False
    if cond.operations is not None and req.operation not in cond.operations:
        return False
    if cond.server_ids is not None and req.server_id not in cond.server_ids:
        return False
    if cond.tool_names is not None and req.tool_name not in cond.tool_names:
        return False
    if cond.resource_names is not None and req.resource_name not in cond.resource_names:
        return False
    if cond.actions is not None and req.action not in cond.actions:
        return False
    if cond.sensitive_only is not None and req.is_sensitive != cond.sensitive_only:
        return False
    if cond.require_sudo_verified is not None and principal.sudo_verified != cond.require_sudo_verified:
        return False
    if (
        cond.require_explicit_confirmation is not None
        and principal.explicit_confirmation != cond.require_explicit_confirmation
    ):
        return False

    # Threat detection report conditions
    has_threat_cond = any(
        x is not None
        for x in (
            cond.min_threat_severity,
            cond.threat_categories,
            cond.min_risk_score,
            cond.min_confidence,
            cond.detection_sources,
        )
    )
    if has_threat_cond:
        report = req.detection_report
        if report is None or not report.findings:
            return False
        if cond.min_threat_severity is not None:
            if SEVERITY_ORDER[report.max_severity] < SEVERITY_ORDER[cond.min_threat_severity]:
                return False
        if cond.min_risk_score is not None and report.risk_score < cond.min_risk_score:
            return False
        if cond.min_confidence is not None and report.max_confidence < cond.min_confidence:
            return False
        if cond.threat_categories is not None:
            found_cats = {f.threat_category for f in report.findings}
            if not (found_cats & set(cond.threat_categories)):
                return False
        if cond.detection_sources is not None:
            found_srcs = {f.detection_source for f in report.findings}
            if not (found_srcs & set(cond.detection_sources)):
                return False

    return True


class PolicyEngine:
    """Centralized, deterministic Policy Engine with strict security invariants."""

    def __init__(self, registry: PolicyRegistry | None = None) -> None:
        self.registry = registry or PolicyRegistry()

    def _build_decision(
        self,
        *,
        outcome: PolicyOutcome,
        policy_id: str,
        policy_version: str,
        reason_code: str,
        explanation: str,
        req: PolicyEvaluationRequest,
        matched_ids: list[str],
        start_perf: float,
    ) -> PolicyDecision:
        target = (
            f"{req.server_id}/{req.tool_name}".strip("/")
            if req.tool_name
            else (req.resource_name or req.server_id or req.operation.value)
        )
        threat_rules: list[str] = []
        evidence_refs: list[str] = []
        if req.detection_report is not None:
            threat_rules = [f.rule_id for f in req.detection_report.findings]
            for f in req.detection_report.findings[:5]:
                for ref in f.evidence_refs[:2]:
                    evidence_refs.append(sanitize_evidence(ref))

        elapsed_ms = round((time.perf_counter() - start_perf) * 1000.0, 3)
        decision = PolicyDecision(
            outcome=outcome,
            policy_id=policy_id,
            policy_version=policy_version,
            reason_code=reason_code,
            explanation=sanitize_evidence(explanation, max_len=240),
            evaluated_principal_id=sanitize_evidence(req.principal.principal_id, max_len=64),
            evaluated_principal_type=req.principal.principal_type.value,
            requested_action=f"{req.operation.value}:{req.action}",
            target=sanitize_evidence(target, max_len=128),
            relevant_threat_rules=threat_rules,
            matched_policy_ids=matched_ids,
            evidence_refs=evidence_refs,
            latency_ms=elapsed_ms,
        )
        self.registry.record_decision(decision)
        try:
            from sentinelai.monitoring.models import AuditOutcome, AuditSeverity
            from sentinelai.monitoring.service import get_monitoring_service

            if outcome == PolicyOutcome.ALLOW:
                audit_outcome = AuditOutcome.ALLOWED
                audit_severity = AuditSeverity.INFO
            elif outcome == PolicyOutcome.QUARANTINE:
                audit_outcome = AuditOutcome.QUARANTINED
                audit_severity = AuditSeverity.HIGH
            elif outcome == PolicyOutcome.DENY:
                audit_outcome = AuditOutcome.DENIED
                audit_severity = AuditSeverity.HIGH
            else:
                audit_outcome = AuditOutcome.DENIED
                audit_severity = AuditSeverity.MEDIUM

            get_monitoring_service().record_event(
                event_type=f"policy_{outcome.value.lower()}",
                severity=audit_severity,
                outcome=audit_outcome,
                actor_id=decision.evaluated_principal_id,
                target=decision.target,
                policy_decision_id=decision.decision_id,
                metadata={
                    "policy_id": policy_id,
                    "reason_code": reason_code,
                    "requested_action": decision.requested_action,
                },
            )
        except Exception as exc:
            logger.warning("Policy decision audit recording failed: %s", type(exc).__name__)
        return decision

    def _check_hard_invariants(
        self, req: PolicyEvaluationRequest, policy_set: PolicySet, start_perf: float
    ) -> PolicyDecision | None:
        """Non-overridable security invariants enforced before any ALLOW rule can apply."""
        p = req.principal

        # 1. Authentication invariant for protected operations
        if req.operation in _PROTECTED_OPERATIONS:
            if (
                not p.is_authenticated
                or p.principal_type == PrincipalType.ANONYMOUS
                or not p.session_id
            ):
                return self._build_decision(
                    outcome=PolicyOutcome.DENY,
                    policy_id="INV-AUTH-001",
                    policy_version=policy_set.version,
                    reason_code="AUTH_REQUIRED",
                    explanation=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    req=req,
                    matched_ids=["INV-AUTH-001"],
                    start_perf=start_perf,
                )

        # 2. Explicit allowlist / blocklist invariants
        if req.allowed_servers is not None and req.server_id not in req.allowed_servers:
            return self._build_decision(
                outcome=PolicyOutcome.DENY,
                policy_id="INV-SCOPE-SERVER",
                policy_version=policy_set.version,
                reason_code="SERVER_NOT_ALLOWED",
                explanation="Upstream server is not in the allowed server scope.",
                req=req,
                matched_ids=["INV-SCOPE-SERVER"],
                start_perf=start_perf,
            )

        if req.blocked_tools is not None and req.tool_name in req.blocked_tools:
            return self._build_decision(
                outcome=PolicyOutcome.DENY,
                policy_id="INV-BLOCKED-TOOL",
                policy_version=policy_set.version,
                reason_code="TOOL_EXPLICITLY_BLOCKED",
                explanation="Requested tool is explicitly blocked by security policy.",
                req=req,
                matched_ids=["INV-BLOCKED-TOOL"],
                start_perf=start_perf,
            )

        if req.allowed_tools is not None and req.tool_name and req.tool_name not in req.allowed_tools:
            return self._build_decision(
                outcome=PolicyOutcome.DENY,
                policy_id="INV-SCOPE-TOOL",
                policy_version=policy_set.version,
                reason_code="TOOL_NOT_ALLOWED",
                explanation="Requested tool is not in the allowed tool scope.",
                req=req,
                matched_ids=["INV-SCOPE-TOOL"],
                start_perf=start_perf,
            )

        if (
            req.allowed_resources is not None
            and req.resource_name
            and req.resource_name not in req.allowed_resources
        ):
            return self._build_decision(
                outcome=PolicyOutcome.DENY,
                policy_id="INV-SCOPE-RESOURCE",
                policy_version=policy_set.version,
                reason_code="RESOURCE_NOT_ALLOWED",
                explanation="Requested resource is not in the allowed resource scope.",
                req=req,
                matched_ids=["INV-SCOPE-RESOURCE"],
                start_perf=start_perf,
            )

        # 3. Critical / blocked / quarantine threat finding invariant
        report = req.detection_report
        if report is not None:
            is_critical = report.max_severity == ThreatSeverity.CRITICAL
            if report.should_quarantine or (
                req.operation in {PolicyOperation.TOOL_DISCOVERY, PolicyOperation.RESOURCE_DISCOVERY}
                and (report.is_blocked or is_critical)
            ):
                return self._build_decision(
                    outcome=PolicyOutcome.QUARANTINE,
                    policy_id="INV-THREAT-QUARANTINE",
                    policy_version=policy_set.version,
                    reason_code="CRITICAL_THREAT_QUARANTINE",
                    explanation="Metadata quarantined due to critical or high-risk threat findings.",
                    req=req,
                    matched_ids=["INV-THREAT-QUARANTINE"],
                    start_perf=start_perf,
                )
            if report.is_blocked or is_critical:
                return self._build_decision(
                    outcome=PolicyOutcome.DENY,
                    policy_id="INV-THREAT-BLOCK",
                    policy_version=policy_set.version,
                    reason_code="CRITICAL_THREAT_BLOCKED",
                    explanation="Operation denied due to critical or high-risk threat findings.",
                    req=req,
                    matched_ids=["INV-THREAT-BLOCK"],
                    start_perf=start_perf,
                )

        # 4. Sensitive operation approval invariant (never removable by custom allow rules)
        if req.is_sensitive or req.operation == PolicyOperation.CREDENTIAL_ACCESS:
            if p.principal_type == PrincipalType.OWNER and not p.sudo_verified:
                return self._build_decision(
                    outcome=PolicyOutcome.REQUIRE_OWNER_SUDO,
                    policy_id="INV-SENS-OWNER-SUDO",
                    policy_version=policy_set.version,
                    reason_code="OWNER_SUDO_REQUIRED",
                    explanation=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    req=req,
                    matched_ids=["INV-SENS-OWNER-SUDO"],
                    start_perf=start_perf,
                )
            if p.principal_type == PrincipalType.EXTERNAL_AGENT and not p.explicit_confirmation:
                return self._build_decision(
                    outcome=PolicyOutcome.REQUIRE_EXTERNAL_CONFIRMATION,
                    policy_id="INV-SENS-AGENT-CONFIRM",
                    policy_version=policy_set.version,
                    reason_code="EXTERNAL_CONFIRMATION_REQUIRED",
                    explanation=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    req=req,
                    matched_ids=["INV-SENS-AGENT-CONFIRM"],
                    start_perf=start_perf,
                )
            if p.principal_type not in {PrincipalType.OWNER, PrincipalType.EXTERNAL_AGENT}:
                return self._build_decision(
                    outcome=PolicyOutcome.DENY,
                    policy_id="INV-SENS-PRINCIPAL",
                    policy_version=policy_set.version,
                    reason_code="SENSITIVE_PRINCIPAL_DENIED",
                    explanation=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    req=req,
                    matched_ids=["INV-SENS-PRINCIPAL"],
                    start_perf=start_perf,
                )

        return None

    def evaluate(self, req: PolicyEvaluationRequest) -> PolicyDecision:
        """Deterministically evaluate a request against invariants and active PolicySet."""
        start_perf = time.perf_counter()
        policy_set = self.registry.get_policy_set()

        try:
            # 1. Enforce non-overridable security invariants first
            invariant_decision = self._check_hard_invariants(req, policy_set, start_perf)
            if invariant_decision is not None:
                return invariant_decision

            # 2. Evaluate enabled rules in deterministic (-priority, policy_id) order
            ordered_rules = sorted(
                (r for r in policy_set.rules if r.enabled),
                key=lambda r: (-r.priority, r.policy_id),
            )
            matched_rules: list[PolicyRule] = [
                r for r in ordered_rules if _matches_condition(r.conditions, req)
            ]

            # 3. Default-deny when no rule matches
            if not matched_rules:
                default_outcome = (
                    policy_set.default_protected_outcome
                    if req.operation in _PROTECTED_OPERATIONS
                    else PolicyOutcome.ALLOW
                )
                return self._build_decision(
                    outcome=default_outcome,
                    policy_id="POL-DEFAULT-DENY",
                    policy_version=policy_set.version,
                    reason_code="DEFAULT_DENY_NO_MATCHING_POLICY",
                    explanation="Operation denied by default-deny policy: no matching allow rule.",
                    req=req,
                    matched_ids=[],
                    start_perf=start_perf,
                )

            # 4. Conflict resolution: strictest outcome precedence wins, then highest priority
            winning_rule = max(
                matched_rules,
                key=lambda r: (OUTCOME_PRECEDENCE[r.effect], r.priority),
            )
            matched_ids = [r.policy_id for r in matched_rules]

            # Advisory ML / moderate threat escalation safeguard
            if (
                winning_rule.effect == PolicyOutcome.ALLOW
                and req.detection_report is not None
                and req.detection_report.recommended_action == RecommendedAction.REQUIRE_CONFIRMATION
            ):
                return self._build_decision(
                    outcome=PolicyOutcome.ESCALATE,
                    policy_id="INV-THREAT-ESCALATE",
                    policy_version=policy_set.version,
                    reason_code="THREAT_CONFIRMATION_REQUIRED",
                    explanation="Operation escalated due to moderate threat detection recommendation.",
                    req=req,
                    matched_ids=matched_ids,
                    start_perf=start_perf,
                )

            return self._build_decision(
                outcome=winning_rule.effect,
                policy_id=winning_rule.policy_id,
                policy_version=winning_rule.version,
                reason_code=winning_rule.reason_code,
                explanation=winning_rule.explanation,
                req=req,
                matched_ids=matched_ids,
                start_perf=start_perf,
            )
        except Exception as exc:
            logger.warning("PolicyEngine failed closed on error: %s", type(exc).__name__)
            return self._build_decision(
                outcome=PolicyOutcome.DENY,
                policy_id="POL-ERR-FAIL-CLOSED",
                policy_version=policy_set.version,
                reason_code="POLICY_ENGINE_ERROR",
                explanation=f"Policy evaluation failed closed ({type(exc).__name__}).",
                req=req,
                matched_ids=[],
                start_perf=start_perf,
            )


_policy_engine_instance: PolicyEngine | None = None


def get_policy_engine() -> PolicyEngine:
    """Singleton accessor for the Centralized PolicyEngine."""
    global _policy_engine_instance
    if _policy_engine_instance is None:
        _policy_engine_instance = PolicyEngine()
    return _policy_engine_instance
