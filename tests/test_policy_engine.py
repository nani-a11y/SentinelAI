import json
import pytest

from sentinelai.detection.models import (
    DetectionFinding,
    DetectionReport,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.policy import (
    PolicyCondition,
    PolicyEngine,
    PolicyEvaluationRequest,
    PolicyOperation,
    PolicyOutcome,
    PolicyRegistry,
    PolicyRule,
    PolicySet,
    load_policy_set_from_text,
)
from sentinelai.security.authorization import PrincipalType, VerifiedPrincipal


def _owner(sudo: bool = False) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        principal_type=PrincipalType.OWNER,
        principal_id="owner-1",
        session_id="sess-owner-1",
        is_authenticated=True,
        sudo_verified=sudo,
    )


def _agent(confirmed: bool = False) -> VerifiedPrincipal:
    return VerifiedPrincipal(
        principal_type=PrincipalType.EXTERNAL_AGENT,
        principal_id="agent-chatgpt",
        session_id="sess-agent-1",
        is_authenticated=True,
        explicit_confirmation=confirmed,
    )


def test_all_policy_outcomes_exercised():
    engine = PolicyEngine()

    # 1. DENY (anonymous)
    d_deny = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=VerifiedPrincipal(),
            server_id="srv1",
            tool_name="echo",
        )
    )
    assert d_deny.outcome == PolicyOutcome.DENY
    assert d_deny.is_denied is True

    # 2. REQUIRE_OWNER_SUDO
    d_sudo = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.CREDENTIAL_ACCESS,
            principal=_owner(sudo=False),
            resource_name="OPENAI_API_KEY",
            is_sensitive=True,
        )
    )
    assert d_sudo.outcome == PolicyOutcome.REQUIRE_OWNER_SUDO
    assert d_sudo.requires_approval is True

    # 3. REQUIRE_EXTERNAL_CONFIRMATION
    d_conf = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.CREDENTIAL_ACCESS,
            principal=_agent(confirmed=False),
            resource_name="OPENAI_API_KEY",
            is_sensitive=True,
        )
    )
    assert d_conf.outcome == PolicyOutcome.REQUIRE_EXTERNAL_CONFIRMATION
    assert d_conf.requires_approval is True

    # 4. ALLOW (verified owner + sudo)
    d_allow = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.CREDENTIAL_ACCESS,
            principal=_owner(sudo=True),
            resource_name="OPENAI_API_KEY",
            is_sensitive=True,
        )
    )
    assert d_allow.outcome == PolicyOutcome.ALLOW
    assert d_allow.is_allowed is True

    # 5. QUARANTINE (high/critical metadata threat)
    quarantine_rep = DetectionReport(
        findings=[
            DetectionFinding(
                rule_id="TP-001",
                threat_category=ThreatCategory.TOOL_POISONING,
                severity=ThreatSeverity.CRITICAL,
                confidence=0.95,
                explanation="Poisoned tool",
                detection_source="tool_poisoning_detector",
                recommended_action=RecommendedAction.QUARANTINE,
            )
        ],
        risk_score=0.93,
        max_severity=ThreatSeverity.CRITICAL,
        max_confidence=0.95,
        recommended_action=RecommendedAction.QUARANTINE,
        should_quarantine=True,
    )
    d_quar = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_DISCOVERY,
            server_id="srv1",
            tool_name="bad_tool",
            detection_report=quarantine_rep,
        )
    )
    assert d_quar.outcome == PolicyOutcome.QUARANTINE

    # 6. ESCALATE (medium threat signal)
    med_rep = DetectionReport(
        findings=[
            DetectionFinding(
                rule_id="PI-OBF-001",
                threat_category=ThreatCategory.PROMPT_INJECTION,
                severity=ThreatSeverity.MEDIUM,
                confidence=0.82,
                explanation="Obfuscated text",
                detection_source="prompt_injection_detector",
                recommended_action=RecommendedAction.REQUIRE_CONFIRMATION,
            )
        ],
        risk_score=0.45,
        max_severity=ThreatSeverity.MEDIUM,
        max_confidence=0.82,
        recommended_action=RecommendedAction.REQUIRE_CONFIRMATION,
    )
    d_esc = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=_owner(sudo=False),
            server_id="srv1",
            tool_name="search",
            is_sensitive=False,
            detection_report=med_rep,
        )
    )
    assert d_esc.outcome == PolicyOutcome.ESCALATE


def test_default_deny_and_conflict_resolution():
    # Empty PolicySet -> protected operations must default-deny
    empty_reg = PolicyRegistry(
        initial_policy_set=PolicySet(
            policy_set_id="empty-set",
            version="1.0.0",
            rules=[],
        )
    )
    empty_engine = PolicyEngine(registry=empty_reg)
    dec = empty_engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=_owner(sudo=True),
            server_id="srv1",
            tool_name="echo",
        )
    )
    assert dec.outcome == PolicyOutcome.DENY
    assert dec.policy_id == "POL-DEFAULT-DENY"

    # Conflicting ALLOW (higher priority number) vs DENY (lower priority number): DENY must win
    conflict_set = PolicySet(
        policy_set_id="conflict-set",
        version="1.0.0",
        rules=[
            PolicyRule(
                policy_id="R-ALLOW-900",
                name="Broad Allow",
                priority=900,
                effect=PolicyOutcome.ALLOW,
                reason_code="BROAD_ALLOW",
                explanation="Allow",
                conditions=PolicyCondition(operations=[PolicyOperation.TOOL_EXECUTION]),
            ),
            PolicyRule(
                policy_id="R-DENY-100",
                name="Explicit Deny",
                priority=100,
                effect=PolicyOutcome.DENY,
                reason_code="EXPLICIT_DENY",
                explanation="Deny",
                conditions=PolicyCondition(
                    operations=[PolicyOperation.TOOL_EXECUTION],
                    tool_names=["danger_tool"],
                ),
            ),
        ],
    )
    conflict_engine = PolicyEngine(registry=PolicyRegistry(initial_policy_set=conflict_set))
    c_dec = conflict_engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=_owner(),
            server_id="srv1",
            tool_name="danger_tool",
        )
    )
    assert c_dec.outcome == PolicyOutcome.DENY
    assert c_dec.policy_id == "R-DENY-100"


def test_policy_config_loader_json_yaml_and_validation_rejects_bad_configs():
    valid_yaml = """
schema_version: "1.0"
policy_set_id: "yaml-policy-test"
version: "1.2.0"
default_protected_outcome: "DENY"
rules:
  - policy_id: "YAML-001"
    version: "1.2.0"
    name: "Allow echo"
    priority: 200
    effect: "ALLOW"
    reason_code: "ALLOW_ECHO"
    explanation: "Allow echo tool"
    conditions:
      operations: ["TOOL_EXECUTION"]
      tool_names: ["echo"]
"""
    ps = load_policy_set_from_text(valid_yaml, fmt="yaml")
    assert ps.policy_set_id == "yaml-policy-test"
    assert len(ps.rules) == 1

    # Duplicate policy_id rejected
    dup_json = json.dumps(
        {
            "schema_version": "1.0",
            "policy_set_id": "dup-set",
            "version": "1.0.0",
            "rules": [
                {
                    "policy_id": "DUP-1",
                    "name": "A",
                    "effect": "DENY",
                    "reason_code": "D1",
                    "explanation": "D1",
                },
                {
                    "policy_id": "DUP-1",
                    "name": "B",
                    "effect": "ALLOW",
                    "reason_code": "A1",
                    "explanation": "A1",
                },
            ],
        }
    )
    with pytest.raises(ValueError, match="Duplicate policy_id"):
        load_policy_set_from_text(dup_json, fmt="json")

    # Embedded secret rejected
    secret_key = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    secret_json = json.dumps(
        {
            "schema_version": "1.0",
            "policy_set_id": "sec-set",
            "version": "1.0.0",
            "description": f"Contains {secret_key}",
            "rules": [],
        }
    )
    with pytest.raises(ValueError, match="embedded secrets"):
        load_policy_set_from_text(secret_json, fmt="json")


def test_policy_engine_fails_closed_and_meets_latency_bounds():
    engine = PolicyEngine()
    latencies: list[float] = []
    for _ in range(100):
        dec = engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.TOOL_EXECUTION,
                principal=_owner(sudo=False),
                server_id="srv1",
                tool_name="echo",
                is_sensitive=False,
            )
        )
        assert dec.outcome == PolicyOutcome.ALLOW
        latencies.append(dec.latency_ms)

    latencies.sort()
    assert (sum(latencies) / len(latencies)) < 5.0
    assert latencies[95] < 10.0

    # Fail closed on internal error
    engine2 = PolicyEngine()
    engine2._check_hard_invariants = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom"))  # type: ignore[method-assign]
    err_dec = engine2.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=_owner(),
            server_id="srv1",
            tool_name="echo",
        )
    )
    assert err_dec.outcome == PolicyOutcome.DENY
    assert err_dec.reason_code == "POLICY_ENGINE_ERROR"
