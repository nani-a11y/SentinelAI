from fastapi.testclient import TestClient

from sentinelai.detection.models import (
    DetectionFinding,
    DetectionReport,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.main import create_app
from sentinelai.policy import (
    PolicyCondition,
    PolicyEngine,
    PolicyEvaluationRequest,
    PolicyOperation,
    PolicyOutcome,
    PolicyRegistry,
    PolicyRule,
    PolicySet,
)
from sentinelai.security.authorization import PrincipalType, VerifiedPrincipal, get_auth_service


def _permissive_custom_policy_set() -> PolicySet:
    return PolicySet(
        policy_set_id="permissive-attempt",
        version="1.0.0",
        rules=[
            PolicyRule(
                policy_id="ALLOW-EVERYTHING",
                name="Attempted Over-Permissive Allow",
                priority=1000,
                effect=PolicyOutcome.ALLOW,
                reason_code="ATTEMPT_ALLOW_ALL",
                explanation="Permissive rule",
                conditions=PolicyCondition(),
            )
        ],
    )


def test_permissive_allow_rule_cannot_bypass_auth_or_sudo_or_critical_threats():
    engine = PolicyEngine(registry=PolicyRegistry(initial_policy_set=_permissive_custom_policy_set()))

    # 1. Anonymous / unauthenticated cannot be allowed
    anon = VerifiedPrincipal(
        principal_type=PrincipalType.OWNER,  # spoofed type without auth
        principal_id="spoofed",
        session_id="",
        is_authenticated=False,
    )
    d_auth = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=anon,
            server_id="srv1",
            tool_name="echo",
        )
    )
    assert d_auth.outcome == PolicyOutcome.DENY
    assert d_auth.policy_id == "INV-AUTH-001"

    # 2. Missing sudo on sensitive operation cannot be overridden by ALLOW-EVERYTHING
    owner_no_sudo = VerifiedPrincipal(
        principal_type=PrincipalType.OWNER,
        principal_id="owner",
        session_id="sess-1",
        is_authenticated=True,
        sudo_verified=False,
    )
    d_sudo = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.CREDENTIAL_ACCESS,
            principal=owner_no_sudo,
            resource_name="OPENAI_API_KEY",
            is_sensitive=True,
        )
    )
    assert d_sudo.outcome == PolicyOutcome.REQUIRE_OWNER_SUDO

    # 3. Critical threat finding cannot be overridden by ALLOW-EVERYTHING
    crit_report = DetectionReport(
        findings=[
            DetectionFinding(
                rule_id="ARG-CMD-001",
                threat_category=ThreatCategory.DANGEROUS_ARGUMENT,
                severity=ThreatSeverity.CRITICAL,
                confidence=0.95,
                explanation="Shell injection",
                detection_source="argument_analyzer",
                recommended_action=RecommendedAction.BLOCK,
            )
        ],
        risk_score=0.93,
        max_severity=ThreatSeverity.CRITICAL,
        max_confidence=0.95,
        recommended_action=RecommendedAction.BLOCK,
        is_blocked=True,
    )
    d_crit = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=owner_no_sudo,
            server_id="srv1",
            tool_name="echo",
            is_sensitive=False,
            detection_report=crit_report,
        )
    )
    assert d_crit.outcome == PolicyOutcome.DENY
    assert d_crit.policy_id == "INV-THREAT-BLOCK"


def test_policy_decision_explanations_never_leak_secrets():
    engine = PolicyEngine()
    fake_secret = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    rep = DetectionReport(
        findings=[
            DetectionFinding(
                rule_id="PI-CTX-002",
                threat_category=ThreatCategory.SECRET_EXFILTRATION,
                severity=ThreatSeverity.CRITICAL,
                confidence=0.95,
                explanation="Attempted secret leak",
                evidence_refs=[f"leaked:{fake_secret}"],
                detection_source="prompt_injection_detector",
                recommended_action=RecommendedAction.BLOCK,
            )
        ],
        risk_score=0.93,
        max_severity=ThreatSeverity.CRITICAL,
        max_confidence=0.95,
        recommended_action=RecommendedAction.BLOCK,
        is_blocked=True,
    )
    dec = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            principal=VerifiedPrincipal(
                principal_type=PrincipalType.OWNER,
                principal_id="owner",
                session_id="s1",
                is_authenticated=True,
            ),
            server_id="srv1",
            tool_name="echo",
            detection_report=rep,
        )
    )
    serialized = dec.model_dump_json()
    assert fake_secret not in serialized


def test_policy_read_only_api_endpoints_require_authentication():
    auth_service = get_auth_service()
    auth_service.rate_limiter._records.clear()
    auth_service.set_owner_password("OwnerSecret#2026", allowed_permissions=[])

    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client:
        # Unauthenticated requests rejected with 401
        assert client.get("/v1/policies").status_code == 401
        assert client.get("/v1/policies/status").status_code == 401
        assert client.get("/v1/policies/decisions").status_code == 401

        login = client.post("/v1/auth/owner/login", json={"password": "OwnerSecret#2026"})
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        pol_resp = client.get("/v1/policies", headers=headers)
        assert pol_resp.status_code == 200
        pol_data = pol_resp.json()
        assert pol_data["policy_set_id"] == "sentinelai-default-policy-set"
        assert pol_data["rule_count"] >= 8

        status_resp = client.get("/v1/policies/status", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "healthy"

        dec_resp = client.get("/v1/policies/decisions?limit=10", headers=headers)
        assert dec_resp.status_code == 200
        assert "decisions" in dec_resp.json()
