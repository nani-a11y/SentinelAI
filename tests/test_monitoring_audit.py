import concurrent.futures
import json
from pathlib import Path
import pytest

from sentinelai.monitoring import (
    AlertStatus,
    AuditOutcome,
    AuditSeverity,
    DurableAuditLog,
    SecurityAlertManager,
    SecurityMonitoringService,
)


def test_durable_audit_log_hash_chaining_and_tamper_detection(tmp_path: Path):
    log_file = tmp_path / "audit.jsonl"
    log = DurableAuditLog(log_path=log_file)
    svc = SecurityMonitoringService(audit_log=log)

    e1 = svc.record_event(
        event_type="auth_login_success",
        severity=AuditSeverity.INFO,
        outcome=AuditOutcome.ALLOWED,
        actor_id="owner",
        metadata={"ip": "127.0.0.1"},
    )
    e2 = svc.record_event(
        event_type="tool_blocked",
        severity=AuditSeverity.HIGH,
        outcome=AuditOutcome.BLOCKED,
        actor_id="agent-1",
        target="read_credentials",
        policy_decision_id="INV-AUTH-001",
        threat_category="secrets",
    )
    assert e1 is not None and e2 is not None
    assert e1.sequence_number == 1 and e1.prev_hash == "GENESIS"
    assert e2.sequence_number == 2 and e2.prev_hash == e1.record_hash

    ver_ok = svc.verify_integrity()
    assert ver_ok.valid is True
    assert ver_ok.checked_records == 2

    # Reload from disk into fresh instance
    reloaded = DurableAuditLog(log_path=log_file)
    assert reloaded.verify_integrity().valid is True

    # Tamper with record 1 on disk -> integrity check must detect tampering
    lines = log_file.read_text(encoding="utf-8").splitlines()
    rec1 = json.loads(lines[0])
    rec1["actor_id"] = "tampered-actor"
    lines[0] = json.dumps(rec1)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tamper_res = reloaded.verify_integrity()
    assert tamper_res.valid is False
    assert tamper_res.broken_sequence == 1
    assert "tampering" in tamper_res.reason.lower()


def test_secret_redaction_log_injection_and_duplicate_handling():
    svc = SecurityMonitoringService(audit_log=DurableAuditLog())
    fake_key = "sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
    ev = svc.record_event(
        event_type="secret_probe\r\nFAKE_LOG_LINE",
        severity=AuditSeverity.HIGH,
        outcome=AuditOutcome.BLOCKED,
        actor_id="agent\nspoof",
        metadata={"api_key": fake_key, "nested": {"note": f"leaked {fake_key}"}},
        event_id="fixed-evt-id-1",
    )
    assert ev is not None
    assert "\n" not in ev.event_type and "\r" not in ev.event_type
    assert "\n" not in ev.actor_id
    serialized = ev.model_dump_json()
    assert fake_key not in serialized

    # Duplicate event_id ignored
    dup = svc.record_event(
        event_type="secret_probe",
        severity=AuditSeverity.HIGH,
        outcome=AuditOutcome.BLOCKED,
        event_id="fixed-evt-id-1",
    )
    assert dup is None


def test_storage_failure_degrades_safely_without_crashing(tmp_path: Path):
    # Point log_path at a directory so file open raises IsADirectoryError/PermissionError
    bad_path = tmp_path / "dir_as_file"
    bad_path.mkdir()
    log = DurableAuditLog(log_path=bad_path)
    svc = SecurityMonitoringService(audit_log=log)

    ev = svc.record_event(
        event_type="policy_violation",
        severity=AuditSeverity.HIGH,
        outcome=AuditOutcome.BLOCKED,
        actor_id="agent-x",
    )
    assert ev is not None
    assert log.storage_degraded is True
    # Event is still queryable in memory
    assert svc.get_event(ev.event_id) is not None


def test_concurrent_event_writes_preserve_chain(tmp_path: Path):
    log = DurableAuditLog(log_path=tmp_path / "concurrent.jsonl")
    svc = SecurityMonitoringService(audit_log=log)

    def write_one(i: int):
        return svc.record_event(
            event_type="concurrent_check",
            severity=AuditSeverity.INFO,
            outcome=AuditOutcome.ALLOWED,
            actor_id=f"actor-{i % 4}",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(write_one, range(40)))

    assert len(results) == 40
    ver = svc.verify_integrity()
    assert ver.valid is True
    assert ver.checked_records == 40


def test_alert_thresholds_deduplication_lifecycle_and_cooldown():
    mgr = SecurityAlertManager(window_seconds=300, repeat_threshold=3, cooldown_seconds=300)
    svc = SecurityMonitoringService(audit_log=DurableAuditLog(), alert_manager=mgr)

    # 2 auth failures -> below threshold (no alert)
    for _ in range(2):
        svc.record_event(
            event_type="auth_login_failed",
            severity=AuditSeverity.MEDIUM,
            outcome=AuditOutcome.DENIED,
            actor_id="bad-actor",
        )
    assert len(svc.list_alerts()) == 0

    # 3rd and 4th auth failures -> 1 deduplicated OPEN alert with occurrence_count=2
    svc.record_event(
        event_type="auth_login_failed",
        severity=AuditSeverity.MEDIUM,
        outcome=AuditOutcome.DENIED,
        actor_id="bad-actor",
    )
    svc.record_event(
        event_type="auth_login_failed",
        severity=AuditSeverity.MEDIUM,
        outcome=AuditOutcome.DENIED,
        actor_id="bad-actor",
    )
    alerts = svc.list_alerts(status=AlertStatus.OPEN)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "MON-AUTH-001"
    assert alert.occurrence_count == 2

    ack = svc.acknowledge_alert(alert.alert_id, actor_id="owner")
    assert ack is not None and ack.status == AlertStatus.ACKNOWLEDGED

    res = svc.resolve_alert(alert.alert_id, actor_id="owner", note="Blocked IP")
    assert res is not None and res.status == AlertStatus.RESOLVED

    # Cooldown suppresses immediate re-alerting after resolution
    svc.record_event(
        event_type="auth_login_failed",
        severity=AuditSeverity.MEDIUM,
        outcome=AuditOutcome.DENIED,
        actor_id="bad-actor",
    )
    assert len(svc.list_alerts(status=AlertStatus.OPEN)) == 0


def test_allow_and_deny_decisions_emit_valid_audit_chain():
    from sentinelai.monitoring.service import get_monitoring_service
    from sentinelai.policy import get_policy_engine
    from sentinelai.policy.models import PolicyEvaluationRequest, PolicyOperation
    from sentinelai.security.authorization import PrincipalType, VerifiedPrincipal
    from sentinelai.security.tools import get_tool_authorizer

    svc = get_monitoring_service()
    svc.clear()

    # 1. Clean ALLOWED tool authorization
    authz = get_tool_authorizer().authorize(
        tool_name="calculator",
        arguments={"expr": "2 + 2"},
        verified_principal=VerifiedPrincipal(
            principal_type=PrincipalType.OWNER,
            principal_id="owner",
            is_authenticated=True,
        ),
    )
    assert authz.is_authorized is True

    # 2. PolicyEngine ALLOW and DENY decisions
    engine = get_policy_engine()
    allow_dec = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.TOOL_EXECUTION,
            action="execute",
            tool_name="calculator",
            principal=VerifiedPrincipal(
                principal_type=PrincipalType.OWNER,
                principal_id="owner",
                session_id="sess-audit-test",
                is_authenticated=True,
                scoped_permissions=["tools:execute:calculator", "tools:call:calculator"],
            ),
        )
    )
    assert allow_dec.is_allowed is True

    deny_dec = engine.evaluate(
        PolicyEvaluationRequest(
            operation=PolicyOperation.CREDENTIAL_ACCESS,
            action="read",
            resource_name="OPENAI_API_KEY",
            principal=VerifiedPrincipal(),
        )
    )
    assert deny_dec.is_allowed is False

    total, events = svc.query_events(limit=20, offset=0)
    assert total >= 3
    event_types = {e.event_type for e in events}
    assert "tool_authorized" in event_types
    assert "policy_allow" in event_types
    assert "policy_deny" in event_types

    integrity = svc.verify_integrity()
    assert integrity.valid is True
    assert integrity.checked_records == total


def test_benign_allowed_events_do_not_inflate_total_incidents():
    from sentinelai.security.events import emit_security_event, get_event_store

    store = get_event_store()
    store.clear()
    emit_security_event(
        event_type="benign_allowed_check",
        severity="LOW",
        action="ALLOWED",
        risk_score=0.0,
    )
    emit_security_event(
        event_type="real_threat_blocked",
        severity="HIGH",
        action="BLOCKED",
        risk_score=0.9,
    )
    metrics = store.get_metrics()
    assert metrics["total_incidents"] == 1


@pytest.mark.asyncio
async def test_mcp_early_return_denials_and_missing_paths_are_audited():
    from types import SimpleNamespace
    from sentinelai.mcp.gateway import create_mcp_server
    from sentinelai.monitoring.service import get_monitoring_service

    svc = get_monitoring_service()
    svc.clear()

    mcp = create_mcp_server()
    anon_ctx = SimpleNamespace(headers=None, request_context=SimpleNamespace(request=None))

    # Access underlying registered tool functions cleanly
    tools = {t.name: t.fn for t in mcp._tool_manager.list_tools()}

    res_servers = tools["list_upstream_servers"](ctx=anon_ctx)
    assert "not authorized" in res_servers.lower()

    res_tools = tools["list_upstream_tools"](server_id="unknown-srv", ctx=anon_ctx)
    assert "not authorized" in res_tools.lower()

    res_call = await tools["call_upstream_tool"](
        server_id="unknown-srv", tool_name="missing-tool", arguments={}, ctx=anon_ctx
    )
    assert "not authorized" in res_call.lower()

    res_read = await tools["read_upstream_resource"](
        server_id="unknown-srv", uri="sentinelai://missing", ctx=anon_ctx
    )
    assert "not authorized" in res_read.lower()

    from sentinelai.security.authorization import get_auth_service

    auth = get_auth_service()
    agent_token = auth.register_external_agent(
        "audit-check-agent",
        scoped_permissions=["credentials:read:OPENAI_API_KEY"],
    )
    auth_ctx = SimpleNamespace(
        headers={"authorization": f"Bearer {agent_token}"},
        request_context=SimpleNamespace(request=None),
    )
    res_auth_call = await tools["call_upstream_tool"](
        server_id="unknown-srv", tool_name="missing-tool", arguments={}, ctx=auth_ctx
    )
    assert "unknown" in res_auth_call.lower()

    res_auth_read = await tools["read_upstream_resource"](
        server_id="unknown-srv", uri="sentinelai://missing", ctx=auth_ctx
    )
    assert "not authorized" in res_auth_read.lower()

    total, events = svc.query_events(limit=20, offset=0)
    assert total == 7
    types = [e.event_type for e in events]
    assert "mcp_upstream_servers_denied" in types
    assert "mcp_upstream_tools_denied" in types
    assert "mcp_upstream_tool_denied" in types
    assert "mcp_upstream_resource_denied" in types
    assert "mcp_upstream_tool_unknown" in types
    assert "mcp_upstream_resource_missing" in types
    assert svc.verify_integrity().valid is True
