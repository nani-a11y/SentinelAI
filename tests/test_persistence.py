import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import update

from sentinelai.config import Settings, get_settings
from sentinelai.database import close_db_engine, get_session_factory
from sentinelai.main import create_app
from sentinelai.monitoring.models import (
    AlertStatus,
    AuditEvent,
    AuditOutcome,
    AuditSeverity,
    SecurityAlert,
)
from sentinelai.persistence import (
    AuditEventRecord,
    PersistenceRepository,
    PersistenceWorker,
)
from sentinelai.policy import PolicyEvaluationRequest, PolicyOperation, PolicyOutcome
from sentinelai.policy.defaults import build_default_policy_set
from sentinelai.policy.engine import PolicyEngine
from sentinelai.security.authorization import AuthService, PrincipalType, VerifiedPrincipal


@pytest.fixture(autouse=True)
async def reset_db_and_settings(monkeypatch, tmp_path: Path):
    db_file = tmp_path / "test_phase9.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    get_settings.cache_clear()
    await close_db_engine()
    yield
    await close_db_engine()
    get_settings.cache_clear()


def test_alembic_upgrade_and_downgrade_migrations(monkeypatch, tmp_path: Path):
    db_file = tmp_path / "alembic_test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    get_settings.cache_clear()

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


async def test_persistence_repository_audit_chain_alerts_policies_and_agents():
    repo = PersistenceRepository()
    await repo.init_schema_for_testing()

    # 1. Audit events & hash chain verification
    e1 = await repo.persist_audit_event(
        AuditEvent(
            event_id="evt-p9-1",
            event_type="auth_login_success",
            severity=AuditSeverity.INFO,
            outcome=AuditOutcome.ALLOWED,
            actor_id="owner",
            metadata={"source": "test"},
        )
    )
    e2 = await repo.persist_audit_event(
        AuditEvent(
            event_id="evt-p9-2",
            event_type="tool_blocked",
            severity=AuditSeverity.HIGH,
            outcome=AuditOutcome.BLOCKED,
            actor_id="agent-1",
            target="read_credentials",
        )
    )
    assert e1.sequence_number == 1 and e1.prev_hash == "GENESIS"
    assert e2.sequence_number == 2 and e2.prev_hash == e1.record_hash

    # Idempotent duplicate event_id
    dup = await repo.persist_audit_event(
        AuditEvent(event_id="evt-p9-1", event_type="auth_login_success")
    )
    assert dup.sequence_number == 1

    ver_ok = await repo.verify_audit_chain()
    assert ver_ok.valid is True
    assert ver_ok.checked_records == 2

    # Tamper with row 1 in DB -> verify_audit_chain detects tampering
    factory = get_session_factory()
    async with factory() as session:
        async with session.begin():
            await session.execute(
                update(AuditEventRecord)
                .where(AuditEventRecord.sequence_number == 1)
                .values(actor_id="tampered")
            )
    ver_bad = await repo.verify_audit_chain()
    assert ver_bad.valid is False
    assert ver_bad.broken_sequence == 1

    # 2. Alerts persistence
    al = SecurityAlert(
        alert_id="alt-p9-1",
        rule_id="MON-THREAT-001",
        title="Threat",
        severity=AuditSeverity.HIGH,
        description="Blocked",
        actor_id="agent-1",
        status=AlertStatus.OPEN,
    )
    await repo.upsert_alert(al)
    al.status = AlertStatus.RESOLVED
    al.resolved_by = "owner"
    await repo.upsert_alert(al)

    # 3. Policy set & decision persistence
    default_ps = build_default_policy_set()
    await repo.save_policy_set(default_ps, activate=True)
    loaded_ps = await repo.get_active_policy_set()
    assert loaded_ps is not None
    assert loaded_ps.policy_set_id == default_ps.policy_set_id

    dec = PolicyEngine().evaluate(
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
        )
    )
    await repo.persist_policy_decision(dec)

    # 4. Agent persistence (digest only, never raw token)
    await repo.upsert_agent(
        {
            "agent_id": "agent-db-1",
            "name": "DB Agent",
            "description": "Persisted",
            "framework": "generic_mcp",
            "status": "active",
            "secret_digest": "hmac-sha256-digest-only",
            "scoped_permissions": ["credentials:read:OPENAI_API_KEY"],
            "created_at": 1700000000.0,
            "expires_at": 1800000000.0,
        }
    )
    agents = await repo.list_agents()
    assert len(agents) == 1
    assert agents[0]["agent_id"] == "agent-db-1"


async def test_concurrent_persistence_and_worker_drain():
    repo = PersistenceRepository()
    await repo.init_schema_for_testing()

    worker = PersistenceWorker(maxsize=100)
    worker.start()

    for i in range(15):
        ev = AuditEvent(
            event_id=f"evt-conc-{i}",
            event_type="concurrent_event",
            severity=AuditSeverity.INFO,
            outcome=AuditOutcome.ALLOWED,
            actor_id=f"actor-{i % 3}",
        )
        ok = worker.enqueue(lambda e=ev: repo.persist_audit_event(e))
        assert ok is True

    await worker.stop(timeout_seconds=5.0)
    ver = await repo.verify_audit_chain()
    assert ver.valid is True
    assert ver.checked_records == 15


def test_persistent_auth_signing_key_across_restarts(monkeypatch):
    monkeypatch.setenv("AUTH_SIGNING_KEY", "unit-test-persistent-signing-key-32bytes")
    get_settings.cache_clear()

    auth1 = AuthService()
    token = auth1.register_external_agent(
        "agent-persist",
        scoped_permissions=["credentials:read:OPENAI_API_KEY"],
    )
    with auth1._lock:
        saved_record = dict(auth1._external_agents["agent-persist"])

    # Simulate process restart with same AUTH_SIGNING_KEY and hydrated agent record
    auth2 = AuthService()
    with auth2._lock:
        auth2._external_agents["agent-persist"] = saved_record

    principal = auth2.authenticate_bearer_token(token)
    assert principal.is_authenticated is True
    assert principal.principal_id == "agent-persist"


def test_health_and_ready_endpoints_do_not_leak_db_internals(monkeypatch):
    # Point at unreachable SQLite / invalid directory path
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:////nonexistent_dir_p9/missing.db")
    get_settings.cache_clear()

    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client:
        health = client.get("/health")
        assert health.status_code == 200
        h_data = health.json()
        assert h_data["status"] == "degraded"
        assert "nonexistent_dir_p9" not in str(h_data)

        ready = client.get("/ready")
        assert ready.status_code == 503
        assert ready.json() == {"status": "not_ready", "database": "unavailable"}


def test_production_config_warns_on_insecure_defaults():
    s = Settings(
        environment="production",
        public_domain="api.example.com",
        allowed_hosts=["api.example.com"],
        cors_origins=["https://example.com"],
        database_url="postgresql+asyncpg://postgres:postgres@localhost:5432/sentinelai",
        forwarded_allow_ips="*",
        auth_signing_key=None,
    )
    warnings = s.validate_persistence_security()
    assert any("DATABASE_URL" in w for w in warnings)
    assert any("FORWARDED_ALLOW_IPS" in w for w in warnings)
    assert any("AUTH_SIGNING_KEY" in w for w in warnings)


def test_fastapi_app_restart_persists_events_alerts_policies_agents_and_sessions(
    monkeypatch, tmp_path: Path
):
    from sentinelai.monitoring.service import get_monitoring_service
    from sentinelai.policy.engine import get_policy_engine
    from sentinelai.security.authorization import get_auth_service

    db_file = tmp_path / "restart_e2e.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    monkeypatch.setenv("AUTH_SIGNING_KEY", "restart-e2e-persistent-signing-key-32bytes")
    get_settings.cache_clear()

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(cfg, "head")

    auth = get_auth_service()
    auth._signing_key = (
        __import__("hashlib").sha256(b"restart-e2e-persistent-signing-key-32bytes").digest()
    )
    auth.set_owner_password("Restart-Pass-12345!")

    monitoring = get_monitoring_service()
    monitoring.clear()
    policy_engine = get_policy_engine()
    policy_engine.registry.reset_to_default()

    # Lifespan 1: create sessions (one active, one logged out), agent, events + alert, policy decision
    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client1:
        ready1 = client1.get("/ready")
        assert ready1.status_code == 200

        sess1 = auth.login_owner("Restart-Pass-12345!", client_id="restart-test")
        sess2 = auth.login_owner("Restart-Pass-12345!", client_id="restart-test")
        assert sess1 is not None and sess2 is not None
        active_token = sess1["access_token"]
        revoked_token = sess2["access_token"]
        assert auth.logout_owner(revoked_token) == sess2["session_id"]

        agent_token = auth.register_external_agent(
            "restart-agent-1",
            scoped_permissions=["credentials:read:OPENAI_API_KEY"],
        )

        # Trigger 3 blocked events to generate a deterministic alert
        for idx in range(3):
            monitoring.record_event(
                event_id=f"evt-restart-{idx}",
                event_type="prompt_injection_blocked",
                severity=AuditSeverity.HIGH,
                outcome=AuditOutcome.BLOCKED,
                actor_id="restart-agent-1",
                target="read_credentials",
            )

        policy_engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.TOOL_EXECUTION,
                principal=VerifiedPrincipal(
                    principal_type=PrincipalType.OWNER,
                    principal_id="owner",
                    session_id=sess1["session_id"],
                    is_authenticated=True,
                ),
                server_id="srv-restart",
                tool_name="echo",
            )
        )

    # Simulate cold process restart by clearing all in-memory singletons
    monitoring.clear()
    policy_engine.registry.reset_to_default()
    with auth._lock:
        auth._sessions.clear()
        auth._revoked_sessions.clear()
        auth._external_agents.clear()

    # Lifespan 2: verify hydration from SQLite restores everything accurately
    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client2:
        ready2 = client2.get("/ready")
        assert ready2.status_code == 200

        total_ev, events = monitoring.query_events(limit=20, offset=0)
        assert total_ev >= 3
        assert any(ev.event_id == "evt-restart-0" for ev in events)
        assert monitoring.verify_integrity().valid is True

        alerts = monitoring.list_alerts(limit=20)
        assert len(alerts) >= 1

        decisions = policy_engine.registry.list_decisions(limit=20)
        assert any(d.target == "srv-restart/echo" for d in decisions)

        assert auth.authenticate_bearer_token(active_token).is_authenticated is True
        assert auth.authenticate_bearer_token(revoked_token).is_authenticated is False
        agent_principal = auth.authenticate_bearer_token(agent_token)
        assert agent_principal.is_authenticated is True
        assert agent_principal.principal_id == "restart-agent-1"
