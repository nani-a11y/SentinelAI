from fastapi.testclient import TestClient

from sentinelai.main import create_app
from sentinelai.monitoring import AlertStatus, get_monitoring_service
from sentinelai.security.authorization import get_auth_service
from sentinelai.security.events import emit_security_event


def test_monitoring_endpoints_enforce_owner_only_and_support_filtering_and_alerts():
    auth = get_auth_service()
    auth.rate_limiter._records.clear()
    auth.set_owner_password("OwnerSecret#2026", allowed_permissions=[])
    agent_token = auth.register_external_agent(
        "mon-test-agent",
        scoped_permissions=["credentials:read:OPENAI_API_KEY"],
    )

    mon = get_monitoring_service()
    mon.clear()

    # Emit events through existing Phase 1-5 bridge
    emit_security_event(
        event_type="external_agent_revoked_access",
        severity="CRITICAL",
        action="BLOCKED",
        risk_score=0.95,
        details={"agent_id": "mon-test-agent", "reason": "revoked"},
    )
    emit_security_event(
        event_type="upstream_tool_executed",
        severity="LOW",
        action="ALLOWED",
        risk_score=0.0,
        details={"principal_id": "owner", "tool_name": "echo"},
    )

    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client:
        # Unauthenticated -> 401
        assert client.get("/v1/monitoring/events").status_code == 401
        assert client.get("/v1/monitoring/alerts").status_code == 401
        assert client.get("/v1/monitoring/summary").status_code == 401
        assert client.get("/v1/monitoring/integrity").status_code == 401

        # External agent -> 403
        agent_headers = {"Authorization": f"Bearer {agent_token}"}
        assert client.get("/v1/monitoring/events", headers=agent_headers).status_code == 403
        assert client.get("/v1/monitoring/alerts", headers=agent_headers).status_code == 403
        assert client.get("/v1/monitoring/summary", headers=agent_headers).status_code == 403

        # Owner -> 200
        login = client.post("/v1/auth/owner/login", json={"password": "OwnerSecret#2026"})
        assert login.status_code == 200
        owner_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # Filter events by severity=CRITICAL
        ev_resp = client.get(
            "/v1/monitoring/events?severity=CRITICAL&limit=10&offset=0",
            headers=owner_headers,
        )
        assert ev_resp.status_code == 200
        ev_data = ev_resp.json()
        assert ev_data["total"] >= 1
        first_id = ev_data["events"][0]["event_id"]

        # Single event lookup
        one_resp = client.get(f"/v1/monitoring/events/{first_id}", headers=owner_headers)
        assert one_resp.status_code == 200
        assert one_resp.json()["event_id"] == first_id

        # Invalid timestamp rejected (422)
        bad_ts = client.get(
            "/v1/monitoring/events?start_time=not-a-timestamp",
            headers=owner_headers,
        )
        assert bad_ts.status_code == 422

        # Integrity verification
        int_resp = client.get("/v1/monitoring/integrity", headers=owner_headers)
        assert int_resp.status_code == 200
        assert int_resp.json()["valid"] is True

        # Alerts lifecycle (acknowledge & resolve)
        al_resp = client.get("/v1/monitoring/alerts?status=OPEN", headers=owner_headers)
        assert al_resp.status_code == 200
        alerts = al_resp.json()["alerts"]
        assert len(alerts) >= 1
        alert_id = alerts[0]["alert_id"]

        # External agent cannot acknowledge or resolve alerts
        assert (
            client.post(
                f"/v1/monitoring/alerts/{alert_id}/acknowledge",
                headers=agent_headers,
            ).status_code
            == 403
        )

        ack_resp = client.post(
            f"/v1/monitoring/alerts/{alert_id}/acknowledge",
            headers=owner_headers,
        )
        assert ack_resp.status_code == 200
        assert ack_resp.json()["status"] == AlertStatus.ACKNOWLEDGED.value

        res_resp = client.post(
            f"/v1/monitoring/alerts/{alert_id}/resolve",
            headers=owner_headers,
            json={"resolution_note": "Verified revocation enforced"},
        )
        assert res_resp.status_code == 200
        assert res_resp.json()["status"] == AlertStatus.RESOLVED.value

        sum_resp = client.get("/v1/monitoring/summary", headers=owner_headers)
        assert sum_resp.status_code == 200
        assert sum_resp.json()["integrity_valid"] is True
