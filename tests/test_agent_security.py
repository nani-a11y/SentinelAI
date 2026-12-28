import time

from fastapi.testclient import TestClient

from sentinelai.main import create_app
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    get_auth_service,
    get_protected_resource_store,
)


def _mcp_call(
    client: TestClient,
    tool_name: str,
    arguments: dict,
    *,
    headers: dict[str, str],
) -> str:
    resp = client.post(
        "/mcp/",
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            **headers,
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    return resp.json()["result"]["content"][0]["text"]


def test_agent_impersonation_cross_agent_isolation_and_token_non_transferability():
    auth = get_auth_service()
    auth.rate_limiter._records.clear()
    auth.set_owner_password("OwnerSecret#2026", allowed_permissions=[])
    store = get_protected_resource_store()
    store.put_resource("AGENT_A_SECRET", "secret-alpha-111")
    store.put_resource("AGENT_B_SECRET", "secret-beta-222")

    token_a = auth.register_external_agent(
        "agent-a",
        scoped_permissions=["credentials:read:AGENT_A_SECRET"],
    )
    token_b = auth.register_external_agent(
        "agent-b",
        scoped_permissions=["credentials:read:AGENT_B_SECRET"],
    )

    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client:
        login = client.post("/v1/auth/owner/login", json={"password": "OwnerSecret#2026"})
        owner_token = login.json()["access_token"]

        # Issue confirmation token strictly for agent-a + AGENT_A_SECRET
        conf_resp = client.post(
            "/v1/auth/agent/confirm",
            headers={"Authorization": f"Bearer {owner_token}"},
            json={
                "agent_id": "agent-a",
                "resource_type": "credentials",
                "resource_name": "AGENT_A_SECRET",
                "action": "read",
            },
        )
        assert conf_resp.status_code == 200
        confirm_a = conf_resp.json()["confirm_token"]

        # 1. Agent B cannot use Agent A's confirmation token
        res_cross_conf = _mcp_call(
            client,
            "read_credentials",
            {"resource_name": "AGENT_A_SECRET"},
            headers={
                "Authorization": f"Bearer {token_b}",
                "X-Sentinel-Confirm-Token": confirm_a,
            },
        )
        assert res_cross_conf == UNAUTHORIZED_CREDENTIAL_MESSAGE
        assert "secret-alpha-111" not in res_cross_conf

        # 2. Agent A cannot read Agent B's secret even with confirmation for A
        res_cross_res = _mcp_call(
            client,
            "read_credentials",
            {"resource_name": "AGENT_B_SECRET"},
            headers={
                "Authorization": f"Bearer {token_a}",
                "X-Sentinel-Confirm-Token": confirm_a,
            },
        )
        assert res_cross_res == UNAUTHORIZED_CREDENTIAL_MESSAGE
        assert "secret-beta-222" not in res_cross_res

        # 3. Cross-agent API status/capabilities inspection blocked (403)
        assert (
            client.get(
                "/v1/agents/agent-b",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/v1/agents/agent-b/capabilities",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 403
        )

        # 4. External agent cannot register/revoke/rotate agents (403)
        assert (
            client.post(
                "/v1/agents/register",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"agent_id": "rogue-agent"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/agents/agent-b/revoke",
                headers={"Authorization": f"Bearer {token_a}"},
            ).status_code
            == 403
        )

        # 5. Agent A can read its own confirmed secret once; replay is rejected
        ok_a = _mcp_call(
            client,
            "read_credentials",
            {"resource_name": "AGENT_A_SECRET"},
            headers={
                "Authorization": f"Bearer {token_a}",
                "X-Sentinel-Confirm-Token": confirm_a,
            },
        )
        assert ok_a == "secret-alpha-111"

        replay_a = _mcp_call(
            client,
            "read_credentials",
            {"resource_name": "AGENT_A_SECRET"},
            headers={
                "Authorization": f"Bearer {token_a}",
                "X-Sentinel-Confirm-Token": confirm_a,
            },
        )
        assert replay_a == UNAUTHORIZED_CREDENTIAL_MESSAGE


def test_revoked_and_expired_agent_tokens_rejected():
    auth = get_auth_service()
    # Expired token
    tok_exp = auth.register_external_agent(
        "agent-exp",
        scoped_permissions=["credentials:read:OPENAI_API_KEY"],
        ttl_seconds=1,
    )
    with auth._lock:
        auth._external_agents["agent-exp"]["expires_at"] = time.time() - 5
    assert not auth.authenticate_bearer_token(tok_exp).is_authenticated

    # Revoked token
    tok_rev = auth.register_external_agent(
        "agent-rev",
        scoped_permissions=["credentials:read:OPENAI_API_KEY"],
    )
    assert auth.authenticate_bearer_token(tok_rev).is_authenticated
    assert auth.revoke_external_agent("agent-rev") is True
    assert not auth.authenticate_bearer_token(tok_rev).is_authenticated

    # Forged / unregistered agent token
    assert not auth.authenticate_bearer_token("agent:ghost.forged-secret").is_authenticated
