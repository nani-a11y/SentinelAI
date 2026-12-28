# SentinelAI Agent Integration Layer (Phase 5)

## Overview

Phase 5 adds a secure Agent Integration Layer under `src/sentinelai/agents/` and authenticated management routes under `src/sentinelai/api/routes/agents.py`. All external AI agents connect through SentinelAI's MCP Gateway (`/mcp/`), ensuring authentication, Threat Detection (Phase 3), Centralized Policy Engine (Phase 4), authorization, step-up confirmation, and output inspection remain enforced.

## Supported Integrations

| Integration | Status | Notes |
|---|---|---|
| **Generic MCP Clients** (`Streamable HTTP`) | **Fully Implemented & Tested** | Standard MCP `initialize`, `tools/list`, `tools/call`, `resources/read` over `/mcp/` with `Authorization: Bearer <token>`. |
| **Python MCP Client** (`GenericMCPAgentClient`) | **Fully Implemented & Tested** | Async Python client in `src/sentinelai/agents/adapters.py` using official `mcp.ClientSession` and bounded `AgentConnectionManager`. |
| **LangChain Tool Adapter** (`LangChainToolAdapter`) | **Optional Adapter (Implemented & Tested)** | Lightweight, dependency-free wrapper over `GenericMCPAgentClient` preserving agent identity, confirmation tokens, and gateway boundaries. |
| **LangGraph / AutoGen / CrewAI** | **Compatible via Generic MCP / Planned** | Compatible via standard MCP Streamable HTTP; dedicated framework-specific adapters are deferred. |

## Agent Registration & Identity

Agent identity extends `AuthService` (`src/sentinelai/security/authorization.py`):
- **Registration** (`POST /v1/agents/register`, Owner-only): issues a one-time cryptographic bearer token `agent:<agent_id>.<secret>`, stored as an HMAC-SHA256 digest. Raw tokens are never stored or returned again.
- **Scopes**: strictly resource-specific (e.g., `credentials:read:OPENAI_API_KEY`). Wildcards are rejected.
- **Lifecycle**:
  - `GET /v1/agents`: list registered agents (Owner-only, no secrets).
  - `GET /v1/agents/{agent_id}`: registration status, expiry, and connection health (Owner or self).
  - `POST /v1/agents/{agent_id}/rotate`: issues a new token and immediately invalidates the prior token (Owner-only).
  - `POST /v1/agents/{agent_id}/revoke`: sets status to `revoked` and clears the digest (Owner-only).
  - `GET /v1/agents/{agent_id}/capabilities`: returns non-quarantined, permitted tools (Owner or self).
  - `GET /v1/agents/{agent_id}/client-config`: returns synthetic client config (Owner or self).

## Generic MCP Client Configuration (Synthetic Example)

```json
{
  "transport": "streamable_http",
  "mcpServers": {
    "sentinelai": {
      "url": "http://127.0.0.1:8000/mcp/",
      "headers": {
        "Authorization": "Bearer <SENTINELAI_AGENT_TOKEN>"
      }
    }
  }
}
```

## Python Client Example

```python
from sentinelai.agents import AgentConnectionConfig, GenericMCPAgentClient

cfg = AgentConnectionConfig(
    agent_id="research-agent",
    gateway_url="http://127.0.0.1:8000/mcp/",
    timeout_seconds=10.0,
)
client = GenericMCPAgentClient(cfg, bearer_token="<SENTINELAI_AGENT_TOKEN>")
await client.connect()
tools = await client.list_gateway_tools()
result = await client.invoke_tool("calculator", {"expr": "2 + 2"})
await client.disconnect()
```

## Connection Lifecycle & Error Handling

- `AgentConnectionManager` enforces bounded concurrency (`max_connections_per_agent=4`, `max_total_connections=64`).
- `GenericMCPAgentClient` enforces `timeout_seconds` (`0.1 < t <= 60.0`), disables HTTP redirects (`follow_redirects=False`), ignores proxy env (`trust_env=False`), and never logs `Authorization` or `X-Sentinel-Confirm-Token` headers.
- Sensitive operations still require per-invocation `X-Sentinel-Confirm-Token` issued by the verified Owner via `POST /v1/auth/agent/confirm`.

## Known Limitations

- Agent registrations and connection states are stored in-memory per process; multi-worker persistence is deferred.
- `stdio` transport is supported for SentinelAI-to-upstream servers (`UpstreamMCPManager`); external agents connect to SentinelAI via Streamable HTTP (`/mcp/`).
