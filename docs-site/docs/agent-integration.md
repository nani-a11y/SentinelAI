# Agent Integration (MCP)

External AI agents connect to SentinelAI over MCP Streamable HTTP (`/mcp/`), keeping authentication, threat detection, policy evaluation, and output inspection enforced on the server.

## Supported Integrations

| Integration | Status | Notes |
|---|---|---|
| **Generic MCP Clients (Streamable HTTP)** | `Implemented` | Standard MCP `initialize`, `tools/list`, `tools/call`, `resources/read` over `/mcp/` |
| **Python Client (`GenericMCPAgentClient`)** | `Implemented` | Async client in `src/sentinelai/agents/adapters.py` using `mcp.ClientSession` |
| **LangChain Tool Adapter (`LangChainToolAdapter`)** | `Optional` | Dependency-free wrapper over `GenericMCPAgentClient` |
| **LangGraph / AutoGen / CrewAI** | `Planned/Deferred` | Compatible via generic MCP Streamable HTTP; dedicated framework adapters are deferred |

## Agent Registration & Lifecycle (`/v1/agents*`)

Only an authenticated **Owner** can register, list, rotate, or revoke external agents:

1. **Register (`POST /v1/agents/register`)**: Issues a one-time token `agent:<agent_id>.<secret>` (stored as an HMAC-SHA256 digest) with resource-specific scopes (e.g., `credentials:read:OPENAI_API_KEY`).
2. **Rotate (`POST /v1/agents/{agent_id}/rotate`)**: Issues a fresh token and immediately invalidates the prior token.
3. **Revoke (`POST /v1/agents/{agent_id}/revoke`)**: Marks the agent `revoked` and clears its `secret_digest`.
4. **Inspect (`GET /v1/agents/{agent_id}`, `/capabilities`, `/client-config`)**: Accessible to the Owner or the authenticated agent inspecting itself (`403` for cross-agent access).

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
output = await client.invoke_tool("calculator", {"expr": "6 * 7"})
await client.disconnect()
```

## Security Recommendations

- Use strictly scoped resource permissions; avoid sharing one token across multiple agents.
- Sensitive operations still require per-invocation `X-Sentinel-Confirm-Token` issued by the Owner via `POST /v1/auth/agent/confirm`.
- Rotate agent tokens periodically and revoke unused agents immediately.
