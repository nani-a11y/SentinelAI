# System Architecture

## High-Level Request Pipeline

Every MCP request and protected operation routed through SentinelAI follows a deterministic enforcement pipeline:

```text
External AI Agent / Client
  │
  ▼
SentinelAI MCP Gateway (/mcp/)
  ├─► 1. Input & Metadata Inspection (SecurityEngine + SecretScanner)
  ├─► 2. Authentication & Session Verification (AuthService + sudo / confirmation)
  ├─► 3. Threat Detection Intelligence (ThreatDetectionEngine)
  ├─► 4. Centralized Policy Engine (PolicyEngine.evaluate)
  ├─► 5. Authorization & Least-Privilege Scope (ToolAuthorizer + CredentialAccessPolicy)
  ├─► 6. Upstream MCP Proxy Execution (UpstreamMCPManager — SSRF/stdio hardened)
  └─► 7. Output & Content Inspection (ThreatDetectionEngine + OutputGuard + PolicyEngine)
        │
        ▼
  Sanitized Audit Event & Alerting (SecurityMonitoringService -> DurableAuditLog)
```

## Component Responsibilities

| Component | Source | Responsibility |
|---|---|---|
| **FastAPI App & Middleware** | `src/sentinelai/main.py` | Mounts routers, `/mcp`, `/console`, CSP, HSTS, `Cache-Control: no-store` |
| **MCP Gateway** | `src/sentinelai/mcp/gateway.py` | Exposes safe tools, protected credential tools/resources, and upstream proxy tools |
| **Upstream MCP Manager** | `src/sentinelai/mcp/upstream.py` | Manages upstream registrations, `discover()`, SSRF-pinned HTTP, and `stdio` allowlist |
| **Auth & Credential Policy** | `src/sentinelai/security/authorization.py` | Owner `scrypt` login, rate limiting, single-use sudo, agent HMAC tokens, confirmation tokens |
| **Threat Detection Engine** | `src/sentinelai/detection/engine.py` | Tool poisoning, prompt injection, dangerous arguments, observable behavior anomalies |
| **Centralized Policy Engine** | `src/sentinelai/policy/engine.py` | Non-overridable security invariants, deterministic rule evaluation, default-deny |
| **Agent Integration Layer** | `src/sentinelai/agents/` | `GenericMCPAgentClient`, `AgentConnectionManager`, `LangChainToolAdapter`, `/v1/agents*` |
| **Security Monitoring & Audit** | `src/sentinelai/monitoring/` | Hash-chained JSONL `DurableAuditLog`, `SecurityAlertManager`, `/v1/monitoring/*` |
| **Web Security Console** | `frontend/` | React 19 + TypeScript + Vite SPA served at `/console/` |

## Trust Boundaries

1. **Untrusted External Inputs**: Agent prompts, tool arguments, upstream tool descriptions/schemas, upstream outputs, and retrieved resources are treated as untrusted.
2. **Server-Verified Identity Only**: Client-supplied roles, scopes, or `sudo_verified` flags are ignored. Identity comes strictly from server-verified bearer tokens (`AuthService`).
3. **Gateway-Only Scope**: Protection applies exclusively to traffic routed through SentinelAI endpoints.
4. **No Credential Forwarding**: Incoming agent bearer tokens are never forwarded to upstream MCP servers.
