# API Reference

All HTTP endpoints listed below are verified directly against `src/sentinelai/api/routes/*.py` and `src/sentinelai/main.py`. Interactive OpenAPI documentation is available at `/docs` when not disabled in production.

## Core & Health

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/` | Public | Application metadata & route links |
| `GET` | `/health` | Public | Application and database connectivity health (`200`, sanitized `health.py`) |
| `GET` | `/ready` | Public | Readiness probe (`200 ready` / `503 not_ready`, no internal infra details) |
| `GET` | `/dashboard`, `/privacy`, `/terms` | Public | Built-in server-rendered dashboard & legal pages |
| `GET` | `/console/` | Public (UI) | Phase 7 Security Operations Console (when built); API calls require Owner token |

## LLM Reverse Proxy & Security Scans

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/chat/completions` | Public (input/output guarded) | Proxied chat completion with input & output security |
| `POST` | `/v1/security/test-prompt` | Public | Evaluate prompt against security engine & scanners |
| `POST` | `/v1/security/scan-context` | Public | Scan context/documents for indirect injection |
| `POST` | `/v1/security/scan-pii` | Public | Scan/redact PII via Presidio |
| `POST` | `/v1/security/scan-secrets` | Public | Scan/redact secrets |
| `POST` | `/v1/security/scan-health` | Public | Health-safety evaluation |
| `POST` | `/v1/security/scan-output` | Public | `OutputGuard` inspection |
| `GET` | `/v1/security/metrics` | Public | Aggregate telemetry counts |
| `GET` | `/v1/security/events` | Public | Recent security events from `SecurityEventStore` |
| `POST` | `/v1/tools/authorize` | Bearer (optional; sensitive tools require verified principal) | Authorize tool call via `ToolAuthorizer` |
| `GET` | `/v1/security/resources/{resource_name}` | Bearer + Sudo/Confirmation | Retrieve protected resource via `CredentialAccessPolicy` |

## Authentication & Step-Up Approval

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/auth/owner/login` | Owner password | Issue signed Owner bearer token (`429` if rate-limited) |
| `POST` | `/v1/auth/owner/sudo` | Owner Bearer + password | Issue single-use resource/action sudo token |
| `POST` | `/v1/auth/agent/confirm` | Owner Bearer | Issue single-use `X-Sentinel-Confirm-Token` for an agent |

Example Owner login:

```bash
curl -s -X POST http://127.0.0.1:8000/v1/auth/owner/login \
  -H "Content-Type: application/json" \
  -d '{"password":"<OWNER_PASSWORD_EXAMPLE>"}'
```

## Policy Engine (Read-Only)

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/policies` | Bearer (`401` if unauth) | Active `PolicySet` metadata and rules |
| `GET` | `/v1/policies/status` | Bearer (`401` if unauth) | Engine health, version, rule/decision counts |
| `GET` | `/v1/policies/decisions` | Bearer (`401` if unauth) | Recent sanitized `PolicyDecision` records (`limit` param) |

## Agent Integration (`/v1/agents*`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/agents/register` | Owner Bearer (`401`/`403`) | Register agent & issue one-time token |
| `GET` | `/v1/agents` | Owner Bearer (`401`/`403`) | List registered agents (no secrets) |
| `GET` | `/v1/agents/{agent_id}` | Owner or Self (`401`/`403`) | Registration status & connection health |
| `POST` | `/v1/agents/{agent_id}/revoke` | Owner Bearer (`401`/`403`) | Immediately revoke agent credentials |
| `POST` | `/v1/agents/{agent_id}/rotate` | Owner Bearer (`401`/`403`) | Rotate agent token, invalidating old token |
| `GET` | `/v1/agents/{agent_id}/capabilities` | Owner or Self (`401`/`403`) | Non-quarantined, permitted capabilities |
| `GET` | `/v1/agents/{agent_id}/client-config` | Owner or Self (`401`/`403`) | Synthetic client config snippet |

## Security Monitoring & Audit (`/v1/monitoring/*`)

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/monitoring/events` | Owner Bearer (`401`/`403`) | Paginated, filtered `AuditEvent` list (`limit` 1..100, `offset` 0..10000) |
| `GET` | `/v1/monitoring/events/{event_id}` | Owner Bearer (`401`/`403`) | Single `AuditEvent` by ID |
| `GET` | `/v1/monitoring/integrity` | Owner Bearer (`401`/`403`) | `AuditVerificationResult` hash-chain check |
| `GET` | `/v1/monitoring/alerts` | Owner Bearer (`401`/`403`) | Filtered `SecurityAlert` list |
| `POST` | `/v1/monitoring/alerts/{alert_id}/acknowledge` | Owner Bearer (`401`/`403`) | Acknowledge an open alert |
| `POST` | `/v1/monitoring/alerts/{alert_id}/resolve` | Owner Bearer (`401`/`403`) | Resolve alert with optional `resolution_note` (max 256 chars) |
| `GET` | `/v1/monitoring/summary` | Owner Bearer (`401`/`403`) | `MonitoringSummary` counts & storage status |

## MCP Gateway (`/mcp/`)

Streamable HTTP MCP server (`src/sentinelai/mcp/gateway.py`) exposing:
- **Tools**: `calculator`, `search_docs`, `read_credentials`, `list_upstream_servers`, `list_upstream_tools`, `call_upstream_tool`, `read_upstream_resource`.
- **Resource**: `sentinelai://credentials/{resource_name}`.
