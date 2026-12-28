# Security Model

## Threat Model & Trust Assumptions

SentinelAI is built around a **zero-trust MCP proxy** model:

- **External Agents**: Never trusted solely because they hold a connection or supply an `agent_id`. External agents authenticate via HMAC-SHA256 bearer tokens (`agent:<agent_id>.<secret>`) and still require per-invocation human confirmation (`X-Sentinel-Confirm-Token`) for sensitive operations.
- **Upstream MCP Servers**: Treated as untrusted external dependencies. Metadata (`name`, `title`, `description`, `input_schema`, `annotations`, resource URIs) is scanned during `discover()` and quarantined if suspicious.
- **Client Input & Output**: Treated as potentially adversarial; inspected before execution and before returning responses.

## Authentication & Privileged Access

- **Owner Authentication**: Uses `scrypt` password hashing (`n=16384, r=8, p=1`) with random 16-byte salts, constant-time verification, and `AuthRateLimiter` brute-force protection.
- **Owner Sudo (`POST /v1/auth/owner/sudo`)**: Issues short-lived, single-use tokens bound to exact `(principal_id, session_id, resource_type, resource_name, action)`.
- **External Agent Confirmation (`POST /v1/auth/agent/confirm`)**: Only an authenticated Owner can issue a single-use `X-Sentinel-Confirm-Token` bound to exact `(agent_id, resource_type, resource_name, action)`.
- **Revocation & Rotation**: Revoking an agent immediately clears its `secret_digest`; rotating replaces it and invalidates all prior tokens.

## Fail-Closed Guarantees

- **Threat Detection**: Tool/resource metadata (`QUARANTINE`), invocation inspection (`BLOCK`), and output inspection (`BLOCK`) fail closed (`DET-ERR-001`) on internal errors when `fail_closed_on_error=True`.
- **Policy Engine**: Protected operations (`TOOL_EXECUTION`, `RESOURCE_READ`, `CREDENTIAL_ACCESS`) default to `DENY` (`POL-DEFAULT-DENY`) when no rule matches, and fail closed (`POL-ERR-FAIL-CLOSED`) on internal errors.
- **Monitoring Isolation**: Audit storage failures set `storage_degraded=True` and retain events in memory without disabling gateway enforcement.

## Transport & Execution Hardening

- **SSRF Protection (`src/sentinelai/mcp/upstream.py`)**:
  - Blocks `localhost`, loopback, private, link-local, multicast, reserved, unspecified, CGNAT (`100.64.0.0/10`), and cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`, `.internal`).
  - Pins resolved public IP at connect time (`_SSRFProtectedTransport`) to prevent DNS rebinding.
  - Disables HTTP redirects (`follow_redirects=False` + `_reject_redirect_hook`) and rejects embedded URL userinfo.
- **`stdio` Execution Restrictions**:
  - Restricted to canonical binaries in trusted directories (`/usr/bin`, `/bin`, `/usr/local/bin`, active `.venv/bin`) matching `_SAFE_STDIO_COMMANDS` (`python`, `python3`, `node`, `mcp-server`).
  - Rejects `npx`, `uvx`, shells, shell metacharacters, and inline execution flags (`-c`, `-e`, `--eval`, `-m`, `--inspect`).
  - Uses an explicit minimal environment (`{"PATH": "/usr/local/bin:/usr/bin:/bin"}`) rather than inheriting parent secrets.

## Known Security Limitations

- **In-Memory State**: `AuthService`, `PolicyRegistry`, `AgentConnectionManager`, and `SecurityAlertManager` store state in-memory per process; multi-worker deployments require shared persistence (deferred).
- **Local Tamper-Evidence**: `DurableAuditLog` SHA-256 hash chaining detects post-hoc edits on disk, but cannot prevent an attacker with filesystem write access from rewriting the entire chain.
- **Bypassable Out-of-Band**: SentinelAI cannot inspect or block traffic that does not pass through SentinelAI.
