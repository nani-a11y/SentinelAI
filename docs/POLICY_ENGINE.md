# SentinelAI Centralized Policy Engine (Phase 4)

## Overview

Phase 4 introduces a deterministic, default-deny Centralized Policy Engine under `src/sentinelai/policy/` that acts as the authoritative policy decision point across SentinelAI MCP Gateway and Upstream Proxy operations.

## Architecture

```text
AI Agent
  └─► SentinelAI MCP Gateway (src/sentinelai/mcp/gateway.py)
        ├─► Authentication (AuthService bearer / sudo / confirmation)
        ├─► Threat Detection (ThreatDetectionEngine)
        ├─► Centralized Policy Engine (PolicyEngine.evaluate)
        │     ├─► Non-Overridable Security Invariants
        │     ├─► Declarative PolicySet Rules (Registry)
        │     └─► Sanitized PolicyDecision + Bounded Audit Log
        ├─► Authorization (ToolAuthorizer / CredentialAccessPolicy)
        ├─► Protected Upstream Tool / Resource
        └─► Output & Content Inspection (ThreatDetectionEngine + OutputGuard + PolicyEngine)
```

## Decision Model (`src/sentinelai/policy/models.py`)

Outcomes (`PolicyOutcome`):
- `ALLOW`
- `DENY`
- `REQUIRE_OWNER_SUDO`
- `REQUIRE_EXTERNAL_CONFIRMATION`
- `QUARANTINE`
- `ESCALATE`

Every `PolicyDecision` includes:
- `decision_id`, `outcome`, `policy_id`, `policy_version`, `reason_code`, `explanation` (sanitized), `evaluated_principal_id`, `evaluated_principal_type`, `requested_action`, `target`, `relevant_threat_rules`, `matched_policy_ids`, `timestamp`, `evidence_refs`, and `latency_ms`.

## Precedence and Conflict Resolution (`src/sentinelai/policy/engine.py`)

1. **Non-Overridable Security Invariants** (`_check_hard_invariants`):
   - Unauthenticated / anonymous callers on protected operations (`TOOL_EXECUTION`, `RESOURCE_READ`, `CREDENTIAL_ACCESS`) -> `DENY` (`INV-AUTH-001`).
   - Server/tool/resource allowlist or blocklist violations -> `DENY`.
   - Critical/blocked/quarantined Phase 3 `DetectionReport` -> `QUARANTINE` (discovery) or `DENY` (execution/read).
   - Sensitive operations without verified single-use owner sudo or external-agent confirmation -> `REQUIRE_OWNER_SUDO` / `REQUIRE_EXTERNAL_CONFIRMATION`.
2. **Deterministic Rule Ordering**:
   - Enabled rules are evaluated in `(-priority, policy_id)` order.
3. **Strict Conflict Resolution**:
   - Among all matching rules, the strictest outcome wins:
     `DENY` > `QUARANTINE` > `REQUIRE_OWNER_SUDO` > `REQUIRE_EXTERNAL_CONFIRMATION` > `ESCALATE` > `ALLOW`.
4. **Default-Deny**:
   - Protected operations with no matching rule default to `DENY` (`POL-DEFAULT-DENY`).
5. **Fail-Closed**:
   - Unexpected internal evaluation errors return `DENY` (`POL-ERR-FAIL-CLOSED`).

## Policy Configuration (`src/sentinelai/policy/config_loader.py`)

- Supports validated JSON and YAML (`yaml.safe_load`) `PolicySet` definitions.
- Enforces `schema_version: "1.0"`, unique `policy_id` values, bounded file size (`262,144` bytes), no code execution, and rejects any configuration containing embedded secrets (`SecretScanner`).

### Example YAML PolicySet

```yaml
schema_version: "1.0"
policy_set_id: "example-policy-set"
version: "1.0.0"
default_protected_outcome: "DENY"
rules:
  - policy_id: "POL-CUSTOM-001"
    version: "1.0.0"
    name: "Allow echo tool for authenticated callers"
    priority: 200
    effect: "ALLOW"
    reason_code: "ALLOW_ECHO"
    explanation: "Allow non-sensitive echo tool."
    conditions:
      require_authenticated: true
      sensitive_only: false
      operations: ["TOOL_EXECUTION"]
      tool_names: ["echo"]
```

## Read-Only Policy Inspection API (`src/sentinelai/api/routes/security.py`)

All policy endpoints require bearer authentication (`401` if unauthenticated) and are strictly read-only:
- `GET /v1/policies`: returns active `PolicySet` metadata and rules.
- `GET /v1/policies/status`: returns policy engine health, active version, rule counts, and recorded decision count.
- `GET /v1/policies/decisions?limit=50`: returns recent sanitized `PolicyDecision` records.

## Known Limitations & Deferred Work

- Policy registry and decision log are in-memory per process; persistent storage and distributed policy distribution are deferred beyond Phase 4.
- Policy mutation endpoints are intentionally omitted in Phase 4.
