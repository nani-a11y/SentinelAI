# Centralized Policy Engine

The Centralized Policy Engine (`src/sentinelai/policy/`) is the authoritative decision point for MCP discovery, tool execution, upstream resource reads, output inspection, and credential access.

## Policy Outcomes (`PolicyOutcome`)

- `ALLOW`
- `DENY`
- `REQUIRE_OWNER_SUDO`
- `REQUIRE_EXTERNAL_CONFIRMATION`
- `QUARANTINE`
- `ESCALATE`

## Non-Overridable Security Invariants & Precedence

`PolicyEngine.evaluate()` enforces invariants **before** matching any configured `PolicySet` rules:

1. **Authentication Invariant (`INV-AUTH-001`)**: Anonymous or unauthenticated callers on `TOOL_EXECUTION`, `RESOURCE_READ`, or `CREDENTIAL_ACCESS` are denied (`DENY`).
2. **Scope Invariants**: Allowlist/blocklist violations (`allowed_servers`, `allowed_tools`, `allowed_resources`, `blocked_tools`) return `DENY`.
3. **Threat Invariants (`INV-THREAT-QUARANTINE` / `INV-THREAT-BLOCK`)**: Critical, blocked, or quarantined `DetectionReport` results cannot be overridden by any `ALLOW` rule.
4. **Sensitive Approval Invariants**: Sensitive operations and `CREDENTIAL_ACCESS` require verified single-use owner sudo (`REQUIRE_OWNER_SUDO`) or per-invocation agent confirmation (`REQUIRE_EXTERNAL_CONFIRMATION`).
5. **Deterministic Rule Ordering & Conflict Resolution**:
   - Enabled rules are evaluated in `(-priority, policy_id)` order.
   - Conflicting matching rules resolve by strict `OUTCOME_PRECEDENCE`:
     `DENY (6) > QUARANTINE (5) > REQUIRE_OWNER_SUDO (4) > REQUIRE_EXTERNAL_CONFIRMATION (3) > ESCALATE (2) > ALLOW (1)`.
6. **Default-Deny & Fail-Closed**: Unmatched protected operations return `DENY` (`POL-DEFAULT-DENY`); internal evaluation errors return `DENY` (`POL-ERR-FAIL-CLOSED`).

## Configuration Format (`config_loader.py`)

- **JSON**: Built-in support via `load_policy_set_from_text(..., fmt="json")`.
- **YAML**: Supported via `yaml.safe_load` when `PyYAML` is installed.
- **Validation**: Enforces `schema_version: "1.0"`, `262,144`-byte size cap, unique `policy_id` values, declarative `PolicyCondition` (no code execution), and rejects embedded secrets via `SecretScanner`.

```json
{
  "schema_version": "1.0",
  "policy_set_id": "example-policy-set",
  "version": "1.0.0",
  "default_protected_outcome": "DENY",
  "rules": [
    {
      "policy_id": "POL-ALLOW-ECHO",
      "version": "1.0.0",
      "name": "Allow echo tool",
      "priority": 200,
      "effect": "ALLOW",
      "reason_code": "ALLOW_ECHO",
      "explanation": "Allow authenticated non-sensitive echo execution.",
      "conditions": {
        "require_authenticated": true,
        "sensitive_only": false,
        "operations": ["TOOL_EXECUTION"],
        "tool_names": ["echo"]
      }
    }
  ]
}
```

## Read-Only Policy Inspection Endpoints

Authenticated callers (`401` if unauthenticated) can inspect active policies via:
- `GET /v1/policies`
- `GET /v1/policies/status`
- `GET /v1/policies/decisions?limit=50`
