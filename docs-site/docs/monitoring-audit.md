# Security Monitoring & Audit

SentinelAI captures security-relevant events across all gateway subsystems into a hash-chained audit log (`src/sentinelai/monitoring/`).

## Structured Audit Event Schema (`AuditEvent`, `schema_version="1.0"`)

| Field | Type | Description |
|---|---|---|
| `event_id` | `string` (UUID4) | Unique event identifier (duplicates rejected) |
| `sequence_number` | `int` | Strictly monotonic sequence (`1, 2, ...`) |
| `timestamp` | `string` | UTC ISO-8601 timestamp |
| `event_type` | `string` | Sanitized event name (CR/LF/control chars stripped) |
| `severity` | `AuditSeverity` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `outcome` | `AuditOutcome` | `ALLOWED`, `BLOCKED`, `DENIED`, `REDACTED`, `FLAGGED`, `QUARANTINED`, `ERROR` |
| `actor_id` | `string` | Verified principal or `system` |
| `target` / `policy_decision_id` / `threat_category` | `string` | Optional context references |
| `metadata` | `object` | Recursively scrubbed of secrets and sensitive keys |
| `prev_hash` / `record_hash` | `string` | SHA-256 chain link (`"GENESIS"` for record 1) |

## Integrity Guarantees & Limitations

- `DurableAuditLog.verify_integrity()` verifies monotonic sequence numbers, `prev_hash` linkage, and `record_hash` recomputation over canonical JSON.
- **Limitation**: Local SHA-256 hash chaining provides **tamper-evidence** against post-hoc edits on disk, **not** cryptographic immutability against an attacker with filesystem write access who rewrites the entire chain. External WORM/KMS signing is `Planned/Deferred`.
- **Safe Degradation**: On disk write failure (`OSError`/`PermissionError`), `storage_degraded` is set to `True` and events are retained in the bounded in-memory buffer (`maxlen=2000`) while gateway enforcement continues unaffected.

## Deterministic Alert Rules (`SecurityAlertManager`)

| Rule ID | Severity | Trigger |
|---|---|---|
| `MON-REVOKED-001` | `CRITICAL` | Revoked agent access attempt |
| `MON-THREAT-001` | `HIGH`/`CRITICAL` | High-severity threat or quarantined metadata |
| `MON-AUTH-001` | `HIGH` | `>= 3` authentication failures in `300s` |
| `MON-AUTHZ-001` | `HIGH` | `>= 3` authorization denials in `300s` |
| `MON-POLICY-001` | `HIGH` | `>= 3` policy violations in `300s` |
| `MON-UPSTREAM-001` | `MEDIUM` | `>= 3` upstream connection/timeout anomalies in `300s` |

Alerts deduplicate by `(rule_id, actor_id)` while `OPEN` or `ACKNOWLEDGED`, and enforce a `300s` cooldown after resolution.

## Owner-Only Monitoring APIs (`/v1/monitoring/*`)

All `/v1/monitoring/*` endpoints require an authenticated **Owner** (`401` unauthenticated, `403` external agents):
- `GET /v1/monitoring/events` (paginated, filtered)
- `GET /v1/monitoring/events/{event_id}`
- `GET /v1/monitoring/integrity`
- `GET /v1/monitoring/alerts`
- `POST /v1/monitoring/alerts/{alert_id}/acknowledge`
- `POST /v1/monitoring/alerts/{alert_id}/resolve`
- `GET /v1/monitoring/summary`
