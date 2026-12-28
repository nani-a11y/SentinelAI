# SentinelAI Security Monitoring & Audit (Phase 6)

## Overview

Phase 6 implements a structured, hash-chained security monitoring and audit subsystem under `src/sentinelai/monitoring/` with owner-only inspection and alert-management APIs under `src/sentinelai/api/routes/monitoring.py`.

## Monitoring Architecture

- Existing `emit_security_event(...)` emissions across Phases 1–5 (`src/sentinelai/security/events.py`) are bridged safely into `SecurityMonitoringService.ingest_security_event(...)`.
- `SecurityMonitoringService` (`src/sentinelai/monitoring/service.py`) sanitizes all strings against log injection (stripping `\r`, `\n`, ASCII control chars), recursively redacts secrets via `_sanitize_event_value`, chains events via `DurableAuditLog`, and evaluates deterministic rules via `SecurityAlertManager`.
- Monitoring ingestion errors are isolated inside `try/except` so audit/storage failures **never** disable or bypass gateway security enforcement.

## Security Event Schema (`AuditEvent`, `schema_version="1.0"`)

- `event_id` (UUID4), `sequence_number` (monotonic), `timestamp` (UTC ISO-8601)
- `event_type`, `severity` (`INFO`..`CRITICAL`), `outcome` (`ALLOWED`, `BLOCKED`, `DENIED`, `REDACTED`, `FLAGGED`, `QUARANTINED`, `ERROR`)
- `actor_id`, `correlation_id`, `target`, `policy_decision_id`, `threat_category`
- `metadata` (recursively scrubbed), `prev_hash`, `record_hash`

## Audit Storage & Integrity Guarantees (`src/sentinelai/monitoring/storage.py`)

- **Storage**: Thread-safe append-oriented JSONL file (`DurableAuditLog`) with a bounded (`maxlen=2000`) in-memory query index and bounded (`maxlen=2048`) duplicate-ID filter.
- **Tamper-Evidence**: Each record computes `record_hash = sha256(canonical_json_without_record_hash + prev_hash)`. `verify_integrity()` validates monotonic sequence numbers, `prev_hash` linkage, and `record_hash` recomputation.
- **Limitations**: Local SHA-256 hash chaining provides **tamper-evidence** against post-hoc edits on disk, **not** cryptographic immutability against an attacker with filesystem write access who rewrites the entire chain. External WORM/KMS signing is deferred.
- **Safe Failure / Degradation**: If disk writes fail (`OSError` / `PermissionError`), `storage_degraded` is set to `True`, a single sanitized warning is logged, and events are retained in the bounded in-memory buffer while gateway enforcement continues unaffected.

## Deterministic Alert Detection Rules (`src/sentinelai/monitoring/alerts.py`)

- `MON-REVOKED-001` (`CRITICAL`): Revoked agent access attempt.
- `MON-THREAT-001` (`HIGH`/`CRITICAL`): High-severity threat detection or quarantined metadata.
- `MON-AUTH-001` (`HIGH`): Repeated authentication failures (`>= 3` within `300s`).
- `MON-AUTHZ-001` (`HIGH`): Repeated authorization denials (`>= 3` within `300s`).
- `MON-POLICY-001` (`HIGH`): Repeated policy violations (`>= 3` within `300s`).
- `MON-UPSTREAM-001` (`MEDIUM`): Repeated upstream connection/timeout anomalies (`>= 3` within `300s`).
- **Storm Prevention**: Deduplicates into active `OPEN`/`ACKNOWLEDGED` alerts by `(rule_id, actor_id)` and enforces a `300s` cooldown after resolution.

## API Endpoints & Permissions (`src/sentinelai/api/routes/monitoring.py`)

All endpoints require an authenticated `OWNER` principal (`401` if unauthenticated, `403` for external agents):
- `GET /v1/monitoring/events`: paginated (`limit` 1..100, `offset` >= 0), filtered (`severity`, `event_type`, `actor_id`, `outcome`, `start_time`, `end_time`).
- `GET /v1/monitoring/events/{event_id}`: retrieve single event.
- `GET /v1/monitoring/integrity`: verify hash-chain integrity.
- `GET /v1/monitoring/alerts`: list alerts filtered by `status` and `severity`.
- `POST /v1/monitoring/alerts/{alert_id}/acknowledge`: acknowledge alert.
- `POST /v1/monitoring/alerts/{alert_id}/resolve`: resolve alert with sanitized note.
- `GET /v1/monitoring/summary`: aggregate counts, integrity status, and storage health.

No audit record modification, deletion, or unrestricted export endpoints exist.
