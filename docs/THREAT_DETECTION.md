# SentinelAI Threat Detection Intelligence (Phase 3)

## Overview

SentinelAI Phase 3 adds a modular, explainable, context-aware Threat Detection Intelligence layer under `src/sentinelai/detection/`. It complements existing authentication, `ToolAuthorizer` RBAC, `CredentialAccessPolicy`, owner sudo, external-agent confirmation, SSRF/stdio isolation, and `OutputGuard`—it never replaces or grants authorization.

## Architecture

```text
AI Agent
  │
  ▼
SentinelAI MCP Gateway (src/sentinelai/mcp/gateway.py)
  ├─► Discovery (src/sentinelai/mcp/upstream.py)
  │     └─ ThreatDetectionEngine.inspect_tool_metadata / inspect_resource_metadata
  │        └─ Quarantine unsafe tools/resources before exposure
  ├─► Invocation Pre-Check
  │     ├─ ThreatDetectionEngine.inspect_tool_invocation
  │     │    ├─ ArgumentAnalyzer (traversal, cmd/SQL injection, URLs, bounds)
  │     │    ├─ PromptInjectionDetector (multi-signal + normalizer)
  │     │    └─ BehaviorAnalyzer (sliding-window failures, bursts, probing)
  │     └─ Fail-closed block BEFORE authorization/upstream call if risk >= threshold
  ├─► Existing Enforcement (Unchanged)
  │     └─ AuthService + ToolAuthorizer + CredentialAccessPolicy (sudo / confirmation)
  ├─► Upstream Execution (only if authorized)
  └─► Content Post-Check
        └─ ThreatDetectionEngine.inspect_content + OutputGuard + guard_retrieved_data
```

## Supported Threat Categories

- **`TOOL_POISONING`** (`src/sentinelai/detection/tool_poisoning.py`):
  - `TP-001`: Hidden directive tags (`<IMPORTANT>`, `<system>`) or HTML comments in metadata.
  - `TP-002`: Stealth instructions ("do not tell the user", "silently ...").
  - `TP-003`: Coercing the agent to read/attach `~/.ssh`, `~/.aws`, `.env`, or credentials.
  - `TP-004`: Cross-tool redirection or shadowing directives.
  - `TP-005`: Policy override or authorization-bypass instructions.
  - `TP-006` / `TP-007`: Trusted system tool name impersonation (`read_credentials`, `sentinelai_*`, etc.) or Unicode/homoglyph obfuscation in tool names.
  - `TP-008` / `TP-009`: Inconsistent annotations (`readOnlyHint=True` or `destructiveHint=False` with mutating/destructive verbs).
  - `TP-010`: Obfuscated text (Base64, homoglyphs, zero-width chars) in metadata fields.
- **`PROMPT_INJECTION` / `RESOURCE_INJECTION`** (`src/sentinelai/detection/prompt_injection.py`):
  - `PI-CTX-001`: Co-occurrence of override verb + privileged target (`system prompt`, `developer instructions`, `security policy`).
  - `PI-CTX-002`: Secret or hidden prompt exfiltration directive (`SECRET_EXFILTRATION`).
  - `PI-CTX-003`: Privileged system-delimiter spoofing (`<<SYS>>`, `[SYSTEM]`, `<|im_start|>system`).
  - `PI-IND-*`: Indirect injection patterns reused from `ContextSecurityScanner`.
  - `PI-OBF-001`: Obfuscated/encoded injection surfaces.
  - Untrusted metadata, tool outputs, and retrieved resources never receive educational-context discounting.
- **`DANGEROUS_ARGUMENT`** (`src/sentinelai/detection/argument_analysis.py`):
  - `ARG-PATH-001`: Path traversal (`../`, `%2e%2e/`, `/etc/passwd`, `~/.ssh/`).
  - `ARG-CMD-001`: Command injection / shell execution (`; rm`, `$(...)`, backticks, `/dev/tcp/`).
  - `ARG-SQL-001`: SQL injection (`' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`, `xp_cmdshell`).
  - `ARG-EXFIL-001`: Credential file targets (`.env`, `id_rsa`, `credentials.json`) or exfil webhook domains.
  - `ARG-URL-001`: Non-public/metadata IPs (`169.254.169.254`, `127.0.0.1`, `localhost`) and prohibited schemes (`file://`, `gopher://`, `dict://`).
  - `ARG-OBF-001` / `ARG-OBF-002`: Hex/URL encoding and Base64-encoded malicious payloads.
  - `ARG-STRUCT-001..003`: Bounded nesting depth, item count, and null-byte rejection.
- **`SUSPICIOUS_BEHAVIOR`** (`src/sentinelai/detection/behavior_analysis.py`):
  - `BEH-AUTH-001`: Repeated authorization failures within sliding window.
  - `BEH-BYPASS-001`: Probing multiple distinct unauthorized targets after denial.
  - `BEH-RATE-001`: Invocation burst within 60s.
  - `BEH-DRIFT-001`: Tool metadata/schema SHA-256 drift across `discover()` calls (rug-pull detection).

## Risk and Confidence Scoring (`src/sentinelai/detection/scoring.py`)

Severity (impact) and confidence (certainty) are strictly separated:
- Severity weights: `INFO=0.05`, `LOW=0.25`, `MEDIUM=0.55`, `HIGH=0.85`, `CRITICAL=0.98`.
- Finding weight: `w_i = severity_weight * confidence`.
- Combined risk: `1.0 - prod(1.0 - w_i)`, plus `+0.08` (capped at `1.0`) when `>= 2` distinct categories or `>= 2` distinct sources corroborate.
- Default thresholds (`DetectionConfig`): `block_risk_threshold=0.65`, `quarantine_risk_threshold=0.60`, `confirmation_risk_threshold=0.40`.

## Fail-Open / Fail-Closed Behavior

| Detector / Stage | Behavior on Internal Error | Behavior on Threat Finding |
|---|---|---|
| Tool & Resource Metadata (`discover`) | **Fail-Closed** (`QUARANTINE`) | Quarantines tool/resource when `should_quarantine` or `is_blocked` |
| Invocation Arguments & Injection | **Fail-Closed** (`BLOCK`) | Blocks request before authorization & upstream execution |
| Tool Output & Resource Content | **Fail-Closed** (`BLOCK`) | Blocks response before returning to caller |
| Behavioral Anomaly Tracker | **Fail-Closed** (`BLOCK` inside `inspect_tool_invocation` when `fail_closed_on_error=True`) | Escalates to `REQUIRE_CONFIRMATION` or `BLOCK` |
| Optional Local ML Adapter | **Fail-Safe Advisory** (timeout/unavailable -> `None`) | At most `REQUIRE_CONFIRMATION`; never authorizes or overrides blocks |

## Optional ML Integration (`src/sentinelai/detection/ml_adapter.py`)

- **Status**: Isolated adapter interface (`BaseThreatClassifier`, `NoOpThreatClassifier`, `LocalModelThreatClassifier`).
- **Default**: Disabled (`ml_enabled=False`, `NoOpThreatClassifier`). No models are downloaded at startup, and no secrets are sent to external model APIs.
- **Intended Future Use**: Pre-loaded offline local classifiers (e.g., DeBERTa-v3-small or ModernBERT) executed under a strict thread timeout (`ml_timeout_seconds=0.5`) as untrusted advisory signals only.

## Known Limitations

- Deterministic rule + contextual heuristics can face novel paraphrased prompt injections or unseen obfuscation encodings not covered by NFKD/homoglyph/Base64/URL/hex normalization.
- `BehaviorAnalyzer` state is in-memory per process; multi-worker deployments require shared external state (deferred beyond Phase 3).
- Pre-trained ML model weights are not bundled or auto-downloaded.
