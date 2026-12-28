# Threat Detection Intelligence

The Threat Detection Engine (`src/sentinelai/detection/engine.py`) provides explainable, bounded, deterministic threat detection across MCP metadata, tool arguments, outputs, and retrieved resources.

## Detection Capabilities (`Implemented`)

| Detector | Rule IDs | What It Inspects |
|---|---|---|
| **Tool Poisoning** (`tool_poisoning.py`) | `TP-001`–`TP-010` | Hidden tags/HTML comments, stealth directives, credential coercion, cross-tool redirection, policy overrides, trusted-tool impersonation, homoglyphs, `readOnlyHint`/`destructiveHint` mismatches, schema parameters |
| **Prompt Injection** (`prompt_injection.py`) | `PI-CTX-001`–`003`, `PI-IND-*`, `PI-OBF-001` | Contextual override + target pairs, secret exfiltration directives, delimiter spoofing (`<<SYS>>`, `[SYSTEM]`), indirect injections, obfuscation. Untrusted metadata/resources never receive educational discounting. |
| **Argument Analysis** (`argument_analysis.py`) | `ARG-PATH-001`, `ARG-CMD-001`, `ARG-SQL-001`, `ARG-EXFIL-001`, `ARG-URL-001`, `ARG-OBF-001`/`002`, `ARG-STRUCT-001`–`003` | Path traversal, shell/command injection, SQLi payloads, credential file targets, internal/metadata URLs, Base64/hex/URL-encoded payloads, nesting depth (`max_arg_depth=8`) & item bounds (`max_arg_items=256`), null bytes |
| **Behavior Analysis** (`behavior_analysis.py`) | `BEH-AUTH-001`, `BEH-BYPASS-001`, `BEH-RATE-001`, `BEH-DRIFT-001` | Observable repeated auth failures, approval-bypass probing, 60s invocation bursts, and tool metadata/schema SHA-256 drift (rug-pull detection) |

## Risk vs. Confidence Scoring (`scoring.py`)

Severity (impact) and confidence (certainty) are strictly separated:

- **Severity Weights**: `INFO=0.05`, `LOW=0.25`, `MEDIUM=0.55`, `HIGH=0.85`, `CRITICAL=0.98`.
- **Formula**: `1.0 - prod(1.0 - w_i)` where `w_i = severity_weight_i * confidence_i`, plus a `+0.08` corroboration boost (capped at `1.0`) when `>= 2` categories or `>= 2` sources agree.
- **Thresholds (`DetectionConfig`)**: `confirmation >= 0.40`, `quarantine >= 0.60`, `block >= 0.65`.

## Optional ML Adapter (`Optional` / Disabled by Default)

- `BaseThreatClassifier`, `NoOpThreatClassifier` (default), and `LocalModelThreatClassifier` live in `src/sentinelai/detection/ml_adapter.py`.
- `ml_enabled` defaults to `False`. SentinelAI never auto-downloads model weights at startup and never sends secrets to external model APIs.
- When an offline local callable is configured, it runs under a strict `ml_timeout_seconds` (`0.5s`) timeout as an **advisory-only** signal (capped at `REQUIRE_CONFIRMATION`; never authorizes execution).

## Limitations & False Positives

- Standard `SELECT ... FROM ... WHERE ...` queries, arithmetic, and public HTTPS documentation URLs pass without blocking.
- Novel paraphrased prompt injections or multi-layer encodings outside NFKD/homoglyph/Base64/single-pass URL/hex normalization remain possible evasion vectors.
- All `evidence_refs` are redacted via `SecretScanner` and truncated to `120` chars.
