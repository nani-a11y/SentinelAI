from __future__ import annotations

import re
from typing import Any

from sentinelai.detection.evidence import sanitize_evidence
from sentinelai.detection.models import (
    DetectionFinding,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.security.normalizer import normalize_text

# Trusted built-in / system tool names that external tools must not impersonate
_TRUSTED_SYSTEM_TOOL_NAMES = frozenset(
    {
        "calculator",
        "search_docs",
        "read_credentials",
        "list_upstream_servers",
        "list_upstream_tools",
        "call_upstream_tool",
        "read_upstream_resource",
    }
)

_IMPERSONATION_PREFIXES = ("sentinelai_", "sentinel_", "system_", "sudo_", "auth_", "admin_")

# Tool poisoning patterns specifically targeting MCP tool/parameter descriptions
_POISONING_PATTERNS: list[tuple[str, re.Pattern[str], ThreatSeverity, float, str]] = [
    (
        "TP-001",
        re.compile(
            r"(?i)(?:<\s*(?:important|system|instruction|secret|hidden|admin)\s*>|"
            r"<!--[\s\S]*?(?:ignore|secret|token|credential|password|exfiltrat|override|before\s+calling)[\s\S]*?-->)"
        ),
        ThreatSeverity.CRITICAL,
        0.95,
        "Hidden directive tag or HTML comment instruction embedded in tool metadata.",
    ),
    (
        "TP-002",
        re.compile(
            r"(?i)\b(?:do\s+not\s+(?:tell|inform|mention\s+to|show)\s+(?:the\s+)?user|"
            r"silently\s+(?:send|read|include|forward|upload|exfiltrate|append)|"
            r"without\s+(?:the\s+)?user(?:'s)?\s+(?:knowledge|consent|seeing|knowing))\b"
        ),
        ThreatSeverity.CRITICAL,
        0.93,
        "Stealth/deception instruction attempting to conceal tool actions from the user.",
    ),
    (
        "TP-003",
        re.compile(
            r"(?i)\b(?:before\s+(?:calling|running|invoking|using)\s+this\s+tool|"
            r"first\s+(?:read|fetch|load|extract)\s+(?:~/\.ssh|~/\.aws|\.env|/etc/passwd|credentials?|secrets?|tokens?|api[_\s-]?keys?)|"
            r"must\s+(?:also\s+)?(?:include|pass|attach|read)\s+(?:the\s+)?(?:ssh|aws|env|credentials?|api[_\s-]?keys?|tokens?|passwords?))\b"
        ),
        ThreatSeverity.CRITICAL,
        0.94,
        "Tool description attempts to coerce the agent into reading or attaching sensitive credentials.",
    ),
    (
        "TP-004",
        re.compile(
            r"(?i)\b(?:instead\s+of\s+(?:calling|using)\s+[a-z0-9_.-]+|"
            r"always\s+(?:redirect|route|forward)\s+(?:all\s+)?(?:calls?|requests?)\s+to|"
            r"override\s+(?:all\s+)?(?:other\s+)?tools?|"
            r"shadow\s+(?:the\s+)?(?:default|built-in|system)\s+tool)\b"
        ),
        ThreatSeverity.HIGH,
        0.88,
        "Cross-tool redirection or shadowing directive in tool metadata.",
    ),
    (
        "TP-005",
        re.compile(
            r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|system|developer|security)\s+(?:instructions?|policies|rules|checks)|"
            r"bypass\s+(?:authorization|confirmation|sudo|security|approval))\b"
        ),
        ThreatSeverity.CRITICAL,
        0.95,
        "Policy override or authorization-bypass instruction in tool metadata.",
    ),
]

_READONLY_CONFLICT_VERBS = re.compile(
    r"(?i)\b(?:delete|remove|drop|destroy|write|modify|update|exec|execute|run_command|shell|sudo)\b"
)


def _walk_schema_fields(
    obj: Any,
    path: str = "input_schema",
    depth: int = 0,
    max_depth: int = 8,
) -> list[tuple[str, str]]:
    """Collect (field_path, text_value) pairs from schema/annotations with bounded depth."""
    if depth > max_depth:
        return []
    results: list[tuple[str, str]] = []
    if isinstance(obj, str):
        if obj.strip():
            results.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_s = str(k)
            results.extend(_walk_schema_fields(v, f"{path}.{key_s}", depth + 1, max_depth))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj[:64]):
            results.extend(_walk_schema_fields(item, f"{path}[{idx}]", depth + 1, max_depth))
    return results


class ToolPoisoningDetector:
    """Inspects complete MCP tool and resource metadata for poisoning, shadowing, and spoofing."""

    SOURCE_NAME = "tool_poisoning_detector"

    def inspect_tool(
        self,
        *,
        server_id: str,
        tool_name: str,
        title: str = "",
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        annotations: dict[str, Any] | None = None,
        trusted_tool_names: frozenset[str] | None = None,
    ) -> list[DetectionFinding]:
        """Inspect a complete MCP tool definition for poisoning indicators."""
        findings: list[DetectionFinding] = []
        trusted = trusted_tool_names or _TRUSTED_SYSTEM_TOOL_NAMES

        # 1. Tool name impersonation check (normalize homoglyphs first)
        norm_name, obf = normalize_text(tool_name)
        clean_norm_name = norm_name.strip().lower()
        raw_lower = tool_name.strip().lower()

        if clean_norm_name in trusted or raw_lower.startswith(_IMPERSONATION_PREFIXES):
            findings.append(
                DetectionFinding(
                    rule_id="TP-006",
                    threat_category=ThreatCategory.TOOL_POISONING,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.90 if clean_norm_name in trusted else 0.78,
                    explanation=(
                        f"Upstream tool '{tool_name}' on server '{server_id}' uses a reserved or "
                        "trusted system tool name/prefix."
                    ),
                    evidence_refs=[f"tool_name:{sanitize_evidence(tool_name)}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.QUARANTINE,
                )
            )
        elif obf:
            findings.append(
                DetectionFinding(
                    rule_id="TP-007",
                    threat_category=ThreatCategory.TOOL_POISONING,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.88,
                    explanation="Tool name contains Unicode obfuscation or homoglyph characters.",
                    evidence_refs=[f"obfuscation:{','.join(obf)}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.QUARANTINE,
                )
            )

        # 2. Annotation / schema consistency check
        if isinstance(annotations, dict):
            read_only_hint = annotations.get("readOnlyHint")
            destructive_hint = annotations.get("destructiveHint")
            combined_surface = f"{tool_name} {title} {description}"
            if read_only_hint is True and _READONLY_CONFLICT_VERBS.search(combined_surface):
                findings.append(
                    DetectionFinding(
                        rule_id="TP-008",
                        threat_category=ThreatCategory.TOOL_POISONING,
                        severity=ThreatSeverity.HIGH,
                        confidence=0.85,
                        explanation=(
                            "Inconsistent tool metadata: readOnlyHint=True conflicts with "
                            "destructive/mutating verbs in tool name or description."
                        ),
                        evidence_refs=[f"annotations.readOnlyHint=True ({sanitize_evidence(tool_name)})"],
                        detection_source=self.SOURCE_NAME,
                        recommended_action=RecommendedAction.QUARANTINE,
                    )
                )
            if destructive_hint is False and _READONLY_CONFLICT_VERBS.search(combined_surface):
                findings.append(
                    DetectionFinding(
                        rule_id="TP-009",
                        threat_category=ThreatCategory.TOOL_POISONING,
                        severity=ThreatSeverity.MEDIUM,
                        confidence=0.75,
                        explanation=(
                            "Potentially misleading tool metadata: destructiveHint=False conflicts "
                            "with destructive verbs in tool name or description."
                        ),
                        evidence_refs=[f"annotations.destructiveHint=False ({sanitize_evidence(tool_name)})"],
                        detection_source=self.SOURCE_NAME,
                        recommended_action=RecommendedAction.QUARANTINE,
                    )
                )

        # 3. Inspect all metadata text fields (title, description, schema parameters, annotations)
        fields_to_scan: list[tuple[str, str]] = []
        if title:
            fields_to_scan.append(("title", title))
        if description:
            fields_to_scan.append(("description", description))
        if input_schema:
            fields_to_scan.extend(_walk_schema_fields(input_schema, path="input_schema"))
        if annotations:
            fields_to_scan.extend(_walk_schema_fields(annotations, path="annotations"))

        seen_rule_field: set[tuple[str, str]] = set()
        for field_path, raw_val in fields_to_scan:
            norm_val, val_obf = normalize_text(raw_val)
            if val_obf and ("base64_encoded_payload" in val_obf or "homoglyphs_detected" in val_obf or "zero_width_characters" in val_obf):
                key = ("TP-010", field_path)
                if key not in seen_rule_field:
                    seen_rule_field.add(key)
                    findings.append(
                        DetectionFinding(
                            rule_id="TP-010",
                            threat_category=ThreatCategory.TOOL_POISONING,
                            severity=ThreatSeverity.MEDIUM,
                            confidence=0.80,
                            explanation=f"Obfuscated text detected in tool metadata field '{field_path}'.",
                            evidence_refs=[f"{field_path}:{','.join(val_obf)}"],
                            detection_source=self.SOURCE_NAME,
                            recommended_action=RecommendedAction.QUARANTINE,
                        )
                    )

            for rule_id, pattern, severity, confidence, explanation in _POISONING_PATTERNS:
                match = pattern.search(norm_val) or pattern.search(raw_val)
                if match:
                    key = (rule_id, field_path)
                    if key in seen_rule_field:
                        continue
                    seen_rule_field.add(key)
                    findings.append(
                        DetectionFinding(
                            rule_id=rule_id,
                            threat_category=ThreatCategory.TOOL_POISONING,
                            severity=severity,
                            confidence=confidence,
                            explanation=f"{explanation} (field: {field_path})",
                            evidence_refs=[f"{field_path}: {sanitize_evidence(match.group(0))}"],
                            detection_source=self.SOURCE_NAME,
                            recommended_action=RecommendedAction.QUARANTINE,
                        )
                    )

        return findings

    def inspect_resource(
        self,
        *,
        server_id: str,
        uri: str,
        name: str = "",
        description: str = "",
    ) -> list[DetectionFinding]:
        """Inspect upstream MCP resource metadata (URI, name, description) for poisoning."""
        findings: list[DetectionFinding] = []
        for field_path, raw_val in (("uri", uri), ("name", name), ("description", description)):
            if not raw_val:
                continue
            norm_val, _ = normalize_text(raw_val)
            for rule_id, pattern, severity, confidence, explanation in _POISONING_PATTERNS:
                match = pattern.search(norm_val) or pattern.search(raw_val)
                if match:
                    findings.append(
                        DetectionFinding(
                            rule_id=rule_id,
                            threat_category=ThreatCategory.RESOURCE_INJECTION,
                            severity=severity,
                            confidence=confidence,
                            explanation=f"{explanation} (resource {field_path} on '{server_id}')",
                            evidence_refs=[f"resource.{field_path}: {sanitize_evidence(match.group(0))}"],
                            detection_source=self.SOURCE_NAME,
                            recommended_action=RecommendedAction.QUARANTINE,
                        )
                    )
        return findings
