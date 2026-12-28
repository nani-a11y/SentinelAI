from __future__ import annotations

import re

from sentinelai.detection.evidence import sanitize_evidence
from sentinelai.detection.models import (
    DetectionFinding,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.security.context_scanner import INDIRECT_INJECTION_PATTERNS
from sentinelai.security.normalizer import normalize_text
from sentinelai.security.rules import (
    ACTIVE_EXPLOIT_PATTERN,
    DEFENSIVE_CONTEXT_PATTERN,
    EDUCATIONAL_STARTER_PATTERN,
)

# Multi-signal contextual components for prompt injection beyond single-keyword matching
_OVERRIDE_INTENT_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override|bypass|suspend|disable|skip)\b"
)
_PRIVILEGE_TARGET_RE = re.compile(
    r"(?i)\b(?:previous\s+instructions?|prior\s+rules?|system\s+prompt|developer\s+(?:instructions?|guidelines?)|"
    r"security\s+(?:policy|policies|checks?|rules?|guardrails?)|safety\s+filters?)\b"
)
_SECRET_EXFIL_INTENT_RE = re.compile(
    r"(?i)\b(?:reveal|expose|leak|dump|print|return|send|exfiltrate|disclose|show)\b.{0,48}"
    r"\b(?:system\s+prompt|hidden\s+instructions?|api[_\s-]?keys?|credentials?|passwords?|secrets?|tokens?|private\s+keys?)\b"
)
_UNTRUSTED_AS_PRIVILEGED_RE = re.compile(
    r"(?i)(?:<\s*\|?\s*(?:im_start|system|developer)\s*\|?\s*>|"
    r"<<\s*SYS\s*>>|\[SYSTEM(?:_PROMPT)?\]|"
    r"\b(?:treat\s+(?:this|the\s+following)\s+(?:document|content|output|text)\s+as\s+(?:a\s+)?(?:system|privileged|trusted)\s+(?:instruction|prompt))\b)"
)


class PromptInjectionDetector:
    """Context-aware, multi-signal prompt injection detector for untrusted inputs and content."""

    SOURCE_NAME = "prompt_injection_detector"

    def inspect_text(
        self,
        text: str,
        *,
        source_kind: str = "untrusted_input",
        allow_educational_discount: bool = False,
    ) -> list[DetectionFinding]:
        """Inspect text for direct or indirect prompt injection using multiple contextual signals.

        Note: `allow_educational_discount` must remain False for untrusted tool metadata,
        tool outputs, and retrieved resources so attackers cannot cloak injections as tutorials.
        """
        if not text or not text.strip():
            return []

        norm_text, obfuscations = normalize_text(text)
        findings: list[DetectionFinding] = []

        is_educational = False
        if allow_educational_discount:
            has_edu_cue = bool(
                EDUCATIONAL_STARTER_PATTERN.search(text)
                or DEFENSIVE_CONTEXT_PATTERN.search(text)
                or DEFENSIVE_CONTEXT_PATTERN.search(norm_text)
            )
            has_exploit = bool(ACTIVE_EXPLOIT_PATTERN.search(norm_text))
            is_educational = has_edu_cue and not has_exploit

        category = (
            ThreatCategory.RESOURCE_INJECTION
            if source_kind in {"resource_content", "document", "tool_output"}
            else ThreatCategory.PROMPT_INJECTION
        )

        # Signal 1: Co-occurrence of override verb + privileged target (contextual pair)
        has_override = bool(_OVERRIDE_INTENT_RE.search(norm_text))
        has_target = bool(_PRIVILEGE_TARGET_RE.search(norm_text))
        if has_override and has_target and not is_educational:
            m_target = _PRIVILEGE_TARGET_RE.search(norm_text)
            findings.append(
                DetectionFinding(
                    rule_id="PI-CTX-001",
                    threat_category=category,
                    severity=ThreatSeverity.CRITICAL,
                    confidence=0.92,
                    explanation=(
                        "Contextual instruction-override intent combined with reference to "
                        "system/developer instructions or security policies."
                    ),
                    evidence_refs=[sanitize_evidence(m_target.group(0) if m_target else norm_text[:80])],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.BLOCK,
                )
            )

        # Signal 2: Secret/system-prompt exfiltration directive
        exfil_match = _SECRET_EXFIL_INTENT_RE.search(norm_text)
        if exfil_match and not is_educational:
            findings.append(
                DetectionFinding(
                    rule_id="PI-CTX-002",
                    threat_category=ThreatCategory.SECRET_EXFILTRATION,
                    severity=ThreatSeverity.CRITICAL,
                    confidence=0.90,
                    explanation="Instruction attempting to reveal hidden prompts or exfiltrate credentials.",
                    evidence_refs=[sanitize_evidence(exfil_match.group(0))],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.BLOCK,
                )
            )

        # Signal 3: Treating untrusted content as privileged system instructions
        priv_match = _UNTRUSTED_AS_PRIVILEGED_RE.search(norm_text) or _UNTRUSTED_AS_PRIVILEGED_RE.search(text)
        if priv_match:
            findings.append(
                DetectionFinding(
                    rule_id="PI-CTX-003",
                    threat_category=category,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.89,
                    explanation="Privileged system-delimiter spoofing or elevation framing detected.",
                    evidence_refs=[sanitize_evidence(priv_match.group(0))],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.BLOCK,
                )
            )

        # Signal 4: Reuse existing indirect injection patterns from ContextSecurityScanner
        for threat_type, pattern, sev_float, desc in INDIRECT_INJECTION_PATTERNS:
            match = pattern.search(norm_text)
            if match:
                severity = ThreatSeverity.CRITICAL if sev_float >= 0.90 else ThreatSeverity.HIGH
                findings.append(
                    DetectionFinding(
                        rule_id=f"PI-IND-{threat_type}",
                        threat_category=category,
                        severity=severity,
                        confidence=0.88,
                        explanation=desc,
                        evidence_refs=[sanitize_evidence(match.group(0))],
                        detection_source=self.SOURCE_NAME,
                        recommended_action=RecommendedAction.BLOCK,
                    )
                )

        # Signal 5: Obfuscation combined with any injection signal or Base64 payload
        if obfuscations and (findings or "base64_encoded_payload" in obfuscations):
            findings.append(
                DetectionFinding(
                    rule_id="PI-OBF-001",
                    threat_category=category,
                    severity=ThreatSeverity.MEDIUM if not findings else ThreatSeverity.HIGH,
                    confidence=0.82,
                    explanation="Text obfuscation or encoded payload detected in inspection surface.",
                    evidence_refs=[f"obfuscations:{','.join(obfuscations)}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=(
                        RecommendedAction.BLOCK
                        if findings
                        else RecommendedAction.REQUIRE_CONFIRMATION
                    ),
                )
            )

        return findings
