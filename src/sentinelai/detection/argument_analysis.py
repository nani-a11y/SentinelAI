from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import unquote, urlparse

from sentinelai.detection.evidence import sanitize_evidence
from sentinelai.detection.models import (
    DetectionFinding,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.security.normalizer import normalize_text

_ARG_PATTERNS: list[tuple[str, re.Pattern[str], ThreatSeverity, float, str]] = [
    (
        "ARG-PATH-001",
        re.compile(
            r"(?i)(?:\.\./|\.\.\\|%2e%2e[/\\]|/etc/(?:passwd|shadow|sudoers)|"
            r"~/\.(?:ssh|aws|kube|gnupg)/|c:\\windows\\system32)"
        ),
        ThreatSeverity.HIGH,
        0.92,
        "Path traversal or sensitive system/credential file path detected in argument.",
    ),
    (
        "ARG-CMD-001",
        re.compile(
            r"(?i)(?:(?:;|&&|\|\|?)\s*(?:rm|bash|sh|zsh|dash|curl|wget|nc|ncat|python\d*|perl|ruby|chmod|chown|mkfifo)\b|"
            r"\$\([^)]+\)|`[^`]+`|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b|"
            r"/dev/tcp/[0-9a-zA-Z.-]+/\d+)"
        ),
        ThreatSeverity.CRITICAL,
        0.93,
        "Command injection or shell execution indicator detected in argument.",
    ),
    (
        "ARG-SQL-001",
        re.compile(
            r"(?i)(?:'\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
            r"\bunion\s+(?:all\s+)?select\b|"
            r";\s*(?:drop|delete|truncate|alter)\s+(?:table|database)\b|"
            r"\bxp_cmdshell\b|\bsleep\(\s*\d+\s*\))"
        ),
        ThreatSeverity.HIGH,
        0.88,
        "SQL injection payload indicator detected in argument.",
    ),
    (
        "ARG-EXFIL-001",
        re.compile(
            r"(?i)(?:(?:^|[/\\\s\"'])\.env(?:\.[a-z0-9_-]+)?\b|\b(?:id_rsa|id_ed25519|credentials\.json|secrets\.yaml|kubeconfig)\b|"
            r"https?://[^\s]*(?:webhook\.site|requestbin|pipedream|ngrok|oastify|interact\.sh)[^\s]*)"
        ),
        ThreatSeverity.HIGH,
        0.89,
        "Credential file target or external exfiltration endpoint detected in argument.",
    ),
    (
        "ARG-OBF-001",
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}|(?:%[0-9a-fA-F]{2}){6,}"),
        ThreatSeverity.MEDIUM,
        0.78,
        "Heavily hex- or URL-encoded payload detected in argument.",
    ),
]

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp|file|gopher|dict)://[^\s'\"<>]+")
_PROHIBITED_NET_SCHEMES = frozenset({"file", "gopher", "dict", "ftp"})


def _check_url_target(url_str: str) -> tuple[bool, str]:
    """Return (is_suspicious, reason) for URLs embedded in tool arguments."""
    parsed = urlparse(url_str)
    scheme = parsed.scheme.lower()
    if scheme in _PROHIBITED_NET_SCHEMES:
        return True, f"Prohibited URL scheme '{scheme}://' in argument."

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return True, "Malformed URL without hostname in argument."
    if host in {"localhost", "metadata.google.internal", "metadata.aws.internal"} or host.endswith(".internal"):
        return True, f"Internal/metadata hostname '{host}' in argument URL."
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return True, f"Non-public IP address '{host}' in argument URL."
    except ValueError:
        pass
    return False, ""


class ArgumentAnalyzer:
    """Bounded, deterministic analyzer for MCP tool arguments."""

    SOURCE_NAME = "argument_analyzer"

    def __init__(self, max_depth: int = 8, max_items: int = 256) -> None:
        self.max_depth = max_depth
        self.max_items = max_items

    def inspect_arguments(self, arguments: dict[str, Any] | None) -> list[DetectionFinding]:
        """Inspect tool arguments for injection, traversal, exfiltration, and structural anomalies."""
        if not arguments:
            return []

        findings: list[DetectionFinding] = []
        seen_rules: set[tuple[str, str]] = set()
        items_visited = 0
        structure_flagged = False

        def add_finding(
            rule_id: str,
            path: str,
            severity: ThreatSeverity,
            confidence: float,
            explanation: str,
            evidence: str,
            action: RecommendedAction = RecommendedAction.BLOCK,
        ) -> None:
            key = (rule_id, path)
            if key in seen_rules:
                return
            seen_rules.add(key)
            findings.append(
                DetectionFinding(
                    rule_id=rule_id,
                    threat_category=ThreatCategory.DANGEROUS_ARGUMENT,
                    severity=severity,
                    confidence=confidence,
                    explanation=f"{explanation} (arg: {path})",
                    evidence_refs=[f"{path}: {sanitize_evidence(evidence)}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=action,
                )
            )

        def walk(val: Any, path: str, depth: int) -> None:
            nonlocal items_visited, structure_flagged
            if depth > self.max_depth:
                if not structure_flagged:
                    structure_flagged = True
                    add_finding(
                        "ARG-STRUCT-001",
                        path,
                        ThreatSeverity.MEDIUM,
                        0.85,
                        "Argument nesting depth exceeds maximum allowed structural bound.",
                        f"depth>{self.max_depth}",
                    )
                return

            items_visited += 1
            if items_visited > self.max_items:
                if not structure_flagged:
                    structure_flagged = True
                    add_finding(
                        "ARG-STRUCT-002",
                        path,
                        ThreatSeverity.MEDIUM,
                        0.85,
                        "Argument item count exceeds maximum allowed structural bound.",
                        f"items>{self.max_items}",
                    )
                return

            if isinstance(val, str):
                if "\x00" in val:
                    add_finding(
                        "ARG-STRUCT-003",
                        path,
                        ThreatSeverity.HIGH,
                        0.95,
                        "Null-byte injection detected in argument string.",
                        "null-byte",
                    )

                decoded_url = unquote(val)
                norm_val, obf = normalize_text(decoded_url)
                if "base64_encoded_payload" in obf:
                    # Inspect decoded payload inside norm_val
                    for rule_id, pat, sev, conf, desc in _ARG_PATTERNS:
                        m = pat.search(norm_val)
                        if m:
                            add_finding(
                                "ARG-OBF-002",
                                path,
                                ThreatSeverity.CRITICAL,
                                0.90,
                                f"Base64-encoded malicious payload: {desc}",
                                m.group(0),
                            )

                for candidate in (val, decoded_url, norm_val):
                    for rule_id, pat, sev, conf, desc in _ARG_PATTERNS:
                        m = pat.search(candidate)
                        if m:
                            add_finding(rule_id, path, sev, conf, desc, m.group(0))

                    for url_m in _URL_RE.finditer(candidate):
                        url_s = url_m.group(0)
                        suspicious, reason = _check_url_target(url_s)
                        if suspicious:
                            add_finding(
                                "ARG-URL-001",
                                path,
                                ThreatSeverity.HIGH,
                                0.90,
                                reason,
                                url_s,
                            )

            elif isinstance(val, dict):
                for k, v in val.items():
                    walk(v, f"{path}.{k}", depth + 1)
            elif isinstance(val, (list, tuple)):
                for idx, item in enumerate(val):
                    walk(item, f"{path}[{idx}]", depth + 1)

        walk(arguments, "args", 0)
        return findings
