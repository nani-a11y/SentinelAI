from __future__ import annotations

from sentinelai.detection.models import ThreatSeverity
from sentinelai.policy.models import (
    PolicyCondition,
    PolicyOperation,
    PolicyOutcome,
    PolicyRule,
    PolicySet,
)
from sentinelai.security.authorization import PrincipalType


def build_default_policy_set() -> PolicySet:
    """Construct SentinelAI's built-in default-deny PolicySet (v4.0.0)."""
    return PolicySet(
        schema_version="1.0",
        policy_set_id="sentinelai-default-policy-set",
        version="4.0.0",
        description=(
            "Default-deny centralized policy set enforcing authentication, "
            "threat quarantine/blocking, and step-up approval boundaries."
        ),
        default_protected_outcome=PolicyOutcome.DENY,
        rules=[
            PolicyRule(
                policy_id="POL-AUTH-001",
                version="4.0.0",
                name="Deny Unauthenticated Protected Operations",
                description="Reject anonymous or unauthenticated principals on protected operations.",
                priority=1000,
                effect=PolicyOutcome.DENY,
                reason_code="AUTH_REQUIRED",
                explanation="Protected operation denied: verified caller authentication is required.",
                conditions=PolicyCondition(
                    require_authenticated=False,
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                    ],
                ),
            ),
            PolicyRule(
                policy_id="POL-THREAT-DISC-001",
                version="4.0.0",
                name="Quarantine Unsafe Discovered Metadata",
                description="Quarantine tools or resources flagged with HIGH/CRITICAL metadata risk.",
                priority=950,
                effect=PolicyOutcome.QUARANTINE,
                reason_code="METADATA_THREAT_QUARANTINE",
                explanation="Discovered MCP tool or resource quarantined due to threat detection findings.",
                conditions=PolicyCondition(
                    operations=[
                        PolicyOperation.TOOL_DISCOVERY,
                        PolicyOperation.RESOURCE_DISCOVERY,
                    ],
                    min_threat_severity=ThreatSeverity.HIGH,
                    min_risk_score=0.60,
                ),
            ),
            PolicyRule(
                policy_id="POL-THREAT-EXEC-001",
                version="4.0.0",
                name="Block High/Critical Execution or Content Threats",
                description="Deny execution or output delivery when detection flags HIGH/CRITICAL threats.",
                priority=950,
                effect=PolicyOutcome.DENY,
                reason_code="THREAT_BLOCKED",
                explanation="Operation blocked due to high-risk threat detection findings.",
                conditions=PolicyCondition(
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                        PolicyOperation.OUTPUT_INSPECTION,
                    ],
                    min_threat_severity=ThreatSeverity.HIGH,
                    min_risk_score=0.65,
                ),
            ),
            PolicyRule(
                policy_id="POL-THREAT-ESC-001",
                version="4.0.0",
                name="Escalate Medium-Risk Detection Signals",
                description="Escalate operations with medium-risk threat findings for explicit review.",
                priority=850,
                effect=PolicyOutcome.ESCALATE,
                reason_code="THREAT_ESCALATION_REQUIRED",
                explanation="Operation escalated due to moderate threat detection signals.",
                conditions=PolicyCondition(
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                    ],
                    min_threat_severity=ThreatSeverity.MEDIUM,
                    min_risk_score=0.40,
                ),
            ),
            PolicyRule(
                policy_id="POL-SENS-OWNER-001",
                version="4.0.0",
                name="Require Owner Sudo for Sensitive Operations",
                description="Sensitive tools, resources, and credentials require verified single-use owner sudo.",
                priority=800,
                effect=PolicyOutcome.REQUIRE_OWNER_SUDO,
                reason_code="OWNER_SUDO_REQUIRED",
                explanation="Sensitive operation requires verified single-use owner sudo confirmation.",
                conditions=PolicyCondition(
                    principal_types=[PrincipalType.OWNER],
                    require_authenticated=True,
                    sensitive_only=True,
                    require_sudo_verified=False,
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                    ],
                ),
            ),
            PolicyRule(
                policy_id="POL-SENS-AGENT-001",
                version="4.0.0",
                name="Require External Agent Confirmation for Sensitive Operations",
                description="Sensitive operations by external agents require explicit per-invocation human confirmation.",
                priority=800,
                effect=PolicyOutcome.REQUIRE_EXTERNAL_CONFIRMATION,
                reason_code="EXTERNAL_CONFIRMATION_REQUIRED",
                explanation="Sensitive operation requires explicit per-invocation confirmation for external agent.",
                conditions=PolicyCondition(
                    principal_types=[PrincipalType.EXTERNAL_AGENT],
                    require_authenticated=True,
                    sensitive_only=True,
                    require_explicit_confirmation=False,
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                    ],
                ),
            ),
            PolicyRule(
                policy_id="POL-ALLOW-SENS-OWNER-001",
                version="4.0.0",
                name="Allow Verified Owner Sensitive Operation",
                description="Allow sensitive operation when owner is authenticated and sudo-verified.",
                priority=300,
                effect=PolicyOutcome.ALLOW,
                reason_code="POLICY_ALLOW_OWNER_VERIFIED",
                explanation="Sensitive operation permitted for authenticated, sudo-verified owner.",
                conditions=PolicyCondition(
                    principal_types=[PrincipalType.OWNER],
                    require_authenticated=True,
                    sensitive_only=True,
                    require_sudo_verified=True,
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                    ],
                ),
            ),
            PolicyRule(
                policy_id="POL-ALLOW-SENS-AGENT-001",
                version="4.0.0",
                name="Allow Confirmed External Agent Sensitive Operation",
                description="Allow sensitive operation when external agent has explicit confirmation.",
                priority=300,
                effect=PolicyOutcome.ALLOW,
                reason_code="POLICY_ALLOW_AGENT_CONFIRMED",
                explanation="Sensitive operation permitted for authenticated, confirmed external agent.",
                conditions=PolicyCondition(
                    principal_types=[PrincipalType.EXTERNAL_AGENT],
                    require_authenticated=True,
                    sensitive_only=True,
                    require_explicit_confirmation=True,
                    operations=[
                        PolicyOperation.TOOL_EXECUTION,
                        PolicyOperation.RESOURCE_READ,
                        PolicyOperation.CREDENTIAL_ACCESS,
                    ],
                ),
            ),
            PolicyRule(
                policy_id="POL-ALLOW-SAFE-EXEC-001",
                version="4.0.0",
                name="Allow Non-Sensitive Authenticated Tool Execution",
                description="Allow authenticated non-sensitive tool execution when no threat blocks apply.",
                priority=200,
                effect=PolicyOutcome.ALLOW,
                reason_code="POLICY_ALLOW_SAFE_TOOL",
                explanation="Non-sensitive tool execution permitted for authenticated principal.",
                conditions=PolicyCondition(
                    require_authenticated=True,
                    sensitive_only=False,
                    operations=[PolicyOperation.TOOL_EXECUTION],
                ),
            ),
            PolicyRule(
                policy_id="POL-ALLOW-DISC-OUT-001",
                version="4.0.0",
                name="Allow Clean Discovery and Output Inspection",
                description="Allow discovery and output inspection when no threat findings trigger.",
                priority=200,
                effect=PolicyOutcome.ALLOW,
                reason_code="POLICY_ALLOW_CLEAN_METADATA_OR_OUTPUT",
                explanation="Discovery or output inspection passed centralized policy checks.",
                conditions=PolicyCondition(
                    operations=[
                        PolicyOperation.TOOL_DISCOVERY,
                        PolicyOperation.RESOURCE_DISCOVERY,
                        PolicyOperation.OUTPUT_INSPECTION,
                    ],
                ),
            ),
        ],
    )
