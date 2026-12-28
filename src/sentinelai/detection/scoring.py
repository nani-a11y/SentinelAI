from __future__ import annotations

from sentinelai.detection.models import (
    DetectionConfig,
    DetectionFinding,
    DetectionReport,
    RecommendedAction,
    ThreatSeverity,
)

# Documented base severity weights on [0.0, 1.0].
# Severity measures potential impact; confidence measures certainty of observation.
SEVERITY_WEIGHTS: dict[ThreatSeverity, float] = {
    ThreatSeverity.INFO: 0.05,
    ThreatSeverity.LOW: 0.25,
    ThreatSeverity.MEDIUM: 0.55,
    ThreatSeverity.HIGH: 0.85,
    ThreatSeverity.CRITICAL: 0.98,
}

SEVERITY_ORDER: dict[ThreatSeverity, int] = {
    ThreatSeverity.INFO: 0,
    ThreatSeverity.LOW: 1,
    ThreatSeverity.MEDIUM: 2,
    ThreatSeverity.HIGH: 3,
    ThreatSeverity.CRITICAL: 4,
}

ACTION_ORDER: dict[RecommendedAction, int] = {
    RecommendedAction.ALLOW: 0,
    RecommendedAction.MONITOR: 1,
    RecommendedAction.REQUIRE_CONFIRMATION: 2,
    RecommendedAction.QUARANTINE: 3,
    RecommendedAction.BLOCK: 4,
}


def compute_risk_score(findings: list[DetectionFinding]) -> float:
    """Compute bounded [0.0, 1.0] risk score using confidence-weighted asymptotic combination.

    Formula:
      w_i = SEVERITY_WEIGHTS[finding.severity] * finding.confidence
      base_risk = 1.0 - prod(1.0 - w_i)
      If >= 2 distinct threat categories OR >= 2 distinct detection sources corroborate,
      apply a +0.08 multi-signal corroboration boost (capped at 1.0).
    """
    if not findings:
        return 0.0

    survival = 1.0
    for finding in findings:
        weight = SEVERITY_WEIGHTS[finding.severity] * finding.confidence
        weight = max(0.0, min(1.0, weight))
        survival *= 1.0 - weight

    risk = 1.0 - survival

    distinct_categories = {f.threat_category for f in findings}
    distinct_sources = {f.detection_source for f in findings}
    if len(distinct_categories) >= 2 or (len(distinct_sources) >= 2 and risk >= 0.25):
        risk = min(1.0, risk + 0.08)

    return round(max(0.0, min(1.0, risk)), 4)


def aggregate_findings(
    findings: list[DetectionFinding],
    config: DetectionConfig,
    *,
    is_metadata: bool = False,
    truncated: bool = False,
    signals_evaluated: list[str] | None = None,
    latency_ms: float = 0.0,
) -> DetectionReport:
    """Aggregate findings into a DetectionReport with deterministic action resolution."""
    if not findings:
        return DetectionReport(
            findings=[],
            risk_score=0.0,
            max_severity=ThreatSeverity.INFO,
            max_confidence=0.0,
            recommended_action=RecommendedAction.ALLOW,
            is_blocked=False,
            should_quarantine=False,
            summary="No threats detected.",
            truncated=truncated,
            signals_evaluated=list(signals_evaluated or []),
            latency_ms=round(latency_ms, 3),
        )

    risk_score = compute_risk_score(findings)
    max_sev = max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
    max_conf = round(max(f.confidence for f in findings), 4)
    highest_finding_action = max(
        findings, key=lambda f: ACTION_ORDER[f.recommended_action]
    ).recommended_action

    # Determine action from risk thresholds and explicit finding actions
    if risk_score >= config.block_risk_threshold or highest_finding_action == RecommendedAction.BLOCK:
        action = RecommendedAction.QUARANTINE if is_metadata else RecommendedAction.BLOCK
    elif (
        is_metadata and risk_score >= config.quarantine_risk_threshold
    ) or highest_finding_action == RecommendedAction.QUARANTINE:
        action = RecommendedAction.QUARANTINE
    elif (
        risk_score >= config.confirmation_risk_threshold
        or highest_finding_action == RecommendedAction.REQUIRE_CONFIRMATION
    ):
        action = RecommendedAction.REQUIRE_CONFIRMATION
    else:
        action = RecommendedAction.MONITOR

    is_blocked = action == RecommendedAction.BLOCK
    should_quarantine = action == RecommendedAction.QUARANTINE

    categories_str = ", ".join(sorted({f.threat_category.value for f in findings}))
    summary = (
        f"Detected {len(findings)} finding(s) [{categories_str}] "
        f"(risk={risk_score:.2f}, max_severity={max_sev.value}, action={action.value})."
    )

    return DetectionReport(
        findings=findings,
        risk_score=risk_score,
        max_severity=max_sev,
        max_confidence=max_conf,
        recommended_action=action,
        is_blocked=is_blocked,
        should_quarantine=should_quarantine,
        summary=summary,
        truncated=truncated,
        signals_evaluated=list(signals_evaluated or []),
        latency_ms=round(latency_ms, 3),
    )
