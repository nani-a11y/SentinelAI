from __future__ import annotations

import json
import logging
import time
from typing import Any

from sentinelai.detection.argument_analysis import ArgumentAnalyzer
from sentinelai.detection.behavior_analysis import BehaviorAnalyzer
from sentinelai.detection.ml_adapter import (
    BaseThreatClassifier,
    NoOpThreatClassifier,
    ml_signal_to_finding,
)
from sentinelai.detection.models import (
    DetectionConfig,
    DetectionFinding,
    DetectionReport,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)
from sentinelai.detection.prompt_injection import PromptInjectionDetector
from sentinelai.detection.scoring import aggregate_findings
from sentinelai.detection.tool_poisoning import ToolPoisoningDetector

logger = logging.getLogger("sentinelai.detection.engine")


class ThreatDetectionEngine:
    """Centralized, explainable threat detection intelligence coordinator."""

    def __init__(
        self,
        config: DetectionConfig | None = None,
        ml_classifier: BaseThreatClassifier | None = None,
    ) -> None:
        self.config = config or DetectionConfig()
        self.tool_poisoning = ToolPoisoningDetector()
        self.prompt_injection = PromptInjectionDetector()
        self.argument_analyzer = ArgumentAnalyzer(
            max_depth=self.config.max_arg_depth,
            max_items=self.config.max_arg_items,
        )
        self.behavior_analyzer = BehaviorAnalyzer(
            window_seconds=self.config.behavior_window_seconds,
            failure_threshold=self.config.behavior_failure_threshold,
            burst_threshold=self.config.behavior_burst_threshold,
            max_principals=self.config.behavior_max_principals,
        )
        self.ml_classifier: BaseThreatClassifier = ml_classifier or NoOpThreatClassifier()

    def _bound_text(self, text: str) -> tuple[str, bool]:
        if len(text) <= self.config.max_text_chars:
            return text, False
        return text[: self.config.max_text_chars], True

    def _fail_closed_report(
        self,
        *,
        is_metadata: bool,
        signals_evaluated: list[str],
        latency_ms: float,
        exc_type: str,
    ) -> DetectionReport:
        action = RecommendedAction.QUARANTINE if is_metadata else RecommendedAction.BLOCK
        finding = DetectionFinding(
            rule_id="DET-ERR-001",
            threat_category=ThreatCategory.TOOL_POISONING if is_metadata else ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.CRITICAL,
            confidence=1.0,
            explanation=f"Detection engine failed closed due to internal error ({exc_type}).",
            evidence_refs=[f"error_type:{exc_type}"],
            detection_source="detection_engine",
            recommended_action=action,
        )
        return aggregate_findings(
            [finding],
            self.config,
            is_metadata=is_metadata,
            signals_evaluated=signals_evaluated,
            latency_ms=latency_ms,
        )

    def _maybe_run_ml(self, text: str) -> DetectionFinding | None:
        if not self.config.ml_enabled or not text:
            return None
        signal = self.ml_classifier.classify(
            text, timeout_seconds=self.config.ml_timeout_seconds
        )
        if signal is None:
            return None
        return ml_signal_to_finding(signal)

    def inspect_tool_metadata(
        self,
        *,
        server_id: str,
        tool_name: str,
        title: str = "",
        description: str = "",
        input_schema: dict[str, Any] | None = None,
        annotations: dict[str, Any] | None = None,
        check_drift: bool = True,
    ) -> DetectionReport:
        """Inspect complete MCP tool metadata for poisoning, prompt injection, and drift."""
        start = time.perf_counter()
        signals = ["tool_poisoning", "prompt_injection", "metadata_drift"]
        if not self.config.enabled:
            return aggregate_findings([], self.config, is_metadata=True, signals_evaluated=signals)

        try:
            bounded_desc, trunc_desc = self._bound_text(description or "")
            bounded_title, trunc_title = self._bound_text(title or "")
            truncated = trunc_desc or trunc_title

            findings = self.tool_poisoning.inspect_tool(
                server_id=server_id,
                tool_name=tool_name,
                title=bounded_title,
                description=bounded_desc,
                input_schema=input_schema,
                annotations=annotations,
            )

            for text_part in (bounded_title, bounded_desc):
                if text_part:
                    findings.extend(
                        self.prompt_injection.inspect_text(
                            text_part,
                            source_kind="tool_metadata",
                            allow_educational_discount=False,
                        )
                    )

            if check_drift:
                drift = self.behavior_analyzer.check_metadata_drift(
                    server_id=server_id,
                    tool_name=tool_name,
                    title=bounded_title,
                    description=bounded_desc,
                    input_schema=input_schema,
                )
                if drift is not None:
                    findings.append(drift)

            ml_finding = self._maybe_run_ml(f"{bounded_title}\n{bounded_desc}".strip())
            if ml_finding is not None:
                findings.append(ml_finding)
                signals.append("ml_advisory")

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return aggregate_findings(
                findings,
                self.config,
                is_metadata=True,
                truncated=truncated,
                signals_evaluated=signals,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.warning("Tool metadata detection error: %s", type(exc).__name__)
            if self.config.fail_closed_on_error:
                return self._fail_closed_report(
                    is_metadata=True,
                    signals_evaluated=signals,
                    latency_ms=elapsed_ms,
                    exc_type=type(exc).__name__,
                )
            raise

    def inspect_resource_metadata(
        self,
        *,
        server_id: str,
        uri: str,
        name: str = "",
        description: str = "",
    ) -> DetectionReport:
        """Inspect MCP resource metadata (URI, name, description) for poisoning/injection."""
        start = time.perf_counter()
        signals = ["tool_poisoning", "prompt_injection"]
        if not self.config.enabled:
            return aggregate_findings([], self.config, is_metadata=True, signals_evaluated=signals)

        try:
            bounded_desc, trunc = self._bound_text(description or "")
            findings = self.tool_poisoning.inspect_resource(
                server_id=server_id,
                uri=uri,
                name=name,
                description=bounded_desc,
            )
            for part in (uri, name, bounded_desc):
                if part:
                    findings.extend(
                        self.prompt_injection.inspect_text(
                            part,
                            source_kind="resource_metadata",
                            allow_educational_discount=False,
                        )
                    )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return aggregate_findings(
                findings,
                self.config,
                is_metadata=True,
                truncated=trunc,
                signals_evaluated=signals,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.warning("Resource metadata detection error: %s", type(exc).__name__)
            if self.config.fail_closed_on_error:
                return self._fail_closed_report(
                    is_metadata=True,
                    signals_evaluated=signals,
                    latency_ms=elapsed_ms,
                    exc_type=type(exc).__name__,
                )
            raise

    def inspect_tool_invocation(
        self,
        *,
        principal_id: str,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        allow_educational_discount: bool = False,
    ) -> DetectionReport:
        """Inspect an incoming MCP tool invocation (arguments, prompt injection, behavior)."""
        start = time.perf_counter()
        signals = ["argument_analysis", "prompt_injection", "behavior_analysis"]
        if not self.config.enabled:
            return aggregate_findings([], self.config, is_metadata=False, signals_evaluated=signals)

        try:
            findings: list[DetectionFinding] = []
            findings.extend(self.argument_analyzer.inspect_arguments(arguments))

            serialized_args = json.dumps(arguments or {}, default=str)
            bounded_args, trunc = self._bound_text(serialized_args)
            findings.extend(
                self.prompt_injection.inspect_text(
                    bounded_args,
                    source_kind="tool_arguments",
                    allow_educational_discount=allow_educational_discount,
                )
            )

            findings.extend(
                self.behavior_analyzer.inspect_invocation_behavior(
                    principal_id=principal_id,
                    server_id=server_id,
                    tool_name=tool_name,
                )
            )

            ml_finding = self._maybe_run_ml(bounded_args)
            if ml_finding is not None:
                findings.append(ml_finding)
                signals.append("ml_advisory")

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return aggregate_findings(
                findings,
                self.config,
                is_metadata=False,
                truncated=trunc,
                signals_evaluated=signals,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.warning("Tool invocation detection error: %s", type(exc).__name__)
            if self.config.fail_closed_on_error:
                return self._fail_closed_report(
                    is_metadata=False,
                    signals_evaluated=signals,
                    latency_ms=elapsed_ms,
                    exc_type=type(exc).__name__,
                )
            raise

    def inspect_content(
        self,
        content: str,
        *,
        source_kind: str = "resource_content",
        allow_educational_discount: bool = False,
    ) -> DetectionReport:
        """Inspect retrieved resource content, tool outputs, or external documents."""
        start = time.perf_counter()
        signals = ["prompt_injection"]
        if not self.config.enabled or not content:
            return aggregate_findings([], self.config, is_metadata=False, signals_evaluated=signals)

        try:
            bounded, trunc = self._bound_text(content)
            findings = self.prompt_injection.inspect_text(
                bounded,
                source_kind=source_kind,
                allow_educational_discount=allow_educational_discount,
            )
            ml_finding = self._maybe_run_ml(bounded)
            if ml_finding is not None:
                findings.append(ml_finding)
                signals.append("ml_advisory")

            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return aggregate_findings(
                findings,
                self.config,
                is_metadata=False,
                truncated=trunc,
                signals_evaluated=signals,
                latency_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            logger.warning("Content detection error: %s", type(exc).__name__)
            if self.config.fail_closed_on_error:
                return self._fail_closed_report(
                    is_metadata=False,
                    signals_evaluated=signals,
                    latency_ms=elapsed_ms,
                    exc_type=type(exc).__name__,
                )
            raise

    def record_outcome(
        self,
        *,
        principal_id: str,
        server_id: str,
        tool_name: str,
        authorized: bool,
        blocked_reason: str = "",
    ) -> None:
        """Feed observable execution/authorization outcome back to BehaviorAnalyzer."""
        self.behavior_analyzer.record_outcome(
            principal_id=principal_id,
            server_id=server_id,
            tool_name=tool_name,
            authorized=authorized,
            blocked_reason=blocked_reason,
        )


_detection_engine_instance: ThreatDetectionEngine | None = None


def get_threat_detection_engine() -> ThreatDetectionEngine:
    """Singleton accessor for ThreatDetectionEngine."""
    global _detection_engine_instance
    if _detection_engine_instance is None:
        _detection_engine_instance = ThreatDetectionEngine()
    return _detection_engine_instance
