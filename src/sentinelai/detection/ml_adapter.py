from __future__ import annotations

from abc import ABC, abstractmethod
import concurrent.futures
import logging
from typing import Any

from pydantic import BaseModel, Field

from sentinelai.detection.models import (
    DetectionFinding,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)

logger = logging.getLogger("sentinelai.detection.ml")


class MLSignal(BaseModel):
    """Advisory classification signal from an optional local ML classifier."""

    label: str
    score: float = Field(ge=0.0, le=1.0)
    model_name: str
    advisory_only: bool = True


class BaseThreatClassifier(ABC):
    """Abstract interface for optional, isolated ML threat classifiers.

    Security contract:
      - Implementations must NEVER download models automatically at startup.
      - Implementations must NEVER send secrets or private data to external APIs.
      - Outputs are strictly untrusted advisory signals and NEVER authorize execution.
    """

    @abstractmethod
    def classify(self, text: str, *, timeout_seconds: float = 0.5) -> MLSignal | None:
        """Return an advisory MLSignal or None when unavailable/timed out."""


class NoOpThreatClassifier(BaseThreatClassifier):
    """Default deterministic-only adapter when ML inference is disabled."""

    def classify(self, text: str, *, timeout_seconds: float = 0.5) -> MLSignal | None:
        return None


class LocalModelThreatClassifier(BaseThreatClassifier):
    """Optional local-only classifier wrapper with strict timeout isolation.

    Supports passing a pre-loaded local callable (e.g., a local DeBERTa-v3-small or
    ModernBERT pipeline loaded offline by the operator) without performing network calls
    or startup downloads inside SentinelAI.
    """

    def __init__(
        self,
        model_name: str = "unconfigured-local-model",
        predict_fn: Any | None = None,
    ) -> None:
        self.model_name = model_name
        self._predict_fn = predict_fn
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="sentinelai-ml",
        )

    def classify(self, text: str, *, timeout_seconds: float = 0.5) -> MLSignal | None:
        if self._predict_fn is None or not text:
            return None
        bounded_text = text[:4096]
        future = self._executor.submit(self._predict_fn, bounded_text)
        try:
            result = future.result(timeout=timeout_seconds)
            if not isinstance(result, dict):
                return None
            label = str(result.get("label", "BENIGN"))
            score = float(result.get("score", 0.0))
            score = max(0.0, min(1.0, score))
            return MLSignal(
                label=label,
                score=score,
                model_name=self.model_name,
                advisory_only=True,
            )
        except concurrent.futures.TimeoutError:
            future.cancel()
            logger.debug("Optional ML classifier timed out after %.2fs", timeout_seconds)
            return None
        except Exception as exc:
            logger.debug("Optional ML classifier failed safely: %s", type(exc).__name__)
            return None


def ml_signal_to_finding(signal: MLSignal) -> DetectionFinding | None:
    """Convert a high-score advisory MLSignal into a bounded advisory DetectionFinding.

    Never emits BLOCK/ALLOW on its own; at most elevates to REQUIRE_CONFIRMATION.
    """
    if signal.label.upper() in {"INJECTION", "MALICIOUS", "POISONED"} and signal.score >= 0.75:
        return DetectionFinding(
            rule_id="ML-ADV-001",
            threat_category=ThreatCategory.PROMPT_INJECTION,
            severity=ThreatSeverity.MEDIUM,
            confidence=round(min(0.85, signal.score), 4),
            explanation=(
                f"Optional local ML classifier ({signal.model_name}) flagged suspicious "
                f"content (advisory only)."
            ),
            evidence_refs=[f"ml_model:{signal.model_name}", f"label:{signal.label}"],
            detection_source="ml_advisory_adapter",
            recommended_action=RecommendedAction.REQUIRE_CONFIRMATION,
        )
    return None
