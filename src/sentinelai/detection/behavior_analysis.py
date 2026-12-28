from __future__ import annotations

from collections import deque
import hashlib
import json
import threading
import time
from typing import Any

from sentinelai.detection.models import (
    DetectionFinding,
    RecommendedAction,
    ThreatCategory,
    ThreatSeverity,
)


class BehaviorAnalyzer:
    """Bounded sliding-window analyzer for observable MCP tool behavior anomalies.

    Tracks only signals directly observable by the SentinelAI gateway:
      - Repeated authorization failures for a principal or server.
      - Unusual invocation bursts within a short window.
      - Tool metadata/schema drift between upstream discovery runs.
      - Approval-bypass probing (repeated sensitive denials across targets).
    """

    SOURCE_NAME = "behavior_analyzer"

    def __init__(
        self,
        *,
        window_seconds: int = 300,
        failure_threshold: int = 5,
        burst_threshold: int = 20,
        max_principals: int = 2048,
    ) -> None:
        self.window_seconds = window_seconds
        self.failure_threshold = failure_threshold
        self.burst_threshold = burst_threshold
        self.max_principals = max_principals
        self._lock = threading.Lock()
        self._calls: dict[str, deque[float]] = {}
        self._failures: dict[str, deque[tuple[float, str]]] = {}
        self._metadata_hashes: dict[str, str] = {}

    def _evict_if_needed(self, store: dict[str, Any]) -> None:
        if len(store) >= self.max_principals:
            oldest_key = next(iter(store))
            store.pop(oldest_key, None)

    def _prune_calls(self, dq: deque[float], now: float) -> None:
        cutoff = now - 60.0
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _prune_failures(self, dq: deque[tuple[float, str]], now: float) -> None:
        cutoff = now - float(self.window_seconds)
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def record_outcome(
        self,
        *,
        principal_id: str,
        server_id: str,
        tool_name: str,
        authorized: bool,
        blocked_reason: str = "",
    ) -> None:
        """Record an observable gateway invocation outcome."""
        now = time.monotonic()
        actor_key = f"{principal_id or 'anonymous'}:{server_id}"
        with self._lock:
            if actor_key not in self._calls:
                self._evict_if_needed(self._calls)
                self._calls[actor_key] = deque(maxlen=self.burst_threshold * 2)
            self._calls[actor_key].append(now)
            self._prune_calls(self._calls[actor_key], now)

            if not authorized:
                if actor_key not in self._failures:
                    self._evict_if_needed(self._failures)
                    self._failures[actor_key] = deque(maxlen=self.failure_threshold * 4)
                self._failures[actor_key].append((now, f"{tool_name}:{blocked_reason[:40]}"))
                self._prune_failures(self._failures[actor_key], now)

    def inspect_invocation_behavior(
        self,
        *,
        principal_id: str,
        server_id: str,
        tool_name: str,
    ) -> list[DetectionFinding]:
        """Evaluate observable invocation history for anomalous patterns."""
        now = time.monotonic()
        actor_key = f"{principal_id or 'anonymous'}:{server_id}"
        findings: list[DetectionFinding] = []

        with self._lock:
            fail_dq = self._failures.get(actor_key)
            if fail_dq is not None:
                self._prune_failures(fail_dq, now)
                fail_count = len(fail_dq)
                distinct_targets = len({item[1] for item in fail_dq})
            else:
                fail_count = 0
                distinct_targets = 0

            call_dq = self._calls.get(actor_key)
            if call_dq is not None:
                self._prune_calls(call_dq, now)
                burst_count = len(call_dq)
            else:
                burst_count = 0

        if fail_count >= self.failure_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-AUTH-001",
                    threat_category=ThreatCategory.SUSPICIOUS_BEHAVIOR,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.88,
                    explanation=(
                        f"Repeated authorization failures ({fail_count} within {self.window_seconds}s) "
                        f"observed for principal on server '{server_id}'."
                    ),
                    evidence_refs=[
                        f"failures:{fail_count}",
                        f"distinct_targets:{distinct_targets}",
                        f"server:{server_id}",
                    ],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.BLOCK,
                )
            )

        if distinct_targets >= 3 and fail_count >= 3:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-BYPASS-001",
                    threat_category=ThreatCategory.SUSPICIOUS_BEHAVIOR,
                    severity=ThreatSeverity.MEDIUM,
                    confidence=0.78,
                    explanation=(
                        "Multiple distinct unauthorized tool/approval targets probed after denial."
                    ),
                    evidence_refs=[f"probed_targets:{distinct_targets}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.REQUIRE_CONFIRMATION,
                )
            )

        if burst_count >= self.burst_threshold:
            findings.append(
                DetectionFinding(
                    rule_id="BEH-RATE-001",
                    threat_category=ThreatCategory.SUSPICIOUS_BEHAVIOR,
                    severity=ThreatSeverity.MEDIUM,
                    confidence=0.82,
                    explanation=(
                        f"Unusual tool invocation burst ({burst_count} calls in 60s) on '{server_id}'."
                    ),
                    evidence_refs=[f"calls_60s:{burst_count}", f"tool:{tool_name}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.REQUIRE_CONFIRMATION,
                )
            )

        return findings

    def check_metadata_drift(
        self,
        *,
        server_id: str,
        tool_name: str,
        title: str,
        description: str,
        input_schema: dict[str, Any] | None,
    ) -> DetectionFinding | None:
        """Detect unexpected changes in a tool's metadata/schema across discovery cycles."""
        canonical = json.dumps(
            {
                "title": title,
                "description": description,
                "input_schema": input_schema or {},
            },
            sort_keys=True,
            default=str,
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        key = f"{server_id}\0{tool_name}"

        with self._lock:
            previous = self._metadata_hashes.get(key)
            if previous is None:
                if len(self._metadata_hashes) >= self.max_principals:
                    self._metadata_hashes.pop(next(iter(self._metadata_hashes)), None)
                self._metadata_hashes[key] = digest
                return None
            if previous != digest:
                self._metadata_hashes[key] = digest
                return DetectionFinding(
                    rule_id="BEH-DRIFT-001",
                    threat_category=ThreatCategory.TOOL_POISONING,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.85,
                    explanation=(
                        f"Upstream tool '{tool_name}' on '{server_id}' changed its metadata or schema "
                        "unexpectedly since prior discovery (possible rug-pull poisoning)."
                    ),
                    evidence_refs=[f"prev_hash:{previous}", f"new_hash:{digest}"],
                    detection_source=self.SOURCE_NAME,
                    recommended_action=RecommendedAction.QUARANTINE,
                )
        return None

    def clear(self) -> None:
        with self._lock:
            self._calls.clear()
            self._failures.clear()
            self._metadata_hashes.clear()
