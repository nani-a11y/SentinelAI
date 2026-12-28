from __future__ import annotations

from collections import deque
import threading

from sentinelai.policy.config_loader import validate_policy_set
from sentinelai.policy.defaults import build_default_policy_set
from sentinelai.policy.models import PolicyDecision, PolicyRule, PolicySet


class PolicyRegistry:
    """Thread-safe registry managing the active PolicySet and bounded decision history."""

    def __init__(self, initial_policy_set: PolicySet | None = None, max_decisions: int = 256) -> None:
        self._lock = threading.Lock()
        self._policy_set: PolicySet = validate_policy_set(
            initial_policy_set or build_default_policy_set()
        )
        self._decisions: deque[PolicyDecision] = deque(maxlen=max_decisions)

    def get_policy_set(self) -> PolicySet:
        with self._lock:
            return self._policy_set.model_copy(deep=True)

    def set_policy_set(self, policy_set: PolicySet) -> None:
        validated = validate_policy_set(policy_set)
        with self._lock:
            self._policy_set = validated

    def list_rules(self) -> list[PolicyRule]:
        with self._lock:
            return [r.model_copy(deep=True) for r in self._policy_set.rules]

    def record_decision(self, decision: PolicyDecision) -> None:
        with self._lock:
            self._decisions.append(decision.model_copy(deep=True))

    def list_decisions(self, limit: int = 50) -> list[PolicyDecision]:
        bounded = max(1, min(limit, 100))
        with self._lock:
            items = list(self._decisions)[-bounded:]
            return [d.model_copy(deep=True) for d in reversed(items)]

    def decision_count(self) -> int:
        with self._lock:
            return len(self._decisions)

    def reset_to_default(self) -> None:
        with self._lock:
            self._policy_set = validate_policy_set(build_default_policy_set())
            self._decisions.clear()
