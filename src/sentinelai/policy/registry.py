from __future__ import annotations

from collections import deque
from collections.abc import Callable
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
        self._on_policy_set_persist: Callable[[PolicySet], None] | None = None
        self._on_decision_persist: Callable[[PolicyDecision], None] | None = None

    def set_persistence_hooks(
        self,
        *,
        on_policy_set: Callable[[PolicySet], None] | None = None,
        on_decision: Callable[[PolicyDecision], None] | None = None,
    ) -> None:
        with self._lock:
            self._on_policy_set_persist = on_policy_set
            self._on_decision_persist = on_decision

    def hydrate(
        self,
        *,
        policy_set: PolicySet | None = None,
        decisions: list[PolicyDecision] | None = None,
    ) -> None:
        with self._lock:
            if policy_set is not None:
                self._policy_set = validate_policy_set(policy_set)
            if decisions is not None:
                self._decisions.clear()
                for d in decisions:
                    self._decisions.append(d.model_copy(deep=True))

    def get_policy_set(self) -> PolicySet:
        with self._lock:
            return self._policy_set.model_copy(deep=True)

    def set_policy_set(self, policy_set: PolicySet) -> None:
        validated = validate_policy_set(policy_set)
        with self._lock:
            self._policy_set = validated
            hook = self._on_policy_set_persist
        if hook is not None:
            hook(validated.model_copy(deep=True))

    def list_rules(self) -> list[PolicyRule]:
        with self._lock:
            return [r.model_copy(deep=True) for r in self._policy_set.rules]

    def record_decision(self, decision: PolicyDecision) -> None:
        copy_d = decision.model_copy(deep=True)
        with self._lock:
            self._decisions.append(copy_d)
            hook = self._on_decision_persist
        if hook is not None:
            hook(copy_d)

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
            hook = self._on_policy_set_persist
            default_ps = self._policy_set.model_copy(deep=True)
        if hook is not None:
            hook(default_ps)
