from __future__ import annotations

import json
from pathlib import Path

from sentinelai.policy.models import PolicySet
from sentinelai.security.secrets import SecretScanner

_MAX_POLICY_BYTES = 262_144
_secret_scanner = SecretScanner()


def validate_policy_set(policy_set: PolicySet) -> PolicySet:
    """Validate structural invariants on a PolicySet (unique IDs, no embedded secrets)."""
    seen_ids: set[str] = set()
    for rule in policy_set.rules:
        if rule.policy_id in seen_ids:
            raise ValueError(f"Duplicate policy_id in PolicySet: '{rule.policy_id}'")
        seen_ids.add(rule.policy_id)

    serialized = policy_set.model_dump_json()
    if _secret_scanner.scan(serialized):
        raise ValueError("Policy configuration rejected: embedded secrets or credentials detected.")

    return policy_set


def load_policy_set_from_text(raw_text: str, *, fmt: str = "json") -> PolicySet:
    """Safely parse and validate a JSON or YAML PolicySet without code execution."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Policy configuration text must not be empty.")
    if len(raw_text.encode("utf-8")) > _MAX_POLICY_BYTES:
        raise ValueError(f"Policy configuration exceeds {_MAX_POLICY_BYTES} byte limit.")

    fmt_lower = fmt.strip().lower()
    if fmt_lower == "json":
        data = json.loads(raw_text)
    elif fmt_lower in {"yaml", "yml"}:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("YAML policy parsing requires PyYAML to be installed.") from exc
        data = yaml.safe_load(raw_text)
    else:
        raise ValueError(f"Unsupported policy format '{fmt}'. Expected 'json' or 'yaml'.")

    if not isinstance(data, dict):
        raise ValueError("Policy configuration root must be a mapping/object.")

    policy_set = PolicySet.model_validate(data)
    return validate_policy_set(policy_set)


def load_policy_set_from_file(path: str | Path) -> PolicySet:
    """Load and validate a PolicySet from a local JSON or YAML file."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"Policy file not found: {p}")
    raw = p.read_text(encoding="utf-8")
    suffix = p.suffix.lstrip(".").lower()
    fmt = "yaml" if suffix in {"yaml", "yml"} else "json"
    return load_policy_set_from_text(raw, fmt=fmt)
