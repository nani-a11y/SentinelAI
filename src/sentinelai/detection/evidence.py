from __future__ import annotations

from sentinelai.security.secrets import SecretScanner

_secret_scanner = SecretScanner()


def sanitize_evidence(snippet: str, max_len: int = 120) -> str:
    """Redact any secrets and bound evidence length so findings never leak credentials."""
    if not snippet:
        return ""
    cleaned, _ = _secret_scanner.redact(str(snippet))
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned
