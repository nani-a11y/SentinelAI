from collections import OrderedDict
from collections.abc import Callable
import datetime
from enum import Enum
import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any

from pydantic import BaseModel, Field

from sentinelai.security.events import emit_security_event
from sentinelai.security.secrets import SecretMatch, SecretScanner

UNAUTHORIZED_CREDENTIAL_MESSAGE = "You are not authorized to access this information."

_RESOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_ACTION_RE = re.compile(r"^(read|write|rotate|list)$")


class PrincipalType(str, Enum):
    """Caller identity category for protected-resource authorization."""

    OWNER = "owner"
    EXTERNAL_AGENT = "external_agent"
    USER = "user"
    ANONYMOUS = "anonymous"


class VerifiedPrincipal(BaseModel):
    """Server-verified identity and session state. Never constructed from untrusted client JSON."""

    principal_type: PrincipalType = PrincipalType.ANONYMOUS
    principal_id: str = "anonymous"
    session_id: str = ""
    scoped_permissions: list[str] = Field(default_factory=list)
    is_authenticated: bool = False
    sudo_verified: bool = False
    explicit_confirmation: bool = False
    sudo_resource_type: str | None = None
    sudo_resource_name: str | None = None
    sudo_action: str | None = None


class ResourceAccessRequest(BaseModel):
    """Requested protected resource and action (untrusted target descriptor)."""

    resource_type: str = "credentials"
    resource_name: str = ""
    action: str = "read"


class AuthorizationDecision(BaseModel):
    """Fail-closed authorization verdict for protected resource access."""

    is_authorized: bool = False
    status: str = "DENIED"  # AUTHORIZED, DENIED, REAUTH_REQUIRED
    reason: str = UNAUTHORIZED_CREDENTIAL_MESSAGE
    requires_reauth: bool = False
    granted_scope: str | None = None


class RetrievedDataGuardResult(BaseModel):
    """Result of scanning and gating retrieved data before returning to an agent."""

    is_blocked: bool = False
    is_redacted: bool = False
    sanitized_content: str
    secrets_detected: int = 0
    secret_types: list[str] = Field(default_factory=list)
    reason: str = "Retrieved data passed security inspection."


def hash_owner_password(password: str) -> str:
    """Hash owner password using scrypt with a random 16-byte salt."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = secrets.token_bytes(16)
    n, r, p, dklen = 16384, 8, 1, 32
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=dklen,
    )
    return f"scrypt${n}${r}${p}${salt.hex()}${digest.hex()}"


def verify_owner_password(password: str, encoded_hash: str) -> bool:
    """Verify owner password against a stored scrypt hash in constant time."""
    if not password or not encoded_hash:
        return False
    try:
        algo, n_s, r_s, p_s, salt_hex, digest_hex = encoded_hash.split("$", 5)
        if algo != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(bytes.fromhex(digest_hex)),
        )
        return hmac.compare_digest(derived, bytes.fromhex(digest_hex))
    except Exception:
        return False


def is_specific_permission(permission: str) -> bool:
    """Ensure permission is resource-specific (<type>:<action>:<resource>) without wildcards."""
    parts = permission.split(":")
    if len(parts) != 3:
        return False
    res_type, action, res_name = parts
    if "*" in permission:
        return False
    return bool(
        res_type in {"credentials", "secrets", "config"}
        and _ACTION_RE.match(action)
        and _RESOURCE_NAME_RE.match(res_name)
    )


def build_required_permission(resource_type: str, action: str, resource_name: str) -> str:
    """Construct canonical least-privilege permission string."""
    return f"{resource_type.strip()}:{action.strip()}:{resource_name.strip()}"


class AuthRateLimiter:
    """Bounded in-memory brute-force protection with sliding window and progressive lockout."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        base_lockout_seconds: int = 30,
        max_lockout_seconds: int = 300,
        max_keys: int = 1024,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.base_lockout_seconds = base_lockout_seconds
        self.max_lockout_seconds = max_lockout_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._records: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _evict_if_needed(self, now: float) -> None:
        expired = [
            k
            for k, rec in self._records.items()
            if now > rec.get("locked_until", 0.0)
            and (now - rec.get("window_start", 0.0)) > self.window_seconds
        ]
        for k in expired:
            self._records.pop(k, None)
        while len(self._records) > self.max_keys:
            self._records.popitem(last=False)

    def check_allowed(self, keys: list[str], now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) across all tracking keys."""
        ts = time.time() if now is None else now
        retry_after = 0
        with self._lock:
            self._evict_if_needed(ts)
            for key in keys:
                rec = self._records.get(key)
                if not rec:
                    continue
                locked_until = rec.get("locked_until", 0.0)
                if locked_until > ts:
                    retry_after = max(retry_after, int(locked_until - ts) + 1)
                    self._records.move_to_end(key)
        return (retry_after == 0), retry_after

    def record_failure(self, keys: list[str], now: float | None = None) -> int:
        """Record a failed auth attempt and return lockout duration if triggered."""
        ts = time.time() if now is None else now
        max_lockout = 0
        with self._lock:
            self._evict_if_needed(ts)
            for key in keys:
                rec = self._records.get(key)
                if not rec or (ts - rec["window_start"]) > self.window_seconds:
                    rec = {
                        "count": 0,
                        "window_start": ts,
                        "lockout_strikes": rec.get("lockout_strikes", 0) if rec else 0,
                        "locked_until": 0.0,
                    }
                rec["count"] += 1
                if rec["count"] >= self.max_attempts:
                    strikes = rec["lockout_strikes"]
                    duration = min(
                        self.max_lockout_seconds,
                        self.base_lockout_seconds * (2**strikes),
                    )
                    rec["locked_until"] = ts + duration
                    rec["lockout_strikes"] = strikes + 1
                    rec["count"] = 0
                    rec["window_start"] = ts
                    max_lockout = max(max_lockout, duration)
                self._records[key] = rec
                self._records.move_to_end(key)
            self._evict_if_needed(ts)
        return max_lockout

    def record_success(self, keys: list[str]) -> None:
        """Reset failure counters on successful authentication."""
        with self._lock:
            for key in keys:
                self._records.pop(key, None)


class AuthService:
    """Server-side authentication, sudo step-up verification, and external agent registry."""

    def __init__(self, rate_limiter: AuthRateLimiter | None = None) -> None:
        self._lock = threading.Lock()
        from sentinelai.config import get_settings

        configured_key = get_settings().auth_signing_key
        if configured_key and configured_key.strip():
            self._signing_key = hashlib.sha256(configured_key.strip().encode("utf-8")).digest()
        else:
            self._signing_key = secrets.token_bytes(32)
        self._owner_password_hash: str | None = None
        self._owner_allowed_permissions: set[str] = set()
        self.rate_limiter = rate_limiter or AuthRateLimiter()
        # session_token -> dict
        self._sessions: dict[str, dict[str, Any]] = {}
        # session_id -> revoked_at
        self._revoked_sessions: dict[str, float] = {}
        # sudo_token -> dict
        self._sudo_tokens: dict[str, dict[str, Any]] = {}
        # confirm_token -> dict (per-invocation external-agent human approval)
        self._confirm_tokens: dict[str, dict[str, Any]] = {}
        # agent_id -> dict (token_digest, permissions, expires_at)
        self._external_agents: dict[str, dict[str, Any]] = {}
        self._on_session_created: Callable[[dict[str, Any]], None] | None = None
        self._on_session_revoked: Callable[[str, float], None] | None = None
        self._on_agent_upserted: Callable[[dict[str, Any]], None] | None = None

    def set_persistence_hooks(
        self,
        *,
        on_session_created: Callable[[dict[str, Any]], None] | None = None,
        on_session_revoked: Callable[[str, float], None] | None = None,
        on_agent_upserted: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        with self._lock:
            self._on_session_created = on_session_created
            self._on_session_revoked = on_session_revoked
            self._on_agent_upserted = on_agent_upserted

    def hydrate_persistence(
        self,
        *,
        agents: list[dict[str, Any]] | None = None,
        sessions: list[dict[str, Any]] | None = None,
    ) -> None:
        """Hydrate external agents and owner sessions/revocations from durable storage."""
        now = time.time()
        with self._lock:
            if agents is not None:
                for ag in agents:
                    aid = str(ag["agent_id"])
                    self._external_agents[aid] = dict(ag)
            if sessions is not None:
                # Prune already-expired revoked sessions from memory
                self._revoked_sessions = {
                    sid: exp for sid, exp in self._revoked_sessions.items() if exp > now
                }
                for sess in sessions:
                    sid = str(sess["session_id"])
                    exp = float(sess.get("expires_at", 0.0))
                    if exp <= now:
                        continue
                    revoked_at = sess.get("revoked_at")
                    if revoked_at is not None:
                        self._sessions.pop(sid, None)
                        self._revoked_sessions[sid] = exp
                    else:
                        ptype_raw = sess.get("principal_type", PrincipalType.OWNER.value)
                        try:
                            ptype = PrincipalType(ptype_raw)
                        except ValueError:
                            ptype = PrincipalType.OWNER
                        self._sessions[sid] = {
                            "principal_type": ptype,
                            "principal_id": str(sess.get("principal_id", "owner")),
                            "session_id": sid,
                            "scoped_permissions": list(sess.get("scoped_permissions", [])),
                            "expires_at": exp,
                            "created_at": float(sess.get("created_at", now)),
                        }

    def _sign_token_id(self, token_id: str) -> str:
        sig = hmac.new(
            self._signing_key, token_id.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return f"{token_id}.{sig}"

    def _verify_signed_token(self, full_token: str) -> str | None:
        if not full_token or "." not in full_token:
            return None
        token_id, sig = full_token.rsplit(".", 1)
        expected = hmac.new(
            self._signing_key, token_id.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return token_id

    def set_owner_permissions(self, permissions: list[str]) -> list[str]:
        """Configure server-controlled maximum owner permissions (never client-supplied)."""
        valid = {p for p in permissions if is_specific_permission(p)}
        with self._lock:
            self._owner_allowed_permissions = valid
        return sorted(valid)

    def set_owner_password(
        self,
        password: str,
        allowed_permissions: list[str] | None = None,
    ) -> None:
        """Configure or rotate the owner password (stored exclusively as scrypt hash)."""
        pw_hash = hash_owner_password(password)
        with self._lock:
            self._owner_password_hash = pw_hash
            if allowed_permissions is not None:
                self._owner_allowed_permissions = {
                    p for p in allowed_permissions if is_specific_permission(p)
                }

    def has_owner_password(self) -> bool:
        with self._lock:
            return self._owner_password_hash is not None

    def login_owner(
        self,
        password: str,
        scoped_permissions: list[str] | None = None,
        ttl_seconds: int = 1800,
        client_id: str = "unknown",
    ) -> dict[str, Any] | None:
        """Authenticate owner with rate limiting and server-controlled permission scoping."""
        rate_keys = [f"login:client:{client_id}", "login:account:owner"]
        allowed, _ = self.rate_limiter.check_allowed(rate_keys)
        if not allowed:
            return None

        with self._lock:
            pw_hash = self._owner_password_hash
            server_allowed = set(self._owner_allowed_permissions)
        if not pw_hash or not verify_owner_password(password, pw_hash):
            self.rate_limiter.record_failure(rate_keys)
            emit_security_event(
                event_type="owner_login_failed",
                severity="HIGH",
                action="BLOCKED",
                risk_score=0.80,
                details={"principal_type": "owner", "reason": "invalid_credentials"},
            )
            return None

        self.rate_limiter.record_success(rate_keys)
        # Never grant any permission not authorized by server-side policy.
        # If client requests a narrower list, intersect with server policy; never expand.
        if scoped_permissions:
            valid_perms = sorted(
                p for p in scoped_permissions if p in server_allowed and is_specific_permission(p)
            )
        else:
            valid_perms = sorted(server_allowed)
        session_id = secrets.token_urlsafe(24)
        now = time.time()
        expires_at = now + max(1, ttl_seconds)
        signed = self._sign_token_id(session_id)

        sess_rec = {
            "principal_type": PrincipalType.OWNER,
            "principal_id": "owner",
            "session_id": session_id,
            "scoped_permissions": valid_perms,
            "expires_at": expires_at,
            "created_at": now,
        }
        with self._lock:
            self._sessions[session_id] = sess_rec
            hook = self._on_session_created
        if hook is not None:
            hook(dict(sess_rec))

        return {
            "access_token": signed,
            "session_id": session_id,
            "expires_at": datetime.datetime.fromtimestamp(
                expires_at, tz=datetime.timezone.utc
            ).isoformat(),
            "scoped_permissions": valid_perms,
        }

    def logout_owner(self, bearer_token: str | None) -> str | None:
        """Revoke an authenticated owner session and any bound sudo tokens server-side."""
        principal = self.authenticate_bearer_token(bearer_token)
        if (
            not principal.is_authenticated
            or principal.principal_type != PrincipalType.OWNER
            or not principal.session_id
        ):
            return None
        session_id = principal.session_id
        now = time.time()
        with self._lock:
            sess = self._sessions.pop(session_id, None)
            exp = float(sess.get("expires_at", now + 1800)) if sess else now + 1800
            self._revoked_sessions = {
                sid: expiry for sid, expiry in self._revoked_sessions.items() if expiry > now
            }
            self._revoked_sessions[session_id] = exp
            stale_sudo = [
                tid
                for tid, rec in self._sudo_tokens.items()
                if rec.get("session_id") == session_id
            ]
            for tid in stale_sudo:
                self._sudo_tokens.pop(tid, None)
            hook = self._on_session_revoked
        if hook is not None:
            hook(session_id, now)
        emit_security_event(
            event_type="owner_logout",
            severity="INFO",
            action="ALLOWED",
            risk_score=0.0,
            details={"principal_type": "owner", "session_id": session_id[:12]},
        )
        return session_id

    def issue_sudo_token(
        self,
        bearer_token: str,
        password: str,
        resource_type: str = "credentials",
        resource_name: str = "",
        action: str = "read",
        explicit_confirmation: bool = False,
        ttl_seconds: int = 120,
        single_use: bool = True,
        client_id: str = "unknown",
    ) -> dict[str, Any] | None:
        """Issue a short-lived, resource+action+session-bound sudo confirmation token."""
        principal = self.authenticate_bearer_token(bearer_token)
        if (
            not principal.is_authenticated
            or principal.principal_type != PrincipalType.OWNER
            or not explicit_confirmation
            or not _RESOURCE_NAME_RE.match(resource_name)
            or not _ACTION_RE.match(action)
        ):
            return None

        rate_keys = [f"sudo:client:{client_id}", f"sudo:account:{principal.principal_id}"]
        allowed, _ = self.rate_limiter.check_allowed(rate_keys)
        if not allowed:
            return None

        with self._lock:
            pw_hash = self._owner_password_hash
        if not pw_hash or not verify_owner_password(password, pw_hash):
            self.rate_limiter.record_failure(rate_keys)
            emit_security_event(
                event_type="owner_sudo_failed",
                severity="HIGH",
                action="BLOCKED",
                risk_score=0.85,
                details={
                    "principal_id": principal.principal_id,
                    "resource_name": resource_name,
                    "action": action,
                },
            )
            return None

        self.rate_limiter.record_success(rate_keys)

        sudo_id = secrets.token_urlsafe(24)
        expires_at = time.time() + max(1, ttl_seconds)
        signed_sudo = self._sign_token_id(sudo_id)

        with self._lock:
            self._sudo_tokens[sudo_id] = {
                "principal_id": principal.principal_id,
                "session_id": principal.session_id,
                "resource_type": resource_type,
                "resource_name": resource_name,
                "action": action,
                "explicit_confirmation": True,
                "single_use": single_use,
                "used": False,
                "expires_at": expires_at,
            }

        return {
            "sudo_token": signed_sudo,
            "resource_type": resource_type,
            "resource_name": resource_name,
            "action": action,
            "expires_at": datetime.datetime.fromtimestamp(
                expires_at, tz=datetime.timezone.utc
            ).isoformat(),
        }

    def register_external_agent(
        self,
        agent_id: str,
        scoped_permissions: list[str],
        ttl_seconds: int = 3600,
        *,
        name: str = "",
        description: str = "",
        framework: str = "generic_mcp",
    ) -> str:
        """Register an external agent with cryptographic credentials and resource-specific scopes."""
        clean_id = agent_id.strip()
        if not clean_id or not _AGENT_ID_RE.match(clean_id):
            raise ValueError("Invalid agent_id format.")
        valid_perms = [p for p in scoped_permissions if is_specific_permission(p)]
        raw_secret = secrets.token_urlsafe(32)
        digest = hmac.new(
            self._signing_key, raw_secret.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        now = time.time()
        expires_at = now + max(1, ttl_seconds)
        with self._lock:
            self._external_agents[clean_id] = {
                "agent_id": clean_id,
                "name": name.strip()[:128] if name else clean_id,
                "description": description.strip()[:512] if description else "",
                "framework": framework.strip()[:64] if framework else "generic_mcp",
                "status": "active",
                "secret_digest": digest,
                "scoped_permissions": valid_perms,
                "created_at": now,
                "rotated_at": None,
                "expires_at": expires_at,
            }
            agent_copy = dict(self._external_agents[clean_id])
            hook = self._on_agent_upserted
        if hook is not None:
            hook(agent_copy)
        emit_security_event(
            event_type="external_agent_registered",
            severity="INFO",
            action="ALLOWED",
            risk_score=0.0,
            details={"agent_id": clean_id, "framework": framework, "scope_count": len(valid_perms)},
        )
        return f"agent:{clean_id}.{raw_secret}"

    def revoke_external_agent(self, agent_id: str) -> bool:
        """Revoke an external agent's credentials immediately."""
        clean_id = agent_id.strip()
        with self._lock:
            rec = self._external_agents.get(clean_id)
            if not rec:
                return False
            rec["status"] = "revoked"
            rec["secret_digest"] = ""
            agent_copy = dict(rec)
            hook = self._on_agent_upserted
        if hook is not None:
            hook(agent_copy)
        emit_security_event(
            event_type="external_agent_revoked",
            severity="MEDIUM",
            action="BLOCKED",
            risk_score=0.30,
            details={"agent_id": clean_id},
        )
        return True

    def rotate_external_agent_token(
        self, agent_id: str, ttl_seconds: int = 3600
    ) -> str | None:
        """Rotate an active external agent's bearer token, invalidating the prior secret."""
        clean_id = agent_id.strip()
        raw_secret = secrets.token_urlsafe(32)
        digest = hmac.new(
            self._signing_key, raw_secret.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        now = time.time()
        with self._lock:
            rec = self._external_agents.get(clean_id)
            if not rec or rec.get("status") != "active":
                return None
            rec["secret_digest"] = digest
            rec["rotated_at"] = now
            rec["expires_at"] = now + max(1, ttl_seconds)
            agent_copy = dict(rec)
            hook = self._on_agent_upserted
        if hook is not None:
            hook(agent_copy)
        emit_security_event(
            event_type="external_agent_token_rotated",
            severity="INFO",
            action="ALLOWED",
            risk_score=0.0,
            details={"agent_id": clean_id},
        )
        return f"agent:{clean_id}.{raw_secret}"

    def get_external_agent_metadata(self, agent_id: str) -> dict[str, Any] | None:
        """Return sanitized registration metadata for an external agent (never secrets/digests)."""
        clean_id = agent_id.strip()
        now = time.time()
        with self._lock:
            rec = self._external_agents.get(clean_id)
            if not rec:
                return None
            status_val = rec.get("status", "active")
            if status_val == "active" and now > rec["expires_at"]:
                status_val = "expired"
            return {
                "agent_id": rec.get("agent_id", clean_id),
                "name": rec.get("name", clean_id),
                "description": rec.get("description", ""),
                "framework": rec.get("framework", "generic_mcp"),
                "status": status_val,
                "scoped_permissions": list(rec.get("scoped_permissions", [])),
                "created_at": datetime.datetime.fromtimestamp(
                    rec.get("created_at", now), tz=datetime.timezone.utc
                ).isoformat(),
                "expires_at": datetime.datetime.fromtimestamp(
                    rec["expires_at"], tz=datetime.timezone.utc
                ).isoformat(),
                "rotated_at": (
                    datetime.datetime.fromtimestamp(
                        rec["rotated_at"], tz=datetime.timezone.utc
                    ).isoformat()
                    if rec.get("rotated_at")
                    else None
                ),
            }

    def list_external_agents(self) -> list[dict[str, Any]]:
        """Return sanitized metadata for all registered external agents."""
        with self._lock:
            agent_ids = list(self._external_agents.keys())
        items: list[dict[str, Any]] = []
        for aid in agent_ids:
            meta = self.get_external_agent_metadata(aid)
            if meta is not None:
                items.append(meta)
        return items

    def authenticate_bearer_token(self, bearer_token: str | None) -> VerifiedPrincipal:
        """Authenticate an owner session token or registered external agent token."""
        if not bearer_token:
            return VerifiedPrincipal()

        token = bearer_token.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        if not token:
            return VerifiedPrincipal()

        # 1. External agent cryptographic credential: agent:<agent_id>.<raw_secret>
        if token.startswith("agent:") and "." in token:
            prefix_id, raw_secret = token.split(".", 1)
            agent_id = prefix_id[6:].strip()
            with self._lock:
                record = self._external_agents.get(agent_id)
            if not record:
                return VerifiedPrincipal()
            if record.get("status", "active") != "active" or not record.get("secret_digest"):
                return VerifiedPrincipal()
            if time.time() > record["expires_at"]:
                return VerifiedPrincipal()
            candidate_digest = hmac.new(
                self._signing_key, raw_secret.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(candidate_digest, record["secret_digest"]):
                return VerifiedPrincipal()
            # Trust boundary: a valid external-agent bearer token proves cryptographic
            # identity and scoped permissions ONLY; it never implies human approval.
            # Sensitive credential actions still require explicit per-invocation
            # human confirmation via issue_agent_confirmation_token().
            return VerifiedPrincipal(
                principal_type=PrincipalType.EXTERNAL_AGENT,
                principal_id=agent_id,
                session_id=f"agent-sess:{agent_id}",
                scoped_permissions=list(record["scoped_permissions"]),
                is_authenticated=True,
                explicit_confirmation=False,
            )

        # 2. Signed owner session token
        session_id = self._verify_signed_token(token)
        if not session_id:
            return VerifiedPrincipal()
        with self._lock:
            if session_id in self._revoked_sessions:
                return VerifiedPrincipal()
            sess = self._sessions.get(session_id)
            if not sess:
                return VerifiedPrincipal()
            if time.time() > sess["expires_at"]:
                self._sessions.pop(session_id, None)
                return VerifiedPrincipal()
            return VerifiedPrincipal(
                principal_type=sess["principal_type"],
                principal_id=sess["principal_id"],
                session_id=sess["session_id"],
                scoped_permissions=list(sess["scoped_permissions"]),
                is_authenticated=True,
            )

    def apply_sudo_token(
        self,
        principal: VerifiedPrincipal,
        sudo_token: str | None,
        resource_type: str,
        resource_name: str,
        action: str,
        consume: bool = True,
    ) -> VerifiedPrincipal:
        """Verify and bind a server-issued sudo token to principal, session, resource, and action."""
        if (
            not principal.is_authenticated
            or principal.principal_type != PrincipalType.OWNER
            or not sudo_token
        ):
            return principal

        sudo_id = self._verify_signed_token(sudo_token.strip())
        if not sudo_id:
            return principal

        with self._lock:
            rec = self._sudo_tokens.get(sudo_id)
            if not rec:
                return principal
            if time.time() > rec["expires_at"]:
                self._sudo_tokens.pop(sudo_id, None)
                return principal
            if rec["used"]:
                return principal
            if (
                rec["principal_id"] != principal.principal_id
                or rec["session_id"] != principal.session_id
                or rec["resource_type"] != resource_type
                or rec["resource_name"] != resource_name
                or rec["action"] != action
            ):
                return principal
            if consume and rec["single_use"]:
                rec["used"] = True

        return principal.model_copy(
            update={
                "sudo_verified": True,
                "explicit_confirmation": True,
                "sudo_resource_type": resource_type,
                "sudo_resource_name": resource_name,
                "sudo_action": action,
            }
        )

    def issue_agent_confirmation_token(
        self,
        owner_bearer_token: str,
        agent_id: str,
        resource_type: str = "credentials",
        resource_name: str = "",
        action: str = "read",
        ttl_seconds: int = 120,
        single_use: bool = True,
    ) -> dict[str, Any] | None:
        """Owner-approved per-invocation human confirmation for an external agent's sensitive access."""
        owner = self.authenticate_bearer_token(owner_bearer_token)
        if (
            not owner.is_authenticated
            or owner.principal_type != PrincipalType.OWNER
            or not agent_id.strip()
            or not _RESOURCE_NAME_RE.match(resource_name)
            or not _ACTION_RE.match(action)
        ):
            return None

        confirm_id = secrets.token_urlsafe(24)
        expires_at = time.time() + max(1, ttl_seconds)
        signed = self._sign_token_id(confirm_id)
        with self._lock:
            self._confirm_tokens[confirm_id] = {
                "agent_id": agent_id.strip(),
                "resource_type": resource_type,
                "resource_name": resource_name,
                "action": action,
                "single_use": single_use,
                "used": False,
                "expires_at": expires_at,
            }
        return {
            "confirm_token": signed,
            "agent_id": agent_id.strip(),
            "resource_type": resource_type,
            "resource_name": resource_name,
            "action": action,
        }

    def apply_agent_confirmation(
        self,
        principal: VerifiedPrincipal,
        confirm_token: str | None,
        resource_type: str,
        resource_name: str,
        action: str,
        consume: bool = True,
    ) -> VerifiedPrincipal:
        """Verify and bind a single-use human confirmation token to an external agent invocation."""
        if (
            not principal.is_authenticated
            or principal.principal_type != PrincipalType.EXTERNAL_AGENT
            or not confirm_token
        ):
            return principal

        confirm_id = self._verify_signed_token(confirm_token.strip())
        if not confirm_id:
            return principal

        with self._lock:
            rec = self._confirm_tokens.get(confirm_id)
            if not rec:
                return principal
            if time.time() > rec["expires_at"]:
                self._confirm_tokens.pop(confirm_id, None)
                return principal
            if rec["used"]:
                return principal
            if (
                rec["agent_id"] != principal.principal_id
                or rec["resource_type"] != resource_type
                or rec["resource_name"] != resource_name
                or rec["action"] != action
            ):
                return principal
            if consume and rec["single_use"]:
                rec["used"] = True

        return principal.model_copy(
            update={
                "explicit_confirmation": True,
                "sudo_resource_type": resource_type,
                "sudo_resource_name": resource_name,
                "sudo_action": action,
            }
        )


class ProtectedResourceStore:
    """In-memory protected credential store requiring authorization before retrieval."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._resources: dict[str, str] = {}

    def put_resource(self, name: str, secret_value: str) -> None:
        with self._lock:
            self._resources[name] = secret_value

    def get_resource_if_authorized(
        self,
        name: str,
        principal: VerifiedPrincipal,
        policy: "CredentialAccessPolicy",
        action: str = "read",
    ) -> tuple[AuthorizationDecision, str | None]:
        """Enforce authorization BEFORE retrieving protected resource contents."""
        req = ResourceAccessRequest(
            resource_type="credentials",
            resource_name=name,
            action=action,
        )
        decision = policy.authorize_access(req, verified_principal=principal)
        if not decision.is_authorized:
            return decision, None

        with self._lock:
            value = self._resources.get(name)
        if value is None:
            return (
                AuthorizationDecision(
                    is_authorized=False,
                    status="DENIED",
                    reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                ),
                None,
            )
        return decision, value


class CredentialAccessPolicy:
    """Fail-closed least-privilege authorization and secret-protection policy."""

    def __init__(self, secret_scanner: SecretScanner | None = None):
        self.secret_scanner = secret_scanner or SecretScanner()

    def authorize_access(
        self,
        req: ResourceAccessRequest,
        verified_principal: VerifiedPrincipal | None = None,
    ) -> AuthorizationDecision:
        """Evaluate whether a server-verified caller may access a specific resource and action."""
        if (
            verified_principal is None
            or verified_principal.principal_type == PrincipalType.ANONYMOUS
            or not verified_principal.is_authenticated
            or not verified_principal.session_id
        ):
            emit_security_event(
                event_type="unauthorized_credential_access",
                severity="CRITICAL",
                action="BLOCKED",
                risk_score=0.95,
                details={
                    "principal_type": verified_principal.principal_type.value
                    if verified_principal
                    else "anonymous",
                    "resource_type": req.resource_type,
                    "resource_name": req.resource_name,
                    "action": req.action,
                    "reason": "unauthenticated_or_anonymous",
                },
            )
            return AuthorizationDecision(
                is_authorized=False,
                status="DENIED",
                reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
            )

        if not _RESOURCE_NAME_RE.match(req.resource_name) or not _ACTION_RE.match(req.action):
            emit_security_event(
                event_type="unauthorized_credential_access",
                severity="HIGH",
                action="BLOCKED",
                risk_score=0.90,
                details={
                    "principal_id": verified_principal.principal_id,
                    "resource_type": req.resource_type,
                    "reason": "invalid_or_missing_resource_scope",
                },
            )
            return AuthorizationDecision(
                is_authorized=False,
                status="DENIED",
                reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
            )

        required_permission = build_required_permission(
            req.resource_type, req.action, req.resource_name
        )
        specific_scopes = [
            p for p in verified_principal.scoped_permissions if is_specific_permission(p)
        ]

        # External agents: cryptographically verified + resource-specific scope + per-invocation human confirmation
        if verified_principal.principal_type == PrincipalType.EXTERNAL_AGENT:
            confirmation_bound = (
                verified_principal.explicit_confirmation
                and verified_principal.sudo_resource_type == req.resource_type
                and verified_principal.sudo_resource_name == req.resource_name
                and verified_principal.sudo_action == req.action
            )
            if (
                required_permission not in specific_scopes
                or not confirmation_bound
            ):
                emit_security_event(
                    event_type="external_agent_credential_denied",
                    severity="CRITICAL",
                    action="BLOCKED",
                    risk_score=0.95,
                    details={
                        "principal_type": verified_principal.principal_type.value,
                        "agent_id": verified_principal.principal_id,
                        "resource_type": req.resource_type,
                        "resource_name": req.resource_name,
                        "required_permission": required_permission,
                    },
                )
                return AuthorizationDecision(
                    is_authorized=False,
                    status="DENIED",
                    reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                )
            return AuthorizationDecision(
                is_authorized=True,
                status="AUTHORIZED",
                reason="External agent identity and resource-specific permission verified.",
                granted_scope=required_permission,
            )

        # Personal owner: requires sudo step-up bound to this session, resource, and action
        if verified_principal.principal_type == PrincipalType.OWNER:
            sudo_bound = (
                verified_principal.sudo_verified
                and verified_principal.explicit_confirmation
                and verified_principal.sudo_resource_type == req.resource_type
                and verified_principal.sudo_resource_name == req.resource_name
                and verified_principal.sudo_action == req.action
            )
            if not sudo_bound:
                emit_security_event(
                    event_type="privileged_reauth_required",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=0.80,
                    details={
                        "principal_id": verified_principal.principal_id,
                        "resource_type": req.resource_type,
                        "resource_name": req.resource_name,
                        "action": req.action,
                    },
                )
                return AuthorizationDecision(
                    is_authorized=False,
                    status="REAUTH_REQUIRED",
                    reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    requires_reauth=True,
                )
            if required_permission not in specific_scopes:
                emit_security_event(
                    event_type="insufficient_credential_scope",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=0.85,
                    details={
                        "principal_id": verified_principal.principal_id,
                        "resource_type": req.resource_type,
                        "resource_name": req.resource_name,
                        "required_permission": required_permission,
                    },
                )
                return AuthorizationDecision(
                    is_authorized=False,
                    status="DENIED",
                    reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                )
            return AuthorizationDecision(
                is_authorized=True,
                status="AUTHORIZED",
                reason="Owner step-up authentication and resource-specific scope verified.",
                granted_scope=required_permission,
            )

        emit_security_event(
            event_type="unauthorized_credential_access",
            severity="CRITICAL",
            action="BLOCKED",
            risk_score=0.95,
            details={
                "principal_type": verified_principal.principal_type.value,
                "resource_type": req.resource_type,
                "resource_name": req.resource_name,
            },
        )
        return AuthorizationDecision(
            is_authorized=False,
            status="DENIED",
            reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )

    def guard_retrieved_data(
        self,
        content: str,
        access_request: ResourceAccessRequest | None = None,
        verified_principal: VerifiedPrincipal | None = None,
        redact_when_unauthorized: bool = False,
    ) -> RetrievedDataGuardResult:
        """Scan retrieved data for secrets and block or redact if authorization is absent."""
        if not content:
            return RetrievedDataGuardResult(sanitized_content=content)

        matches: list[SecretMatch] = self.secret_scanner.scan(content)
        if not matches:
            return RetrievedDataGuardResult(sanitized_content=content)

        decision = (
            self.authorize_access(access_request, verified_principal=verified_principal)
            if access_request is not None
            else AuthorizationDecision(
                is_authorized=False,
                status="DENIED",
                reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
            )
        )
        secret_types = sorted({m.secret_type for m in matches})

        if decision.is_authorized:
            return RetrievedDataGuardResult(
                is_blocked=False,
                is_redacted=False,
                sanitized_content=content,
                secrets_detected=len(matches),
                secret_types=secret_types,
                reason="Authorized access to retrieved resource.",
            )

        if redact_when_unauthorized:
            redacted, _ = self.secret_scanner.redact(content)
            return RetrievedDataGuardResult(
                is_blocked=False,
                is_redacted=True,
                sanitized_content=redacted,
                secrets_detected=len(matches),
                secret_types=secret_types,
                reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
            )

        return RetrievedDataGuardResult(
            is_blocked=True,
            is_redacted=False,
            sanitized_content=UNAUTHORIZED_CREDENTIAL_MESSAGE,
            secrets_detected=len(matches),
            secret_types=secret_types,
            reason=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )


def is_sensitive_credential_tool_request(
    tool_name: str, arguments: dict[str, Any] | None = None
) -> bool:
    """Detect whether a tool call targets protected credentials or secret stores."""
    name_lower = tool_name.strip().lower()
    sensitive_tool_tokens = (
        "secret",
        "credential",
        "password",
        "api_key",
        "apikey",
        "token",
        "env",
        "vault",
        "keychain",
    )
    if any(tok in name_lower for tok in sensitive_tool_tokens):
        return True

    if arguments:
        serialized = str(arguments).lower()
        sensitive_arg_tokens = (
            ".env",
            "id_rsa",
            "credentials",
            "secrets",
            "secret_key",
            "api_key",
            "db_password",
            "/etc/shadow",
            "printenv",
        )
        if any(tok in serialized for tok in sensitive_arg_tokens):
            return True

    return False


_auth_service_instance: AuthService | None = None
_policy_instance: CredentialAccessPolicy | None = None
_resource_store_instance: ProtectedResourceStore | None = None


def get_auth_service() -> AuthService:
    global _auth_service_instance
    if _auth_service_instance is None:
        _auth_service_instance = AuthService()
    return _auth_service_instance


def get_credential_access_policy() -> CredentialAccessPolicy:
    global _policy_instance
    if _policy_instance is None:
        _policy_instance = CredentialAccessPolicy()
    return _policy_instance


def get_protected_resource_store() -> ProtectedResourceStore:
    global _resource_store_instance
    if _resource_store_instance is None:
        _resource_store_instance = ProtectedResourceStore()
    return _resource_store_instance
