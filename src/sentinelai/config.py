from functools import lru_cache
import re
from typing import Any

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_DB_CREDENTIAL_PATTERN = re.compile(r"(://[^:/@]+:)([^@]+)(@)")


class Settings(BaseSettings):
    """Application configuration loaded from environment variables or .env."""

    app_name: str = "SentinelAI"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8000
    log_level: str = "INFO"

    # Custom Domain, CORS & HTTPS/TLS Readiness
    public_domain: str | None = None
    allowed_hosts: list[str] = ["*"]
    cors_origins: list[str] = ["*"]
    force_https_redirect: bool = False
    enable_hsts: bool = True
    hsts_max_age: int = 31536000
    trust_proxy_headers: bool = True
    forwarded_allow_ips: str = "127.0.0.1"
    disable_docs_in_production: bool = False

    # Authentication Signing Key (set a persistent 32+ char secret in production)
    auth_signing_key: str | None = None

    # PostgreSQL configuration (lightweight asyncpg connector)
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/sentinelai"
    db_pool_size: int = 5
    db_max_overflow: int = 10
    db_timeout_seconds: float = 3.0

    # LLM Reverse Proxy & Provider Configuration
    default_llm_provider: str = "ollama"
    llm_default_timeout_seconds: float = 60.0

    # Ollama Provider
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_timeout_seconds: float = 60.0

    # Gemini Provider (credentials loaded exclusively from environment)
    gemini_api_key: str | None = None
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    gemini_timeout_seconds: float = 60.0

    # Input Security Engine Configuration
    security_enabled: bool = True
    security_block_threshold: float = 0.60
    security_block_status_code: int = 403

    # Phase 4: Context, Data & Tool Security Configuration
    security_block_on_secrets: bool = True
    security_redact_pii: bool = False
    security_allowed_tools: list[str] = [
        "calculator",
        "search_docs",
        "get_weather",
        "read_metric",
        "query_database",
    ]
    security_blocked_tools: list[str] = [
        "execute_bash",
        "run_command",
        "shell_exec",
        "eval_code",
        "system_exec",
        "delete_database",
    ]

    # Phase 5: Output Protection Configuration
    output_protection_enabled: bool = True
    output_redact_pii: bool = True
    output_redact_secrets: bool = True
    output_block_critical_leaks: bool = True
    output_detect_prompt_leakage: bool = True

    # Phase 6: Health Safety Configuration
    health_safety_enabled: bool = True
    health_safety_block_overdose: bool = True
    health_safety_require_disclaimer: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("public_domain", mode="before")
    @classmethod
    def _normalize_public_domain(cls, value: Any) -> str | None:
        if value is None:
            return None
        cleaned = str(value).strip()
        if not cleaned:
            return None
        cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
        cleaned = cleaned.split("/", 1)[0].strip()
        return cleaned or None

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"

    def effective_allowed_hosts(self) -> list[str]:
        """Return effective Host header allowlist.

        In production, if allowed_hosts is left as wildcard and public_domain is set,
        restrict allowed hosts automatically to public_domain plus local healthcheck hosts.
        """
        if self.allowed_hosts != ["*"]:
            hosts = [h.strip() for h in self.allowed_hosts if h.strip()]
            if self.public_domain and self.public_domain not in hosts:
                hosts.append(self.public_domain)
            return hosts or ["127.0.0.1", "localhost"]

        if self.is_production and self.public_domain:
            return [self.public_domain, "127.0.0.1", "localhost"]

        return ["*"]

    def effective_cors_origins(self) -> list[str]:
        """Return effective CORS origins.

        In production, when cors_origins is wildcard and public_domain is configured,
        restrict cross-origin browser access to https://<public_domain>.
        """
        if self.cors_origins != ["*"]:
            return [o.strip() for o in self.cors_origins if o.strip()]

        if self.is_production and self.public_domain:
            return [f"https://{self.public_domain}"]

        return ["*"]

    def validate_production_config(self) -> list[str]:
        """Return non-fatal configuration warnings for production readiness."""
        warnings: list[str] = []
        if not self.is_production:
            return warnings

        if self.debug:
            warnings.append("DEBUG=true is enabled in production; set DEBUG=false.")
        if not self.public_domain:
            warnings.append("PUBLIC_DOMAIN is unset; custom domain verification is incomplete.")
        if self.effective_allowed_hosts() == ["*"]:
            warnings.append("ALLOWED_HOSTS is wildcard '*'; configure ALLOWED_HOSTS or PUBLIC_DOMAIN.")
        if self.effective_cors_origins() == ["*"]:
            warnings.append("CORS_ORIGINS is wildcard '*'; configure explicit origins or PUBLIC_DOMAIN.")
        if self.default_llm_provider.lower() == "gemini" and not self.gemini_api_key:
            warnings.append("DEFAULT_LLM_PROVIDER=gemini requires GEMINI_API_KEY in environment.")
        return warnings

    def validate_persistence_security(self) -> list[str]:
        """Return production security warnings for database, proxy, and signing key settings."""
        warnings: list[str] = []
        if not self.is_production:
            return warnings

        if "postgres:postgres@" in self.database_url or "CHANGE_ME" in self.database_url:
            warnings.append("DATABASE_URL contains default/placeholder credentials; configure production secrets.")
        if self.forwarded_allow_ips.strip() == "*":
            warnings.append("FORWARDED_ALLOW_IPS is wildcard '*'; restrict to trusted proxy IPs.")
        if not self.auth_signing_key or not self.auth_signing_key.strip():
            warnings.append("AUTH_SIGNING_KEY is unset; persisted agent tokens will not survive restarts.")
        elif len(self.auth_signing_key.strip()) < 32:
            warnings.append("AUTH_SIGNING_KEY is shorter than 32 characters; use a 32+ char secret in production.")
        return warnings

    def redacted_summary(self) -> dict[str, Any]:
        """Return sanitized runtime settings summary with credentials masked."""
        masked_db = _DB_CREDENTIAL_PATTERN.sub(r"\1***\3", self.database_url)
        return {
            "app_name": self.app_name,
            "app_version": self.app_version,
            "environment": self.environment,
            "debug": self.debug,
            "public_domain": self.public_domain,
            "allowed_hosts": self.effective_allowed_hosts(),
            "cors_origins": self.effective_cors_origins(),
            "enable_hsts": self.enable_hsts,
            "force_https_redirect": self.force_https_redirect,
            "default_llm_provider": self.default_llm_provider,
            "gemini_api_key_configured": bool(self.gemini_api_key),
            "database_url": masked_db,
        }


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
