from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AgentFramework(str, Enum):
    """Supported agent integration modes."""

    GENERIC_MCP = "generic_mcp"
    PYTHON_MCP_CLIENT = "python_mcp_client"
    LANGCHAIN_ADAPTER = "langchain_adapter"


class AgentStatus(str, Enum):
    """Lifecycle status for a registered external agent."""

    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"


class AgentRegistrationRequest(BaseModel):
    """Owner-submitted request to register a new external AI agent."""

    agent_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    name: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=512)
    framework: AgentFramework = AgentFramework.GENERIC_MCP
    scoped_permissions: list[str] = Field(default_factory=list)
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)


class AgentMetadata(BaseModel):
    """Sanitized agent registration metadata (never includes raw tokens or digests)."""

    agent_id: str
    name: str
    description: str = ""
    framework: str = "generic_mcp"
    status: str = "active"
    scoped_permissions: list[str] = Field(default_factory=list)
    created_at: str
    expires_at: str
    rotated_at: str | None = None


class AgentRegistrationResponse(BaseModel):
    """Returned once upon agent registration or token rotation."""

    agent: AgentMetadata
    agent_token: str = Field(repr=False)
    synthetic_client_config: dict[str, Any]


class AgentConnectionConfig(BaseModel):
    """Validated connection parameters for an agent connecting to SentinelAI MCP Gateway."""

    agent_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    gateway_url: str = "http://127.0.0.1:8000/mcp/"
    timeout_seconds: float = Field(default=10.0, gt=0.1, le=60.0)
    max_reconnects: int = Field(default=2, ge=0, le=5)


class AgentConnectionState(BaseModel):
    """Connection health and session state for a connected agent."""

    agent_id: str
    connected: bool = False
    active_sessions: int = 0
    last_connected_at: str | None = None
    last_error: str | None = None


class AgentCapabilities(BaseModel):
    """Authorized, non-quarantined capabilities visible to a specific agent."""

    agent_id: str
    gateway_tools: list[str] = Field(default_factory=list)
    upstream_tools: list[dict[str, Any]] = Field(default_factory=list)
    scoped_permissions: list[str] = Field(default_factory=list)
