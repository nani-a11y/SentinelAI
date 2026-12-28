from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from sentinelai.agents.models import AgentRegistrationRequest
from sentinelai.agents.service import (
    AgentIntegrationService,
    build_synthetic_client_config,
    get_agent_integration_service,
)
from sentinelai.api.routes.security import get_verified_principal
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    PrincipalType,
    VerifiedPrincipal,
)

router = APIRouter(prefix="/v1/agents", tags=["Agent Integration"])


def _require_owner(principal: VerifiedPrincipal) -> VerifiedPrincipal:
    if not principal.is_authenticated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    if principal.principal_type != PrincipalType.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return principal


def _require_owner_or_self(principal: VerifiedPrincipal, agent_id: str) -> VerifiedPrincipal:
    if not principal.is_authenticated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    if principal.principal_type == PrincipalType.OWNER:
        return principal
    if (
        principal.principal_type == PrincipalType.EXTERNAL_AGENT
        and principal.principal_id == agent_id
    ):
        return principal
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
    )


class RotateTokenRequest(BaseModel):
    ttl_seconds: int = Field(default=3600, ge=60, le=86400)


@router.post("/register")
async def register_agent(
    req: AgentRegistrationRequest,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Owner-only endpoint to register an external agent and issue one-time credentials."""
    _require_owner(principal)
    try:
        res = service.register_agent(req)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return res.model_dump()


@router.get("")
async def list_agents(
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Owner-only endpoint listing registered external agents (no secrets exposed)."""
    _require_owner(principal)
    agents = service.list_agents()
    return {"count": len(agents), "agents": [a.model_dump() for a in agents]}


@router.get("/{agent_id}")
async def get_agent_status(
    agent_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Inspect agent registration status and connection health (owner or self only)."""
    _require_owner_or_self(principal, agent_id)
    meta = service.get_agent(agent_id)
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    conn = service.get_connection_state(agent_id)
    return {
        "agent": meta.model_dump(),
        "connection": conn.model_dump(),
    }


@router.post("/{agent_id}/revoke")
async def revoke_agent(
    agent_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Owner-only endpoint to immediately revoke an external agent's credentials."""
    _require_owner(principal)
    ok = service.revoke_agent(agent_id)
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return {"agent_id": agent_id, "status": "revoked"}


@router.post("/{agent_id}/rotate")
async def rotate_agent_token(
    agent_id: str,
    req: RotateTokenRequest | None = None,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Owner-only endpoint to rotate an active external agent's bearer token."""
    _require_owner(principal)
    ttl = req.ttl_seconds if req is not None else 3600
    res = service.rotate_agent_token(agent_id, ttl_seconds=ttl)
    if res is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active agent not found.",
        )
    return res.model_dump()


@router.get("/{agent_id}/capabilities")
async def get_agent_capabilities(
    agent_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Inspect non-quarantined, permitted capabilities for an agent (owner or self only)."""
    _require_owner_or_self(principal, agent_id)
    caps = service.get_permitted_capabilities(agent_id)
    if caps is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active agent not found.",
        )
    return caps.model_dump()


@router.get("/{agent_id}/client-config")
async def get_agent_client_config(
    agent_id: str,
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    service: AgentIntegrationService = Depends(get_agent_integration_service),
) -> dict[str, Any]:
    """Generate a synthetic-token MCP client configuration snippet (owner or self only)."""
    _require_owner_or_self(principal, agent_id)
    meta = service.get_agent(agent_id)
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found.")
    return build_synthetic_client_config(agent_id, framework=meta.framework)
