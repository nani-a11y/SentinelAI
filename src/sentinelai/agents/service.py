from __future__ import annotations

from typing import Any

from sentinelai.agents.connection import get_agent_connection_manager
from sentinelai.agents.models import (
    AgentCapabilities,
    AgentConnectionState,
    AgentMetadata,
    AgentRegistrationRequest,
    AgentRegistrationResponse,
)
from sentinelai.mcp.upstream import get_upstream_manager
from sentinelai.security.authorization import AuthService, get_auth_service
from sentinelai.security.tools import get_tool_authorizer


def build_synthetic_client_config(
    agent_id: str,
    *,
    gateway_url: str = "http://127.0.0.1:8000/mcp/",
    framework: str = "generic_mcp",
) -> dict[str, Any]:
    """Generate a safe MCP client config using synthetic placeholder tokens only."""
    return {
        "agent_id": agent_id,
        "framework": framework,
        "transport": "streamable_http",
        "mcpServers": {
            "sentinelai": {
                "url": gateway_url,
                "headers": {
                    "Authorization": "Bearer <SENTINELAI_AGENT_TOKEN>",
                },
            }
        },
        "notes": (
            "Replace <SENTINELAI_AGENT_TOKEN> at runtime from a secure secret store. "
            "Sensitive operations also require per-invocation X-Sentinel-Confirm-Token."
        ),
    }


class AgentIntegrationService:
    """Coordinates external agent registration, capability discovery, and connection health."""

    def __init__(self, auth_service: AuthService | None = None) -> None:
        self.auth_service = auth_service or get_auth_service()

    def register_agent(self, req: AgentRegistrationRequest) -> AgentRegistrationResponse:
        token = self.auth_service.register_external_agent(
            req.agent_id,
            req.scoped_permissions,
            ttl_seconds=req.ttl_seconds,
            name=req.name,
            description=req.description,
            framework=req.framework.value,
        )
        meta_dict = self.auth_service.get_external_agent_metadata(req.agent_id)
        assert meta_dict is not None
        meta = AgentMetadata(**meta_dict)
        return AgentRegistrationResponse(
            agent=meta,
            agent_token=token,
            synthetic_client_config=build_synthetic_client_config(
                req.agent_id, framework=req.framework.value
            ),
        )

    def get_agent(self, agent_id: str) -> AgentMetadata | None:
        meta_dict = self.auth_service.get_external_agent_metadata(agent_id)
        return AgentMetadata(**meta_dict) if meta_dict is not None else None

    def list_agents(self) -> list[AgentMetadata]:
        return [AgentMetadata(**m) for m in self.auth_service.list_external_agents()]

    def revoke_agent(self, agent_id: str) -> bool:
        return self.auth_service.revoke_external_agent(agent_id)

    def rotate_agent_token(
        self, agent_id: str, ttl_seconds: int = 3600
    ) -> AgentRegistrationResponse | None:
        token = self.auth_service.rotate_external_agent_token(
            agent_id, ttl_seconds=ttl_seconds
        )
        if token is None:
            return None
        meta_dict = self.auth_service.get_external_agent_metadata(agent_id)
        assert meta_dict is not None
        meta = AgentMetadata(**meta_dict)
        return AgentRegistrationResponse(
            agent=meta,
            agent_token=token,
            synthetic_client_config=build_synthetic_client_config(
                agent_id, framework=meta.framework
            ),
        )

    def get_connection_state(self, agent_id: str) -> AgentConnectionState:
        return get_agent_connection_manager().get_state(agent_id)

    def get_permitted_capabilities(self, agent_id: str) -> AgentCapabilities | None:
        """Return only non-quarantined, non-blocked capabilities permitted for the agent."""
        meta = self.get_agent(agent_id)
        if meta is None or meta.status != "active":
            return None

        authorizer = get_tool_authorizer()
        safe_gateway_tools = [
            t
            for t in ("calculator", "search_docs", "list_upstream_servers", "list_upstream_tools")
            if t not in authorizer.blocked_tools
        ]

        upstream_tools: list[dict[str, Any]] = []
        for srv in get_upstream_manager().list_servers():
            for tool in srv.tools:
                if tool.is_quarantined or tool.tool_name in authorizer.blocked_tools:
                    continue
                if tool.is_sensitive:
                    # Do not expose sensitive tool details unless agent has scoped perms
                    if not meta.scoped_permissions:
                        continue
                upstream_tools.append(
                    {
                        "server_id": srv.server_id,
                        "tool_name": tool.tool_name,
                        "namespaced_name": tool.namespaced_name,
                        "description": tool.description,
                        "input_schema": tool.input_schema,
                        "is_sensitive": tool.is_sensitive,
                    }
                )

        return AgentCapabilities(
            agent_id=meta.agent_id,
            gateway_tools=safe_gateway_tools,
            upstream_tools=upstream_tools,
            scoped_permissions=list(meta.scoped_permissions),
        )


_agent_service_instance: AgentIntegrationService | None = None


def get_agent_integration_service() -> AgentIntegrationService:
    """Singleton accessor for AgentIntegrationService."""
    global _agent_service_instance
    if _agent_service_instance is None:
        _agent_service_instance = AgentIntegrationService()
    return _agent_service_instance
