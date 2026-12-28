from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import json
from typing import Any, Callable
from urllib.parse import urlparse

import httpx2
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from sentinelai.agents.connection import AgentConnectionManager, get_agent_connection_manager
from sentinelai.agents.models import AgentConnectionConfig


def _validate_gateway_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError("Gateway URL must use http or https with a valid host.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Gateway URL must not contain embedded userinfo.")
    return url


def _extract_text_blocks(blocks: list[Any]) -> str:
    parts: list[str] = []
    for block in blocks:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(str(text))
        elif isinstance(block, dict) and "text" in block:
            parts.append(str(block["text"]))
    return "\n".join(parts)


class GenericMCPAgentClient:
    """Authenticated Python MCP client connecting external agents to SentinelAI MCP Gateway.

    Never caches or exposes credentials in errors/logs, enforces connection limits,
    and routes every capability discovery, tool call, and resource read through
    the SentinelAI MCP Gateway.
    """

    def __init__(
        self,
        config: AgentConnectionConfig,
        *,
        bearer_token: str,
        transport_factory: Callable[[dict[str, str]], Any] | None = None,
        connection_manager: AgentConnectionManager | None = None,
    ) -> None:
        _validate_gateway_url(config.gateway_url)
        if not bearer_token or not bearer_token.strip():
            raise ValueError("Agent bearer_token must not be empty.")
        self.config = config
        self._bearer_token = bearer_token.strip()
        self._transport_factory = transport_factory
        self._conn_mgr = connection_manager or get_agent_connection_manager()
        self._exit_stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._connected = False

    def _build_headers(self, confirm_token: str | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self._bearer_token}"}
        if confirm_token:
            headers["X-Sentinel-Confirm-Token"] = confirm_token.strip()
        return headers

    @asynccontextmanager
    async def _open_ephemeral_session(self, confirm_token: str | None = None):
        """Open a bounded, authenticated MCP session with per-call headers."""
        headers = self._build_headers(confirm_token=confirm_token)
        self._conn_mgr.acquire(self.config.agent_id)
        err_type: str | None = None
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                if self._transport_factory is not None:
                    async with self._transport_factory(headers) as streams:
                        read_s, write_s = streams[0], streams[1]
                        async with ClientSession(read_s, write_s) as session:
                            await session.initialize()
                            yield session
                else:
                    async with httpx2.AsyncClient(
                        headers=headers,
                        timeout=self.config.timeout_seconds,
                        follow_redirects=False,
                        trust_env=False,
                    ) as http_client:
                        async with streamable_http_client(
                            self.config.gateway_url, http_client=http_client
                        ) as (read_s, write_s, _):
                            async with ClientSession(read_s, write_s) as session:
                                await session.initialize()
                                yield session
        except Exception as exc:
            err_type = type(exc).__name__
            raise
        finally:
            self._conn_mgr.release(self.config.agent_id, error_type=err_type)

    async def connect(self) -> None:
        """Verify authenticated initialization against SentinelAI MCP Gateway."""
        if self._connected:
            return
        async with self._open_ephemeral_session() as _session:
            self._connected = True

    async def disconnect(self) -> None:
        """Mark client disconnected and release any held exit-stack resources."""
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
        self._session = None
        self._connected = False

    async def list_gateway_tools(self) -> list[dict[str, Any]]:
        """Discover non-quarantined MCP tools exposed by SentinelAI MCP Gateway."""
        async with self._open_ephemeral_session() as session:
            res = await session.list_tools()
            return [
                {
                    "name": t.name,
                    "description": t.description or "",
                    "input_schema": dict(getattr(t, "input_schema", None) or {}),
                }
                for t in res.tools
            ]

    async def list_upstream_tools(self, server_id: str) -> list[dict[str, Any]]:
        """Discover approved, non-quarantined upstream tools via SentinelAI MCP Gateway."""
        raw = await self.invoke_tool("list_upstream_tools", {"server_id": server_id})
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    async def invoke_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        confirm_token: str | None = None,
    ) -> str:
        """Invoke a SentinelAI MCP tool (gateway-enforced, never direct upstream)."""
        async with self._open_ephemeral_session(confirm_token=confirm_token) as session:
            res = await session.call_tool(tool_name, arguments=arguments or {})
            return _extract_text_blocks(list(getattr(res, "content", None) or []))

    async def invoke_upstream_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        confirm_token: str | None = None,
    ) -> str:
        """Invoke an approved upstream tool through SentinelAI's call_upstream_tool boundary."""
        return await self.invoke_tool(
            "call_upstream_tool",
            {
                "server_id": server_id,
                "tool_name": tool_name,
                "arguments": arguments or {},
            },
            confirm_token=confirm_token,
        )

    async def read_resource(
        self,
        uri: str,
        *,
        confirm_token: str | None = None,
    ) -> str:
        """Read a SentinelAI MCP resource through the gateway."""
        async with self._open_ephemeral_session(confirm_token=confirm_token) as session:
            res = await session.read_resource(uri)
            return _extract_text_blocks(list(getattr(res, "contents", None) or []))


class LangChainToolAdapter:
    """Optional, dependency-free LangChain-compatible tool wrapper over GenericMCPAgentClient.

    Preserves agent identity, confirmation tokens, and gateway enforcement without
    requiring `langchain` to be installed in core SentinelAI dependencies.
    """

    def __init__(
        self,
        client: GenericMCPAgentClient,
        *,
        tool_name: str,
        description: str = "",
        args_schema: dict[str, Any] | None = None,
        upstream_server_id: str | None = None,
    ) -> None:
        self.client = client
        self.name = tool_name
        self.description = description
        self.args_schema = dict(args_schema or {})
        self.upstream_server_id = upstream_server_id

    async def ainvoke(
        self,
        tool_input: dict[str, Any] | None = None,
        *,
        confirm_token: str | None = None,
    ) -> str:
        """Execute the adapted tool strictly through GenericMCPAgentClient."""
        args = dict(tool_input or {})
        if self.upstream_server_id:
            return await self.client.invoke_upstream_tool(
                self.upstream_server_id,
                self.name,
                args,
                confirm_token=confirm_token,
            )
        return await self.client.invoke_tool(
            self.name,
            args,
            confirm_token=confirm_token,
        )
