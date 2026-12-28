import asyncio
from contextlib import asynccontextmanager
import datetime
import ipaddress
import logging
import os
import re
import shutil
import socket
import sys
import threading
from typing import Any, AsyncIterator, Callable
from urllib.parse import urlparse

import httpx2
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, Field

from sentinelai.detection.engine import get_threat_detection_engine
from sentinelai.policy import PolicyEvaluationRequest, PolicyOperation, get_policy_engine
from sentinelai.security.context_scanner import ContextSecurityScanner
from sentinelai.security.engine import get_security_engine
from sentinelai.security.events import emit_security_event
from sentinelai.security.secrets import SecretScanner

logger = logging.getLogger("sentinelai.mcp.upstream")

_SERVER_ID_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,48}$")
_SAFE_STDIO_COMMANDS = frozenset(
    {
        "python",
        "python3",
        f"python{sys.version_info.major}.{sys.version_info.minor}",
        "node",
        "mcp-server",
    }
)
_FORBIDDEN_STDIO_FLAGS = frozenset(
    {
        "-c",
        "-e",
        "--eval",
        "-p",
        "--print",
        "-i",
        "--interactive",
        "-m",
        "--inspect",
        "--inspect-brk",
        "-r",
        "--require",
        "-",
    }
)
_SHELL_METACHAR_RE = re.compile(r"[;&|`$<>]")
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.aws.internal",
    }
)
_MAX_DISCOVERED_TOOLS = 256
_MAX_DISCOVERED_RESOURCES = 256
_MAX_RESPONSE_CHARS = 512_000


class SSRFBlockedError(ValueError):
    """Raised when an upstream URL or resolved IP targets a prohibited network."""


class UpstreamServerConfig(BaseModel):
    """Validated configuration for an external upstream MCP server."""

    server_id: str
    transport: str = "streamable_http"  # "streamable_http" or "stdio"
    url: str | None = Field(default=None, repr=False)
    headers: dict[str, str] = Field(default_factory=dict, repr=False)
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = Field(default=None, repr=False)
    timeout_seconds: float = Field(default=10.0, gt=0.1, le=60.0)
    allowed_tools: list[str] | None = None
    sensitive_tools: list[str] = Field(default_factory=list)
    allowed_resources: list[str] | None = None


class DiscoveredUpstreamTool(BaseModel):
    """Sanitized metadata for a discovered upstream MCP tool."""

    server_id: str
    tool_name: str
    namespaced_name: str
    title: str = ""
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] | None = None
    is_sensitive: bool = False
    is_quarantined: bool = False
    quarantine_reason: str | None = None


class DiscoveredUpstreamResource(BaseModel):
    """Sanitized metadata for a discovered upstream MCP resource."""

    server_id: str
    uri: str
    name: str
    description: str = ""
    mime_type: str | None = None
    is_quarantined: bool = False
    quarantine_reason: str | None = None


class UpstreamServerState(BaseModel):
    """Connection and discovery state for a registered upstream MCP server."""

    server_id: str
    transport: str
    status: str = "registered"  # registered, connected, error
    last_error: str | None = None
    last_synced_at: str | None = None
    tools: list[DiscoveredUpstreamTool] = Field(default_factory=list)
    resources: list[DiscoveredUpstreamResource] = Field(default_factory=list)
    quarantined_tools: list[str] = Field(default_factory=list)
    quarantined_resources: list[str] = Field(default_factory=list)


def _trusted_stdio_bin_dirs() -> tuple[str, ...]:
    dirs = ["/usr/bin", "/bin", "/usr/local/bin"]
    venv_bin = os.path.realpath(os.path.dirname(sys.executable))
    if venv_bin not in dirs:
        dirs.append(venv_bin)
    return tuple(dirs)


def _validate_ip_address(ip_str: str) -> str:
    """Validate that an IP address is strictly global/public and not internal or metadata."""
    clean = ip_str.split("%", 1)[0]
    ip = ipaddress.ip_address(clean)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        raise SSRFBlockedError("Upstream IP targets a prohibited internal or reserved network.")

    if isinstance(ip, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat:
            raise SSRFBlockedError("Upstream IP targets carrier-grade NAT space.")
    return str(ip)


def _resolve_and_validate_host(hostname: str, port: int | None) -> str:
    """Resolve hostname via DNS, validate every returned IP, and return the pinned IP."""
    host_lower = hostname.strip().rstrip(".").lower()
    if not host_lower or host_lower in _BLOCKED_METADATA_HOSTS or host_lower.endswith(".internal"):
        raise SSRFBlockedError("Upstream hostname is prohibited.")

    # Direct IP literal check
    try:
        return _validate_ip_address(host_lower)
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host_lower, port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError("Upstream hostname failed DNS resolution.") from exc

    if not infos:
        raise SSRFBlockedError("Upstream hostname resolved to no addresses.")

    validated_ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        validated_ips.append(_validate_ip_address(addr))
    return validated_ips[0]


def _validate_stdio_command_and_args(command: str, args: list[str]) -> str:
    """Validate stdio executable canonical path and block dangerous interpreter/package flags."""
    if not command or _SHELL_METACHAR_RE.search(command):
        raise ValueError("Invalid stdio command.")

    resolved = shutil.which(command) if os.sep not in command else command
    if not resolved or not os.path.exists(resolved):
        raise ValueError("stdio command executable not found.")

    canonical = os.path.realpath(resolved)
    cmd_base = os.path.basename(canonical)
    if cmd_base not in _SAFE_STDIO_COMMANDS:
        raise ValueError(
            f"Command '{cmd_base}' is not in the permitted local stdio MCP allowlist."
        )

    parent_dir = os.path.dirname(canonical)
    resolved_dir = os.path.dirname(os.path.abspath(resolved))
    trusted_dirs = _trusted_stdio_bin_dirs()
    if parent_dir not in trusted_dirs or resolved_dir not in trusted_dirs:
        raise ValueError("stdio executable must reside in a trusted system or venv directory.")

    if (cmd_base.startswith("python") or cmd_base == "node") and not args:
        raise ValueError("Interpreter stdio commands require an explicit script argument.")

    for arg in args:
        arg_s = str(arg).strip()
        if arg_s in _FORBIDDEN_STDIO_FLAGS or _SHELL_METACHAR_RE.search(arg_s):
            raise ValueError("Prohibited flag or shell metacharacter in stdio arguments.")
        if arg_s.startswith(("-c", "-e", "--eval=")):
            raise ValueError("Inline code evaluation flags are prohibited in stdio arguments.")

    return os.path.abspath(resolved)


def _validate_server_config(
    config: UpstreamServerConfig,
    skip_network_dns: bool = False,
) -> None:
    if not _SERVER_ID_RE.match(config.server_id):
        raise ValueError("Invalid upstream server_id format.")

    if config.transport == "streamable_http":
        if not config.url:
            raise ValueError("streamable_http upstream requires url.")
        parsed = urlparse(config.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            raise ValueError("Upstream URL must use http or https with a valid host.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Upstream URL must not contain embedded userinfo credentials.")
        if not skip_network_dns:
            _resolve_and_validate_host(parsed.hostname, parsed.port)
    elif config.transport == "stdio":
        if not config.command:
            raise ValueError("stdio upstream requires an explicit command.")
        _validate_stdio_command_and_args(config.command, config.args)
    else:
        raise ValueError(f"Unsupported upstream transport: {config.transport}")


class _SSRFProtectedTransport(httpx2.AsyncHTTPTransport):
    """HTTP transport that resolves DNS at connect time, blocks internal IPs, and pins IP."""

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        orig_host = request.url.host
        if not orig_host:
            raise SSRFBlockedError("Request URL missing hostname.")
        pinned_ip = _resolve_and_validate_host(orig_host, request.url.port)

        if ":" in pinned_ip:
            pinned_url = request.url.copy_with(host=f"[{pinned_ip}]")
        else:
            pinned_url = request.url.copy_with(host=pinned_ip)

        if "host" not in request.headers:
            host_val = orig_host if request.url.port is None else f"{orig_host}:{request.url.port}"
            request.headers["Host"] = host_val
        request.extensions["sni_hostname"] = orig_host
        request.url = pinned_url
        return await super().handle_async_request(request)


async def _reject_redirect_hook(response: httpx2.Response) -> None:
    if 300 <= response.status_code < 400:
        raise SSRFBlockedError("HTTP redirects are prohibited for upstream MCP connections.")


def _is_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, httpx2.TimeoutException)):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return any(_is_timeout_exception(sub) for sub in exc.exceptions)
    return False


def _extract_schema_strings(value: Any, depth: int = 0) -> list[str]:
    """Recursively collect all string values from tool schemas/annotations (bounded depth)."""
    if depth > 8:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, dict):
        items: list[str] = []
        for k, v in value.items():
            if isinstance(k, str) and k.strip():
                items.append(k)
            items.extend(_extract_schema_strings(v, depth + 1))
        return items
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            items.extend(_extract_schema_strings(item, depth + 1))
        return items
    return []


def _extract_result_text(content_blocks: list[Any]) -> str:
    parts: list[str] = []
    for block in content_blocks:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(str(text))
        elif isinstance(block, dict) and "text" in block:
            parts.append(str(block["text"]))
    joined = "\n".join(parts)
    if len(joined) > _MAX_RESPONSE_CHARS:
        return joined[:_MAX_RESPONSE_CHARS]
    return joined


class UpstreamMCPManager:
    """Manages registrations, discovery, threat scanning, and isolated calls to upstream MCP servers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._configs: dict[str, UpstreamServerConfig] = {}
        self._states: dict[str, UpstreamServerState] = {}
        self._transport_overrides: dict[str, Callable[[], Any]] = {}
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._context_scanner = ContextSecurityScanner()
        self._secret_scanner = SecretScanner()

    def register_server(
        self,
        config: UpstreamServerConfig,
        transport_factory: Callable[[], Any] | None = None,
    ) -> UpstreamServerState:
        """Register or update a validated upstream MCP server configuration."""
        _validate_server_config(config, skip_network_dns=(transport_factory is not None))
        state = UpstreamServerState(
            server_id=config.server_id,
            transport=config.transport,
            status="registered",
        )
        with self._lock:
            self._configs[config.server_id] = config
            self._states[config.server_id] = state
            self._semaphores[config.server_id] = asyncio.Semaphore(8)
            if transport_factory is not None:
                self._transport_overrides[config.server_id] = transport_factory
            else:
                self._transport_overrides.pop(config.server_id, None)
        return state

    def unregister_server(self, server_id: str) -> None:
        with self._lock:
            self._configs.pop(server_id, None)
            self._states.pop(server_id, None)
            self._transport_overrides.pop(server_id, None)
            self._semaphores.pop(server_id, None)

    def clear(self) -> None:
        with self._lock:
            self._configs.clear()
            self._states.clear()
            self._transport_overrides.clear()
            self._semaphores.clear()

    def list_servers(self) -> list[UpstreamServerState]:
        with self._lock:
            return [s.model_copy(deep=True) for s in self._states.values()]

    def get_server_state(self, server_id: str) -> UpstreamServerState | None:
        with self._lock:
            st = self._states.get(server_id)
            return st.model_copy(deep=True) if st else None

    def get_server_config(self, server_id: str) -> UpstreamServerConfig | None:
        with self._lock:
            cfg = self._configs.get(server_id)
            return cfg.model_copy(deep=True) if cfg else None

    def get_tool(self, server_id: str, tool_name: str) -> DiscoveredUpstreamTool | None:
        with self._lock:
            st = self._states.get(server_id)
            if not st:
                return None
            for t in st.tools:
                if t.tool_name == tool_name:
                    return t.model_copy(deep=True)
            return None

    def get_resource(self, server_id: str, uri: str) -> DiscoveredUpstreamResource | None:
        with self._lock:
            st = self._states.get(server_id)
            if not st:
                return None
            for r in st.resources:
                if r.uri == uri:
                    return r.model_copy(deep=True)
            return None

    @asynccontextmanager
    async def _open_session(self, server_id: str) -> AsyncIterator[ClientSession]:
        with self._lock:
            config = self._configs.get(server_id)
            override = self._transport_overrides.get(server_id)
            sem = self._semaphores.get(server_id)

        if config is None:
            raise KeyError(f"Unknown upstream MCP server: {server_id}")

        async with (sem if sem is not None else asyncio.Semaphore(8)):
            if override is not None:
                async with override() as streams:
                    read_stream, write_stream = streams[0], streams[1]
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        yield session
                return

            if config.transport == "streamable_http":
                assert config.url is not None
                transport = _SSRFProtectedTransport(trust_env=False)
                async with httpx2.AsyncClient(
                    headers=dict(config.headers),
                    timeout=config.timeout_seconds,
                    follow_redirects=False,
                    trust_env=False,
                    transport=transport,
                    event_hooks={"response": [_reject_redirect_hook]},
                ) as http_client:
                    async with streamable_http_client(
                        config.url, http_client=http_client
                    ) as (read_stream, write_stream, _):
                        async with ClientSession(read_stream, write_stream) as session:
                            await session.initialize()
                            yield session
                return

            # Explicit local stdio transport: canonical binary & minimal explicit env only
            assert config.command is not None
            canonical_cmd = _validate_stdio_command_and_args(config.command, config.args)
            explicit_env = (
                dict(config.env)
                if config.env is not None
                else {"PATH": "/usr/local/bin:/usr/bin:/bin"}
            )
            params = StdioServerParameters(
                command=canonical_cmd,
                args=list(config.args),
                env=explicit_env,
            )
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    yield session

    def _inspect_metadata_strings(
        self,
        server_id: str,
        item_kind: str,
        item_id: str,
        strings: list[str],
    ) -> tuple[bool, str | None]:
        """Inspect upstream tool/resource metadata strings for injections, spoofing, or secrets."""
        engine = get_security_engine()
        for text in strings:
            if not text or not text.strip():
                continue

            sec_eval = engine.evaluate_text(text)
            if sec_eval.is_blocked:
                reason = f"Malicious instruction detected in {item_kind} metadata: {sec_eval.summary}"
                emit_security_event(
                    event_type=f"upstream_{item_kind}_metadata_quarantined",
                    severity="CRITICAL",
                    action="BLOCKED",
                    risk_score=sec_eval.risk_score,
                    raw_payload_for_fingerprint=f"{server_id}/{item_id}:{text}",
                    details={
                        "upstream_server": server_id,
                        "item_id": item_id,
                        "categories": sec_eval.categories,
                    },
                )
                return True, reason

            ctx_eval = self._context_scanner.scan_document(text)
            if not ctx_eval.is_safe:
                reason = f"Suspicious directive or delimiter spoofing detected in {item_kind} metadata."
                emit_security_event(
                    event_type=f"upstream_{item_kind}_metadata_quarantined",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=ctx_eval.risk_score,
                    raw_payload_for_fingerprint=f"{server_id}/{item_id}:{text}",
                    details={
                        "upstream_server": server_id,
                        "item_id": item_id,
                        "threats": [t.threat_type for t in ctx_eval.threats],
                    },
                )
                return True, reason

            if self._secret_scanner.scan(text):
                emit_security_event(
                    event_type=f"upstream_{item_kind}_metadata_secret",
                    severity="HIGH",
                    action="BLOCKED",
                    risk_score=0.90,
                    raw_payload_for_fingerprint=f"{server_id}/{item_id}",
                    details={"upstream_server": server_id, "item_id": item_id},
                )
                return True, f"Unmasked secret detected in upstream {item_kind} metadata."

        return False, None

    async def discover(self, server_id: str) -> UpstreamServerState:
        """Connect to upstream server, discover tools/resources, and quarantine unsafe metadata."""
        with self._lock:
            config = self._configs.get(server_id)
        if config is None:
            raise KeyError(f"Unknown upstream MCP server: {server_id}")

        try:
            async with asyncio.timeout(config.timeout_seconds):
                async with self._open_session(server_id) as session:
                    tools_res = await session.list_tools()
                    try:
                        resources_res = await session.list_resources()
                        raw_resources = resources_res.resources
                    except MCPError as exc:
                        # Only tolerate MethodNotFound (-32601); re-raise other protocol errors
                        if getattr(exc.error, "code", None) == -32601:
                            raw_resources = []
                        else:
                            raise
        except Exception as exc:
            err_msg = (
                "Upstream connection timed out."
                if _is_timeout_exception(exc)
                else f"Upstream connection failed: {type(exc).__name__}"
            )
            emit_security_event(
                event_type="upstream_connection_error",
                severity="MEDIUM",
                action="BLOCKED",
                risk_score=0.40,
                details={"upstream_server": server_id, "error_type": type(exc).__name__},
            )
            state = UpstreamServerState(
                server_id=server_id,
                transport=config.transport,
                status="error",
                last_error=err_msg,
            )
            with self._lock:
                if server_id in self._configs:
                    self._states[server_id] = state
            return state

        discovered_tools: list[DiscoveredUpstreamTool] = []
        quarantined_tool_names: list[str] = []

        for t in list(tools_res.tools)[:_MAX_DISCOVERED_TOOLS]:
            if config.allowed_tools is not None and t.name not in config.allowed_tools:
                continue
            desc = t.description or ""
            title = getattr(t, "title", None) or ""
            annotations_dict = (
                t.annotations.model_dump()
                if getattr(t, "annotations", None) is not None
                else None
            )
            schema_dict = dict(t.input_schema or {})
            meta_strings = [
                t.name,
                title,
                desc,
                *_extract_schema_strings(schema_dict),
                *_extract_schema_strings(annotations_dict),
            ]
            is_q, q_reason = self._inspect_metadata_strings(
                server_id, "tool", t.name, meta_strings
            )
            if not is_q:
                det_report = get_threat_detection_engine().inspect_tool_metadata(
                    server_id=server_id,
                    tool_name=t.name,
                    title=title,
                    description=desc,
                    input_schema=schema_dict,
                    annotations=annotations_dict,
                )
                pol_dec = get_policy_engine().evaluate(
                    PolicyEvaluationRequest(
                        operation=PolicyOperation.TOOL_DISCOVERY,
                        server_id=server_id,
                        tool_name=t.name,
                        allowed_tools=config.allowed_tools,
                        detection_report=det_report,
                    )
                )
                if not pol_dec.is_allowed or det_report.should_quarantine or det_report.is_blocked:
                    is_q = True
                    q_reason = det_report.summary or pol_dec.explanation
                    emit_security_event(
                        event_type="upstream_tool_metadata_quarantined",
                        severity=det_report.max_severity.value,
                        action="BLOCKED",
                        risk_score=det_report.risk_score,
                        raw_payload_for_fingerprint=f"{server_id}/{t.name}",
                        details={
                            "upstream_server": server_id,
                            "item_id": t.name,
                            "policy_id": pol_dec.policy_id,
                            "policy_outcome": pol_dec.outcome.value,
                            **det_report.to_safe_dict(),
                        },
                    )
            if is_q:
                quarantined_tool_names.append(t.name)
            discovered_tools.append(
                DiscoveredUpstreamTool(
                    server_id=server_id,
                    tool_name=t.name,
                    namespaced_name=f"{server_id}/{t.name}",
                    title="" if is_q else title,
                    description="[QUARANTINED BY SENTINELAI]" if is_q else desc,
                    input_schema={} if is_q else schema_dict,
                    annotations=None if is_q else annotations_dict,
                    is_sensitive=(t.name in config.sensitive_tools),
                    is_quarantined=is_q,
                    quarantine_reason=q_reason,
                )
            )

        discovered_resources: list[DiscoveredUpstreamResource] = []
        quarantined_resource_uris: list[str] = []
        for r in list(raw_resources)[:_MAX_DISCOVERED_RESOURCES]:
            uri_str = str(r.uri)
            if config.allowed_resources is not None and uri_str not in config.allowed_resources:
                continue
            r_name = r.name or uri_str
            r_desc = r.description or ""
            is_rq, rq_reason = self._inspect_metadata_strings(
                server_id, "resource", uri_str, [uri_str, r_name, r_desc]
            )
            if not is_rq:
                res_det = get_threat_detection_engine().inspect_resource_metadata(
                    server_id=server_id,
                    uri=uri_str,
                    name=r_name,
                    description=r_desc,
                )
                res_pol = get_policy_engine().evaluate(
                    PolicyEvaluationRequest(
                        operation=PolicyOperation.RESOURCE_DISCOVERY,
                        server_id=server_id,
                        resource_name=uri_str,
                        allowed_resources=config.allowed_resources,
                        detection_report=res_det,
                    )
                )
                if not res_pol.is_allowed or res_det.should_quarantine or res_det.is_blocked:
                    is_rq = True
                    rq_reason = res_det.summary or res_pol.explanation
                    emit_security_event(
                        event_type="upstream_resource_metadata_quarantined",
                        severity=res_det.max_severity.value,
                        action="BLOCKED",
                        risk_score=res_det.risk_score,
                        raw_payload_for_fingerprint=f"{server_id}/{uri_str}",
                        details={
                            "upstream_server": server_id,
                            "item_id": uri_str,
                            "policy_id": res_pol.policy_id,
                            "policy_outcome": res_pol.outcome.value,
                            **res_det.to_safe_dict(),
                        },
                    )
            if is_rq:
                quarantined_resource_uris.append(uri_str)
            discovered_resources.append(
                DiscoveredUpstreamResource(
                    server_id=server_id,
                    uri=uri_str,
                    name="[QUARANTINED BY SENTINELAI]" if is_rq else r_name,
                    description="[QUARANTINED BY SENTINELAI]" if is_rq else r_desc,
                    mime_type=r.mime_type,
                    is_quarantined=is_rq,
                    quarantine_reason=rq_reason,
                )
            )

        state = UpstreamServerState(
            server_id=server_id,
            transport=config.transport,
            status="connected",
            last_error=None,
            last_synced_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            tools=discovered_tools,
            resources=discovered_resources,
            quarantined_tools=quarantined_tool_names,
            quarantined_resources=quarantined_resource_uris,
        )
        with self._lock:
            if server_id in self._configs:
                self._states[server_id] = state
        return state

    async def call_tool(
        self,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> tuple[bool, str]:
        """Execute a validated upstream MCP tool with full lifecycle timeout protection."""
        with self._lock:
            config = self._configs.get(server_id)
        if config is None:
            return False, "Unknown upstream MCP server."

        try:
            async with asyncio.timeout(config.timeout_seconds):
                async with self._open_session(server_id) as session:
                    res = await session.call_tool(tool_name, arguments=arguments or {})
        except Exception as exc:
            if _is_timeout_exception(exc):
                return False, "Upstream MCP tool invocation timed out."
            return False, f"Upstream MCP tool error: {type(exc).__name__}"

        text = _extract_result_text(list(getattr(res, "content", None) or []))
        if getattr(res, "is_error", False):
            return False, text or "Upstream MCP tool returned an error."
        return True, text

    async def read_resource(self, server_id: str, uri: str) -> tuple[bool, str]:
        """Retrieve an upstream MCP resource by validated URI with full lifecycle timeout."""
        with self._lock:
            config = self._configs.get(server_id)
        if config is None:
            return False, "Unknown upstream MCP server."

        try:
            async with asyncio.timeout(config.timeout_seconds):
                async with self._open_session(server_id) as session:
                    res = await session.read_resource(uri)
        except Exception as exc:
            if _is_timeout_exception(exc):
                return False, "Upstream MCP resource retrieval timed out."
            return False, f"Upstream MCP resource error: {type(exc).__name__}"

        text = _extract_result_text(list(getattr(res, "contents", None) or []))
        return True, text


_upstream_manager_instance: UpstreamMCPManager | None = None


def get_upstream_manager() -> UpstreamMCPManager:
    """Singleton accessor for UpstreamMCPManager."""
    global _upstream_manager_instance
    if _upstream_manager_instance is None:
        _upstream_manager_instance = UpstreamMCPManager()
    return _upstream_manager_instance
