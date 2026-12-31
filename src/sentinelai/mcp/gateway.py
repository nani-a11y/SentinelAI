import ast
import hashlib
import json
import operator
from typing import Any

from mcp.server.mcpserver import Context, MCPServer

from sentinelai.detection.engine import get_threat_detection_engine
from sentinelai.mcp.upstream import get_upstream_manager
from sentinelai.policy import PolicyEvaluationRequest, PolicyOperation, get_policy_engine
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    PrincipalType,
    ResourceAccessRequest,
    VerifiedPrincipal,
    get_auth_service,
    get_credential_access_policy,
    get_protected_resource_store,
    is_sensitive_credential_tool_request,
)
from sentinelai.security.engine import get_security_engine
from sentinelai.security.events import emit_security_event, get_event_store
from sentinelai.security.output_guard import get_output_guard
from sentinelai.security.secrets import SecretScanner
from sentinelai.security.tools import get_tool_authorizer

_SAFE_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod,
}
_SAFE_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_secret_scanner = SecretScanner()


def _safe_eval_arithmetic(expr: str) -> float:
    """Evaluate simple arithmetic AST nodes safely without Python eval()."""

    def _eval(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BIN_OPS:
            return float(_SAFE_BIN_OPS[type(node.op)](_eval(node.left), _eval(node.right)))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARY_OPS:
            return float(_SAFE_UNARY_OPS[type(node.op)](_eval(node.operand)))
        raise ValueError("Unsupported arithmetic expression.")

    tree = ast.parse(expr.strip(), mode="eval")
    return _eval(tree)


def _extract_auth_headers(ctx: Context | None) -> tuple[str | None, str | None, str | None]:
    """Extract Authorization, sudo, and confirmation headers from MCP transport context."""
    if ctx is None or ctx.headers is None:
        return None, None, None
    lower_headers = {str(k).lower(): str(v) for k, v in ctx.headers.items()}
    return (
        lower_headers.get("authorization"),
        lower_headers.get("x-sentinel-sudo-token"),
        lower_headers.get("x-sentinel-confirm-token"),
    )


def _inspect_inputs(inputs: list[str]) -> str | None:
    """Run SecurityEngine and SecretScanner on incoming MCP tool/resource inputs."""
    engine = get_security_engine()
    for text in inputs:
        if not text:
            continue
        assessment = engine.evaluate_text(text)
        if assessment.is_blocked:
            return assessment.summary or UNAUTHORIZED_CREDENTIAL_MESSAGE
        if _secret_scanner.scan(text):
            return "Request blocked: unmasked secrets or credentials detected in input."
    return None


def _resolve_verified_principal(
    ctx: Context | None,
    resource_type: str = "credentials",
    resource_name: str = "",
    action: str = "read",
) -> VerifiedPrincipal:
    """Authenticate caller and bind any step-up sudo or per-invocation confirmation token."""
    auth_header, sudo_token, confirm_token = _extract_auth_headers(ctx)
    auth_service = get_auth_service()
    principal = auth_service.authenticate_bearer_token(auth_header)

    if resource_name:
        if principal.principal_type == PrincipalType.OWNER:
            principal = auth_service.apply_sudo_token(
                principal=principal,
                sudo_token=sudo_token,
                resource_type=resource_type,
                resource_name=resource_name,
                action=action,
            )
        elif principal.principal_type == PrincipalType.EXTERNAL_AGENT:
            principal = auth_service.apply_agent_confirmation(
                principal=principal,
                confirm_token=confirm_token,
                resource_type=resource_type,
                resource_name=resource_name,
                action=action,
            )
    return principal


def _sanitize_mcp_output(text: str) -> str:
    """Inspect outgoing MCP response text through OutputGuard."""
    out_eval = get_output_guard().inspect_and_sanitize(text)
    if out_eval.is_blocked:
        return UNAUTHORIZED_CREDENTIAL_MESSAGE
    return out_eval.sanitized_text


def _record_mcp_audit(
    event_type: str,
    *,
    principal: VerifiedPrincipal,
    target: str,
    outcome: str = "ALLOWED",
    severity: str = "INFO",
    metadata: dict[str, Any] | None = None,
) -> None:
    try:
        from sentinelai.monitoring.models import AuditOutcome, AuditSeverity
        from sentinelai.monitoring.service import get_monitoring_service

        get_monitoring_service().record_event(
            event_type=event_type,
            severity=AuditSeverity(severity),
            outcome=AuditOutcome(outcome),
            actor_id=principal.principal_id,
            target=target,
            metadata=metadata or {},
        )
    except Exception as exc:
        logger.warning("Audit event recording failed: %s", type(exc).__name__)


def create_mcp_server() -> MCPServer:
    """Create the SentinelAI MCP Gateway server with enforced security boundaries."""
    mcp = MCPServer(
        name="SentinelAI MCP Gateway",
        instructions=(
            "Security-enforced MCP gateway. Connecting does not authenticate a caller; "
            "protected tools and resources require verified identity, scoped permissions, "
            "and explicit confirmation."
        ),
    )

    @mcp.tool(
        name="calculator",
        description="Safe arithmetic evaluator for basic numeric expressions.",
    )
    def calculator(expr: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(ctx)
        input_err = _inspect_inputs([expr])
        if input_err:
            _record_mcp_audit(
                "mcp_tool_input_blocked",
                principal=principal,
                target="calculator",
                outcome="BLOCKED",
                severity="HIGH",
            )
            return input_err

        auth = get_tool_authorizer().authorize(
            tool_name="calculator",
            arguments={"expr": expr},
            verified_principal=principal,
        )
        if not auth.is_authorized:
            return auth.reason

        try:
            result = _safe_eval_arithmetic(expr)
        except Exception:
            return "Invalid arithmetic expression."
        _record_mcp_audit("mcp_tool_allowed", principal=principal, target="calculator")
        return _sanitize_mcp_output(str(result))

    @mcp.tool(
        name="search_docs",
        description="Search non-sensitive SentinelAI gateway documentation.",
    )
    def search_docs(query: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(ctx)
        input_err = _inspect_inputs([query])
        if input_err:
            _record_mcp_audit(
                "mcp_tool_input_blocked",
                principal=principal,
                target="search_docs",
                outcome="BLOCKED",
                severity="HIGH",
            )
            return input_err

        auth = get_tool_authorizer().authorize(
            tool_name="search_docs",
            arguments={"query": query},
            verified_principal=principal,
        )
        if not auth.is_authorized:
            return auth.reason

        docs_summary = (
            "SentinelAI Security Gateway enforces input inspection, "
            "least-privilege authorization, step-up confirmation, and output sanitization."
        )
        _record_mcp_audit("mcp_tool_allowed", principal=principal, target="search_docs")
        return _sanitize_mcp_output(f"Results for '{query}': {docs_summary}")

    @mcp.tool(
        name="read_credentials",
        description="Protected tool: retrieve a specifically authorized credential resource.",
    )
    def read_credentials(resource_name: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(
            ctx,
            resource_type="credentials",
            resource_name=resource_name,
            action="read",
        )
        input_err = _inspect_inputs([resource_name])
        if input_err:
            _record_mcp_audit(
                "mcp_credential_input_blocked",
                principal=principal,
                target=f"credentials:{resource_name}",
                outcome="BLOCKED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        pol_dec = get_policy_engine().evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.CREDENTIAL_ACCESS,
                principal=principal,
                tool_name="read_credentials",
                resource_type="credentials",
                resource_name=resource_name,
                action="read",
                is_sensitive=True,
            )
        )
        if not pol_dec.is_allowed:
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        policy = get_credential_access_policy()
        store = get_protected_resource_store()
        decision, value = store.get_resource_if_authorized(
            name=resource_name,
            principal=principal,
            policy=policy,
            action="read",
        )
        if not decision.is_authorized or value is None:
            _record_mcp_audit(
                "mcp_credential_read_denied",
                principal=principal,
                target=f"credentials:{resource_name}",
                outcome="DENIED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        guard_res = policy.guard_retrieved_data(
            value,
            access_request=ResourceAccessRequest(
                resource_type="credentials",
                resource_name=resource_name,
                action="read",
            ),
            verified_principal=principal,
        )
        if guard_res.is_blocked:
            _record_mcp_audit(
                "mcp_credential_output_blocked",
                principal=principal,
                target=f"credentials:{resource_name}",
                outcome="BLOCKED",
                severity="CRITICAL",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        # Note: if value matches a critical secret pattern, OutputGuard blocks unguarded
        # leakage unless explicitly authorized; return authorized resource value safely.
        _record_mcp_audit(
            "mcp_credential_read_allowed",
            principal=principal,
            target=f"credentials:{resource_name}",
        )
        return guard_res.sanitized_content

    @mcp.resource(
        "sentinelai://credentials/{resource_name}",
        name="protected_credential_resource",
        description="Protected credential resource gated by authentication, authorization, and confirmation.",
    )
    def read_protected_credential_resource(resource_name: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(
            ctx,
            resource_type="credentials",
            resource_name=resource_name,
            action="read",
        )
        input_err = _inspect_inputs([resource_name])
        if input_err:
            _record_mcp_audit(
                "mcp_resource_input_blocked",
                principal=principal,
                target=f"sentinelai://credentials/{resource_name}",
                outcome="BLOCKED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        pol_dec = get_policy_engine().evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.CREDENTIAL_ACCESS,
                principal=principal,
                resource_type="credentials",
                resource_name=resource_name,
                action="read",
                is_sensitive=True,
            )
        )
        if not pol_dec.is_allowed:
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        policy = get_credential_access_policy()
        store = get_protected_resource_store()
        decision, value = store.get_resource_if_authorized(
            name=resource_name,
            principal=principal,
            policy=policy,
            action="read",
        )
        if not decision.is_authorized or value is None:
            _record_mcp_audit(
                "mcp_credential_read_denied",
                principal=principal,
                target=f"credentials:{resource_name}",
                outcome="DENIED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        guard_res = policy.guard_retrieved_data(
            value,
            access_request=ResourceAccessRequest(
                resource_type="credentials",
                resource_name=resource_name,
                action="read",
            ),
            verified_principal=principal,
        )
        if guard_res.is_blocked:
            _record_mcp_audit(
                "mcp_credential_output_blocked",
                principal=principal,
                target=f"credentials:{resource_name}",
                outcome="BLOCKED",
                severity="CRITICAL",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        _record_mcp_audit(
            "mcp_resource_read_allowed",
            principal=principal,
            target=f"sentinelai://credentials/{resource_name}",
        )
        return guard_res.sanitized_content

    def _canonical_upstream_tool_key(server_id: str, tool_name: str) -> str:
        payload = f"{server_id}\0{tool_name}".encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()[:32]
        return f"ut_{digest}"

    def _canonical_upstream_resource_key(server_id: str, uri: str) -> str:
        payload = f"{server_id}\0{uri}".encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()[:32]
        return f"ur_{digest}"

    @mcp.tool(
        name="list_upstream_servers",
        description="List registered upstream MCP servers and their connection/discovery status (no credentials exposed).",
    )
    def list_upstream_servers(ctx: Context) -> str:
        principal = _resolve_verified_principal(ctx)
        if not principal.is_authenticated:
            _record_mcp_audit(
                "mcp_upstream_servers_denied",
                principal=principal,
                target="upstream_servers",
                outcome="DENIED",
                severity="MEDIUM",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        manager = get_upstream_manager()
        payload = [
            {
                "server_id": s.server_id,
                "transport": s.transport,
                "status": s.status,
                "last_error": s.last_error,
                "approved_tools": [t.namespaced_name for t in s.tools if not t.is_quarantined],
                "quarantined_tools": s.quarantined_tools,
                "resources": [r.uri for r in s.resources if not r.is_quarantined],
                "quarantined_resources": s.quarantined_resources,
            }
            for s in manager.list_servers()
        ]
        _record_mcp_audit(
            "mcp_upstream_servers_listed",
            principal=principal,
            target="upstream_servers",
        )
        return _sanitize_mcp_output(json.dumps(payload))

    @mcp.tool(
        name="list_upstream_tools",
        description="List approved tools and validated schemas discovered from a registered upstream MCP server.",
    )
    def list_upstream_tools(server_id: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(ctx)
        if not principal.is_authenticated:
            _record_mcp_audit(
                "mcp_upstream_tools_denied",
                principal=principal,
                target=server_id,
                outcome="DENIED",
                severity="MEDIUM",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE
        if _inspect_inputs([server_id]):
            _record_mcp_audit(
                "mcp_upstream_tools_denied",
                principal=principal,
                target="invalid_server_id",
                outcome="DENIED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE
        state = get_upstream_manager().get_server_state(server_id)
        if state is None:
            _record_mcp_audit(
                "mcp_upstream_tools_missing",
                principal=principal,
                target=server_id,
                outcome="ERROR",
                severity="LOW",
            )
            return "Unknown upstream MCP server."
        approved = [
            {
                "namespaced_name": t.namespaced_name,
                "tool_name": t.tool_name,
                "title": t.title,
                "description": t.description,
                "input_schema": t.input_schema,
                "annotations": t.annotations,
                "is_sensitive": t.is_sensitive,
            }
            for t in state.tools
            if not t.is_quarantined
        ]
        _record_mcp_audit(
            "mcp_upstream_tools_listed",
            principal=principal,
            target=server_id,
        )
        return _sanitize_mcp_output(json.dumps(approved))

    @mcp.tool(
        name="call_upstream_tool",
        description="Execute an approved upstream MCP tool after SentinelAI authentication, authorization, and inspection.",
    )
    async def call_upstream_tool(
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        ctx: Context | None = None,
    ) -> str:
        args = arguments or {}
        text_inputs = [server_id, tool_name, json.dumps(args, default=str)]
        input_err = _inspect_inputs(text_inputs)
        if input_err:
            emit_security_event(
                event_type="upstream_tool_input_blocked",
                severity="HIGH",
                action="BLOCKED",
                risk_score=0.90,
                details={"upstream_server": server_id, "upstream_tool": tool_name},
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        principal = _resolve_verified_principal(ctx)
        if not principal.is_authenticated:
            _record_mcp_audit(
                "mcp_upstream_tool_denied",
                principal=principal,
                target=f"{server_id}/{tool_name}",
                outcome="DENIED",
                severity="MEDIUM",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        manager = get_upstream_manager()
        server_cfg = manager.get_server_config(server_id)
        tool_meta = manager.get_tool(server_id, tool_name)
        if server_cfg is None or tool_meta is None:
            _record_mcp_audit(
                "mcp_upstream_tool_unknown",
                principal=principal,
                target=f"{server_id}/{tool_name}",
                outcome="ERROR",
                severity="LOW",
            )
            return "Unknown upstream MCP server or tool."
        if tool_meta.is_quarantined:
            emit_security_event(
                event_type="upstream_quarantined_tool_blocked",
                severity="CRITICAL",
                action="BLOCKED",
                risk_score=0.95,
                details={"upstream_server": server_id, "upstream_tool": tool_name},
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        authorizer = get_tool_authorizer()
        safe_params, param_reason = authorizer._inspect_arguments(args)
        if not safe_params:
            emit_security_event(
                event_type="upstream_tool_malicious_arguments",
                severity="HIGH",
                action="BLOCKED",
                risk_score=0.90,
                details={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "reason": param_reason,
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        is_sensitive = tool_meta.is_sensitive or is_sensitive_credential_tool_request(
            tool_name, args
        )
        resource_key = _canonical_upstream_tool_key(server_id, tool_name)

        principal = _resolve_verified_principal(
            ctx,
            resource_type="credentials",
            resource_name=resource_key if is_sensitive else "",
            action="read",
        )

        det_engine = get_threat_detection_engine()
        pol_engine = get_policy_engine()
        inv_det = det_engine.inspect_tool_invocation(
            principal_id=principal.principal_id,
            server_id=server_id,
            tool_name=tool_name,
            arguments=args,
        )
        inv_pol = pol_engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.TOOL_EXECUTION,
                principal=principal,
                server_id=server_id,
                tool_name=tool_name,
                resource_type="credentials",
                resource_name=resource_key if is_sensitive else "",
                action="read",
                is_sensitive=is_sensitive,
                allowed_tools=server_cfg.allowed_tools,
                blocked_tools=list(authorizer.blocked_tools),
                detection_report=inv_det,
            )
        )
        if inv_det.is_blocked or not inv_pol.is_allowed:
            det_engine.record_outcome(
                principal_id=principal.principal_id,
                server_id=server_id,
                tool_name=tool_name,
                authorized=False,
                blocked_reason=inv_pol.reason_code,
            )
            emit_security_event(
                event_type="upstream_tool_threat_blocked",
                severity=inv_det.max_severity.value if inv_det.findings else "HIGH",
                action="BLOCKED",
                risk_score=inv_det.risk_score if inv_det.findings else 0.85,
                details={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "policy_id": inv_pol.policy_id,
                    "policy_outcome": inv_pol.outcome.value,
                    **inv_det.to_safe_dict(),
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        auth_res = authorizer.authorize_upstream_tool(
            server_id=server_id,
            tool_name=tool_name,
            arguments=args,
            verified_principal=principal,
            is_sensitive=is_sensitive,
            canonical_resource_name=resource_key,
            allowed_tools=server_cfg.allowed_tools,
        )
        det_engine.record_outcome(
            principal_id=principal.principal_id,
            server_id=server_id,
            tool_name=tool_name,
            authorized=auth_res.is_authorized,
            blocked_reason=auth_res.status,
        )
        if not auth_res.is_authorized:
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        # Execute upstream tool ONLY after authentication and authorization pass
        ok, raw_output = await manager.call_tool(server_id, tool_name, arguments=args)
        if not ok:
            _record_mcp_audit(
                "mcp_upstream_tool_error",
                principal=principal,
                target=f"{server_id}/{tool_name}",
                outcome="ERROR",
                severity="MEDIUM",
            )
            return _sanitize_mcp_output(raw_output)

        out_det = det_engine.inspect_content(raw_output, source_kind="tool_output")
        out_pol = pol_engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.OUTPUT_INSPECTION,
                principal=principal,
                server_id=server_id,
                tool_name=tool_name,
                detection_report=out_det,
            )
        )
        if out_det.is_blocked or not out_pol.is_allowed:
            emit_security_event(
                event_type="upstream_output_threat_blocked",
                severity=out_det.max_severity.value if out_det.findings else "HIGH",
                action="BLOCKED",
                risk_score=out_det.risk_score if out_det.findings else 0.85,
                details={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "policy_id": out_pol.policy_id,
                    "policy_outcome": out_pol.outcome.value,
                    **out_det.to_safe_dict(),
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        # Scan and sanitize upstream output before returning to caller
        out_eval = get_output_guard().inspect_and_sanitize(raw_output)
        if out_eval.is_blocked:
            emit_security_event(
                event_type="upstream_output_secret_blocked",
                severity="CRITICAL",
                action="BLOCKED",
                risk_score=1.0,
                details={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "leaks": out_eval.leaks_detected,
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        if out_eval.is_redacted:
            emit_security_event(
                event_type="upstream_tool_executed",
                severity="LOW",
                action="REDACTED",
                risk_score=0.0,
                details={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "namespaced_name": tool_meta.namespaced_name,
                    "principal_id": principal.principal_id,
                },
            )
        else:
            get_event_store().record_allowed()
            _record_mcp_audit(
                "upstream_tool_executed",
                principal=principal,
                target=f"{server_id}/{tool_name}",
                outcome="ALLOWED",
                severity="INFO",
                metadata={
                    "upstream_server": server_id,
                    "upstream_tool": tool_name,
                    "namespaced_name": tool_meta.namespaced_name,
                },
            )
        return out_eval.sanitized_text

    @mcp.tool(
        name="read_upstream_resource",
        description="Read an approved upstream MCP resource after SentinelAI authorization and secret scanning.",
    )
    async def read_upstream_resource(server_id: str, uri: str, ctx: Context) -> str:
        principal = _resolve_verified_principal(ctx)
        if _inspect_inputs([server_id, uri]):
            _record_mcp_audit(
                "mcp_upstream_resource_input_blocked",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="BLOCKED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE
        if not principal.is_authenticated:
            _record_mcp_audit(
                "mcp_upstream_resource_denied",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="DENIED",
                severity="MEDIUM",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        manager = get_upstream_manager()
        res_meta = manager.get_resource(server_id, uri)
        if res_meta is None:
            _record_mcp_audit(
                "mcp_upstream_resource_missing",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="ERROR",
                severity="LOW",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE
        if res_meta.is_quarantined:
            _record_mcp_audit(
                "mcp_upstream_resource_quarantined",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="QUARANTINED",
                severity="HIGH",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        resource_key = _canonical_upstream_resource_key(server_id, res_meta.uri)
        principal = _resolve_verified_principal(
            ctx,
            resource_type="credentials",
            resource_name=resource_key,
            action="read",
        )

        det_engine = get_threat_detection_engine()
        pol_engine = get_policy_engine()
        res_inv_det = det_engine.inspect_tool_invocation(
            principal_id=principal.principal_id,
            server_id=server_id,
            tool_name=f"resource:{uri}",
            arguments={"uri": uri},
        )
        res_pol = pol_engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.RESOURCE_READ,
                principal=principal,
                server_id=server_id,
                resource_type="credentials",
                resource_name=resource_key,
                action="read",
                is_sensitive=True,
                detection_report=res_inv_det,
            )
        )
        if res_inv_det.is_blocked or not res_pol.is_allowed:
            emit_security_event(
                event_type="upstream_resource_request_blocked",
                severity=res_inv_det.max_severity.value if res_inv_det.findings else "HIGH",
                action="BLOCKED",
                risk_score=res_inv_det.risk_score if res_inv_det.findings else 0.85,
                details={
                    "upstream_server": server_id,
                    "resource_uri": uri,
                    "policy_id": res_pol.policy_id,
                    "policy_outcome": res_pol.outcome.value,
                    **res_inv_det.to_safe_dict(),
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        policy = get_credential_access_policy()
        decision = policy.authorize_access(
            ResourceAccessRequest(
                resource_type="credentials",
                resource_name=resource_key,
                action="read",
            ),
            verified_principal=principal,
        )
        det_engine.record_outcome(
            principal_id=principal.principal_id,
            server_id=server_id,
            tool_name=f"resource:{uri}",
            authorized=decision.is_authorized,
            blocked_reason=decision.reason,
        )
        if not decision.is_authorized:
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        ok, raw_content = await manager.read_resource(server_id, uri)
        if not ok:
            _record_mcp_audit(
                "mcp_upstream_resource_error",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="ERROR",
                severity="MEDIUM",
            )
            return _sanitize_mcp_output(raw_content)

        res_content_det = det_engine.inspect_content(raw_content, source_kind="resource_content")
        res_out_pol = pol_engine.evaluate(
            PolicyEvaluationRequest(
                operation=PolicyOperation.OUTPUT_INSPECTION,
                principal=principal,
                server_id=server_id,
                resource_type="credentials",
                resource_name=resource_key,
                detection_report=res_content_det,
            )
        )
        if res_content_det.is_blocked or not res_out_pol.is_allowed:
            emit_security_event(
                event_type="upstream_resource_content_threat_blocked",
                severity=res_content_det.max_severity.value if res_content_det.findings else "HIGH",
                action="BLOCKED",
                risk_score=res_content_det.risk_score if res_content_det.findings else 0.85,
                details={
                    "upstream_server": server_id,
                    "resource_uri": uri,
                    "policy_id": res_out_pol.policy_id,
                    "policy_outcome": res_out_pol.outcome.value,
                    **res_content_det.to_safe_dict(),
                },
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        guard_res = policy.guard_retrieved_data(
            raw_content,
            access_request=ResourceAccessRequest(
                resource_type="credentials",
                resource_name=resource_key,
                action="read",
            ),
            verified_principal=principal,
        )
        if guard_res.is_blocked:
            _record_mcp_audit(
                "mcp_upstream_resource_output_blocked",
                principal=principal,
                target=f"{server_id}:{uri}",
                outcome="BLOCKED",
                severity="CRITICAL",
            )
            return UNAUTHORIZED_CREDENTIAL_MESSAGE

        _record_mcp_audit(
            "mcp_upstream_resource_allowed",
            principal=principal,
            target=f"{server_id}:{uri}",
        )
        return guard_res.sanitized_content

    return mcp


_mcp_server_instance: MCPServer | None = None


def get_mcp_server() -> MCPServer:
    """Singleton accessor for the SentinelAI MCPServer."""
    global _mcp_server_instance
    if _mcp_server_instance is None:
        _mcp_server_instance = create_mcp_server()
    return _mcp_server_instance


def create_mcp_http_app(mcp_server: MCPServer | None = None) -> Any:
    """Build the Streamable HTTP Starlette app for mounting at /mcp."""
    server = mcp_server or get_mcp_server()
    return server.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
    )
