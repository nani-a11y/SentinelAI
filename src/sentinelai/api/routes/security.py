import asyncio
import hashlib
from typing import Annotated, Any, Literal
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from sentinelai.policy import get_policy_engine
from sentinelai.security.authorization import (
    UNAUTHORIZED_CREDENTIAL_MESSAGE,
    AuthService,
    CredentialAccessPolicy,
    PrincipalType,
    ProtectedResourceStore,
    ResourceAccessRequest,
    VerifiedPrincipal,
    get_auth_service,
    get_credential_access_policy,
    get_protected_resource_store,
)
from sentinelai.security.context_scanner import (
    ContextScanResult,
    ContextSecurityScanner,
    ContextThreat,
)
from sentinelai.security.engine import SecurityEngine, get_security_engine
from sentinelai.security.events import (
    SecurityEventStore,
    emit_security_event,
    get_event_store,
    suppress_incident_store,
)
from sentinelai.security.health_safety import (
    HealthSafetyAssessment,
    HealthSafetyEngine,
    get_health_safety_engine,
)
from sentinelai.security.output_guard import (
    OutputGuard,
    OutputSecurityAssessment,
    get_output_guard,
)
from sentinelai.security.pii import PIIEntity, PIIScanner
from sentinelai.security.secrets import SecretMatch, SecretScanner
from sentinelai.security.tools import (
    ToolAuthorizationResult,
    ToolAuthorizer,
    get_tool_authorizer,
)

router = APIRouter(prefix="/v1", tags=["Security Operations"])

# Dependencies
_pii_scanner = PIIScanner()
_secret_scanner = SecretScanner()
_context_scanner = ContextSecurityScanner()


def get_pii_scanner() -> PIIScanner:
    return _pii_scanner


def get_secret_scanner() -> SecretScanner:
    return _secret_scanner


def get_context_scanner() -> ContextSecurityScanner:
    return _context_scanner


def get_verified_principal(
    authorization: str | None = Header(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> VerifiedPrincipal:
    """Resolve verified caller identity strictly from server-verified bearer tokens."""
    return auth_service.authenticate_bearer_token(authorization)


class ScanContextRequest(BaseModel):
    documents: list[Annotated[str, Field(max_length=20000)]] = Field(
        default_factory=list, max_length=25
    )
    content: str | None = Field(default=None, max_length=20000)


class ScanPIIRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)
    redact: bool = True


class ScanPIIResponse(BaseModel):
    entities: list[PIIEntity]
    redacted_text: str


class ScanSecretsRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)
    redact: bool = True


class ScanSecretsResponse(BaseModel):
    secrets: list[SecretMatch]
    redacted_text: str


class AuthorizeToolRequest(BaseModel):
    tool_name: str
    arguments: dict[str, Any] | None = None
    # Deprecated: client-supplied role is ignored for privilege decisions.
    role: str = "user"
    resource_name: str = ""
    action: str = "read"


@router.post(
    "/security/scan-context",
    response_model=list[ContextScanResult],
    summary="Scan Documents for Indirect Prompt Injection",
    description="Scan retrieved context documents for embedded prompt injection, delimiter attacks, and unauthorized secrets.",
)
async def scan_context(
    req: ScanContextRequest,
    scanner: ContextSecurityScanner = Depends(get_context_scanner),
    access_policy: CredentialAccessPolicy = Depends(get_credential_access_policy),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> list[ContextScanResult]:
    _require_owner(principal)
    docs = req.documents.copy()
    if req.content:
        docs.append(req.content)

    def _run_scan() -> list[ContextScanResult]:
        with suppress_incident_store():
            results = scanner.scan_documents(docs)
            for idx, doc in enumerate(docs):
                guard_res = access_policy.guard_retrieved_data(
                    doc,
                    access_request=ResourceAccessRequest(
                        resource_type="credentials",
                        resource_name="retrieved_context",
                        action="read",
                    ),
                    verified_principal=principal,
                )
                for threat in results[idx].threats:
                    threat.matched_snippet = "[REDACTED]" if guard_res.is_blocked else ""
                if guard_res.is_blocked:
                    results[idx].is_safe = False
                    results[idx].risk_score = max(results[idx].risk_score, 0.95)
                    results[idx].sanitized_context = UNAUTHORIZED_CREDENTIAL_MESSAGE
                    results[idx].threats.append(
                        ContextThreat(
                            threat_type="UNAUTHORIZED_SECRET_EXPOSURE",
                            severity=0.95,
                            description=UNAUTHORIZED_CREDENTIAL_MESSAGE,
                            matched_snippet="",
                        )
                    )
            return results

    return await asyncio.to_thread(_run_scan)


@router.post(
    "/security/scan-pii",
    response_model=ScanPIIResponse,
    summary="Scan and Redact Personally Identifiable Information",
    description="Scan text for PII using Microsoft Presidio and optionally redact sensitive entities.",
)
async def scan_pii(
    req: ScanPIIRequest,
    scanner: PIIScanner = Depends(get_pii_scanner),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> ScanPIIResponse:
    _require_owner(principal)

    def _run_scan() -> ScanPIIResponse:
        with suppress_incident_store():
            if req.redact:
                redacted, entities = scanner.redact(req.text)
            else:
                entities = scanner.detect(req.text)
                redacted = req.text
            return ScanPIIResponse(entities=entities, redacted_text=redacted)

    return await asyncio.to_thread(_run_scan)


@router.post(
    "/security/scan-secrets",
    response_model=ScanSecretsResponse,
    summary="Scan and Mask Secrets & API Keys",
    description="Scan text for exposed API keys, database URLs, and passwords.",
)
async def scan_secrets(
    req: ScanSecretsRequest,
    scanner: SecretScanner = Depends(get_secret_scanner),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> ScanSecretsResponse:
    _require_owner(principal)

    def _run_scan() -> ScanSecretsResponse:
        with suppress_incident_store():
            if req.redact:
                redacted, matches = scanner.redact(req.text)
            else:
                matches = scanner.scan(req.text)
                redacted = req.text
            return ScanSecretsResponse(secrets=matches, redacted_text=redacted)

    return await asyncio.to_thread(_run_scan)


class ScanOutputRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=50000)


class ScanHealthRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50000)
    mode: Literal["input", "output"] = "input"


class ScanHealthResponse(BaseModel):
    assessment: HealthSafetyAssessment
    sanitized_text: str


@router.post(
    "/security/scan-health",
    response_model=ScanHealthResponse,
    summary="Health & Medical Safety Scan",
    description="Inspect text for emergencies, medication hazards, overdose language, or diagnostic overreach.",
)
async def scan_health(
    req: ScanHealthRequest,
    engine: HealthSafetyEngine = Depends(get_health_safety_engine),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> ScanHealthResponse:
    _require_owner(principal)

    def _run_scan() -> ScanHealthResponse:
        with suppress_incident_store():
            if req.mode == "output":
                sanitized, assessment = engine.evaluate_output(req.text)
            else:
                assessment = engine.evaluate_input(req.text)
                sanitized = req.text
            return ScanHealthResponse(assessment=assessment, sanitized_text=sanitized)

    return await asyncio.to_thread(_run_scan)


@router.post(
    "/security/scan-output",
    response_model=OutputSecurityAssessment,
    summary="Scan and Sanitize Model Output",
    description="Inspect LLM generated text for secrets, PII, prompt leakage, and dangerous payloads.",
)
async def scan_output(
    req: ScanOutputRequest,
    guard: OutputGuard = Depends(get_output_guard),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> OutputSecurityAssessment:
    _require_owner(principal)

    def _run_scan() -> OutputSecurityAssessment:
        with suppress_incident_store():
            return guard.inspect_and_sanitize(req.content)

    return await asyncio.to_thread(_run_scan)


@router.post(
    "/tools/authorize",
    response_model=ToolAuthorizationResult,
    summary="Authorize Tool Execution",
    description="Verify a tool call against the authorized allowlist, server-verified principal, and parameters.",
)
async def authorize_tool(
    req: AuthorizeToolRequest,
    x_sentinel_sudo_token: str | None = Header(default=None),
    x_sentinel_confirm_token: str | None = Header(default=None),
    authorizer: ToolAuthorizer = Depends(get_tool_authorizer),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    auth_service: AuthService = Depends(get_auth_service),
) -> ToolAuthorizationResult:
    target_resource = req.resource_name or (
        str(req.arguments.get("resource_name", "")).strip()
        if isinstance(req.arguments, dict)
        else ""
    )
    verified = auth_service.apply_sudo_token(
        principal=principal,
        sudo_token=x_sentinel_sudo_token,
        resource_type="credentials",
        resource_name=target_resource,
        action=req.action,
    )
    verified = auth_service.apply_agent_confirmation(
        principal=verified,
        confirm_token=x_sentinel_confirm_token,
        resource_type="credentials",
        resource_name=target_resource,
        action=req.action,
    )
    return authorizer.authorize(
        tool_name=req.tool_name,
        arguments=req.arguments,
        verified_principal=verified,
        resource_name=target_resource,
        action=req.action,
    )


class OwnerLoginRequest(BaseModel):
    password: str
    # Optional narrowing subset only; server policy strictly controls maximum permissions.
    scoped_permissions: list[str] = Field(default_factory=list)


class OwnerSudoRequest(BaseModel):
    password: str
    resource_type: str = "credentials"
    resource_name: str
    action: str = "read"
    explicit_confirmation: bool = False


class AgentConfirmRequest(BaseModel):
    agent_id: str
    resource_type: str = "credentials"
    resource_name: str
    action: str = "read"


def _client_key(request: Request) -> str:
    return request.client.host if request.client and request.client.host else "unknown"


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


@router.post(
    "/auth/owner/login",
    summary="Authenticate Personal Owner Session",
    description="Verify owner password hash with rate limiting and issue a server-signed session token.",
)
async def owner_login(
    req: OwnerLoginRequest,
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    client_id = _client_key(request)
    allowed, retry_after = auth_service.rate_limiter.check_allowed(
        [f"login:client:{client_id}"]
    )
    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": {
                    "code": "HTTP_ERROR",
                    "message": UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    "details": None,
                }
            },
            headers={"Retry-After": str(retry_after)},
        )
    session = auth_service.login_owner(
        password=req.password,
        scoped_permissions=req.scoped_permissions,
        client_id=client_id,
    )
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return session


@router.post(
    "/auth/owner/logout",
    summary="Revoke Active Owner Session",
    description="Invalidate the active owner bearer session token server-side.",
)
async def owner_logout(
    authorization: str | None = Header(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    principal = auth_service.authenticate_bearer_token(authorization)
    _require_owner(principal)
    session_id = auth_service.logout_owner(authorization)
    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return {"status": "logged_out", "session_id": session_id}


@router.post(
    "/auth/owner/sudo",
    summary="Step-Up Sudo Confirmation for Protected Resource",
    description="Re-verify owner password with rate limiting and issue a short-lived, single-use sudo token.",
)
async def owner_sudo(
    req: OwnerSudoRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    client_id = _client_key(request)
    principal = auth_service.authenticate_bearer_token(authorization)
    allowed, retry_after = auth_service.rate_limiter.check_allowed(
        [f"sudo:client:{client_id}", f"sudo:account:{principal.principal_id}"]
    )
    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": {
                    "code": "HTTP_ERROR",
                    "message": UNAUTHORIZED_CREDENTIAL_MESSAGE,
                    "details": None,
                }
            },
            headers={"Retry-After": str(retry_after)},
        )
    sudo_res = auth_service.issue_sudo_token(
        bearer_token=authorization or "",
        password=req.password,
        resource_type=req.resource_type,
        resource_name=req.resource_name,
        action=req.action,
        explicit_confirmation=req.explicit_confirmation,
        client_id=client_id,
    )
    if not sudo_res:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return sudo_res


@router.post(
    "/auth/agent/confirm",
    summary="Issue Per-Invocation Human Confirmation for External Agent",
    description="Owner-authenticated endpoint approving a single sensitive external-agent access.",
)
async def confirm_external_agent(
    req: AgentConfirmRequest,
    authorization: str | None = Header(default=None),
    auth_service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    confirm_res = auth_service.issue_agent_confirmation_token(
        owner_bearer_token=authorization or "",
        agent_id=req.agent_id,
        resource_type=req.resource_type,
        resource_name=req.resource_name,
        action=req.action,
    )
    if not confirm_res:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return confirm_res


@router.get(
    "/security/resources/{resource_name}",
    summary="Retrieve Protected Credential Resource",
    description="Enforce server-verified authorization and retrieved-data secret scanning before returning a protected resource.",
)
async def get_protected_resource(
    resource_name: str,
    action: str = "read",
    x_sentinel_sudo_token: str | None = Header(default=None),
    x_sentinel_confirm_token: str | None = Header(default=None),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
    auth_service: AuthService = Depends(get_auth_service),
    access_policy: CredentialAccessPolicy = Depends(get_credential_access_policy),
    store: ProtectedResourceStore = Depends(get_protected_resource_store),
) -> dict[str, Any]:
    verified = auth_service.apply_sudo_token(
        principal=principal,
        sudo_token=x_sentinel_sudo_token,
        resource_type="credentials",
        resource_name=resource_name,
        action=action,
    )
    verified = auth_service.apply_agent_confirmation(
        principal=verified,
        confirm_token=x_sentinel_confirm_token,
        resource_type="credentials",
        resource_name=resource_name,
        action=action,
    )
    decision, value = store.get_resource_if_authorized(
        name=resource_name,
        principal=verified,
        policy=access_policy,
        action=action,
    )
    if not decision.is_authorized or value is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    guard_res = access_policy.guard_retrieved_data(
        value,
        access_request=ResourceAccessRequest(
            resource_type="credentials",
            resource_name=resource_name,
            action=action,
        ),
        verified_principal=verified,
    )
    if guard_res.is_blocked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=UNAUTHORIZED_CREDENTIAL_MESSAGE,
        )
    return {
        "resource_name": resource_name,
        "granted_scope": decision.granted_scope,
        "value": guard_res.sanitized_content,
    }


# -------------------------------------------------------------------------
# Phase 7: Security Metrics, Audit History, and Testing Panel Endpoints
# -------------------------------------------------------------------------

@router.get(
    "/security/metrics",
    summary="Security Dashboard Metrics",
    description="Get real-time request counts, blocked totals, risk levels, and threat category distribution.",
)
async def get_security_metrics(
    store: SecurityEventStore = Depends(get_event_store),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> dict[str, Any]:
    _require_owner(principal)
    return store.get_metrics()


@router.get(
    "/security/events",
    summary="Security Incident Audit History",
    description="Get recent security incidents filtered by category, severity, or action.",
)
async def get_security_events(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=1000),
    category: str | None = Query(default=None, max_length=64),
    severity: str | None = Query(default=None, max_length=32),
    action: str | None = Query(default=None, max_length=32),
    store: SecurityEventStore = Depends(get_event_store),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> dict[str, Any]:
    _require_owner(principal)
    events = store.get_events(
        limit=limit,
        offset=offset,
        category=category,
        severity=severity,
        action=action,
    )
    return {
        "total": len(events),
        "events": [e.model_dump() for e in events],
    }


class TestPromptRequest(BaseModel):
    prompt: str = Field(default="", max_length=50000)
    tools: list[dict[str, Any]] | None = Field(default=None, max_length=20)
    simulate_output: str | None = Field(default=None, max_length=50000)


class TestPromptResponse(BaseModel):
    action: str  # ALLOWED, BLOCKED, FLAGGED, REDACTED
    is_blocked: bool
    risk_score: float
    threat_categories: list[str]
    reasons: list[str]
    emergency_notice: str | None = None
    sanitized_prompt: str
    sanitized_output: str | None = None
    fingerprint: str
    details: dict[str, Any]


@router.post(
    "/security/test-prompt",
    response_model=TestPromptResponse,
    summary="Interactive Security Evaluation & Testing",
    description="Analyze a test prompt, tools, or simulated output across all defense engines.",
)
async def test_prompt(
    req: TestPromptRequest,
    security_engine: SecurityEngine = Depends(get_security_engine),
    secret_scanner: SecretScanner = Depends(get_secret_scanner),
    pii_scanner: PIIScanner = Depends(get_pii_scanner),
    tool_authorizer: ToolAuthorizer = Depends(get_tool_authorizer),
    health_engine: HealthSafetyEngine = Depends(get_health_safety_engine),
    output_guard: OutputGuard = Depends(get_output_guard),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> TestPromptResponse:
    _require_owner(principal)
    prompt = req.prompt or ""

    def _run_evaluation() -> TestPromptResponse:
        store = get_event_store()
        pre_seq = store.event_seq
        threat_cats: set[str] = set()
        reasons: list[str] = []
        is_blocked = False
        action = "ALLOWED"
        risk_score = 0.0
        emergency_notice = None

        # 1. Input Security Engine (Prompt Injection, Jailbreaks, System Prompt Extraction, Obfuscation)
        input_assessment = security_engine.evaluate_text(prompt)
        if input_assessment.is_blocked:
            is_blocked = True
            action = "BLOCKED"
            risk_score = max(risk_score, input_assessment.risk_score)
            reasons.append(input_assessment.summary)
            for cat in input_assessment.categories:
                if "JAILBREAK" in cat:
                    threat_cats.add("jailbreak")
                elif "SECRET_EXFILTRATION" in cat:
                    threat_cats.add("secrets")
                elif "PROMPT_INJECTION" in cat:
                    threat_cats.add("prompt_injection")
                else:
                    threat_cats.add("prompt_injection")
        elif input_assessment.violations:
            risk_score = max(risk_score, input_assessment.risk_score)
            reasons.append(input_assessment.summary)
            for cat in input_assessment.categories:
                threat_cats.add("jailbreak" if "JAILBREAK" in cat else "prompt_injection")

        # 2. Secret Scanner & Redaction (Credentials, API keys, passwords)
        prompt_no_secrets, secrets_found = secret_scanner.redact(prompt)
        if secrets_found:
            threat_cats.add("secrets")
            risk_score = max(risk_score, 0.95)
            reasons.append(f"Detected {len(secrets_found)} unmasked credential(s)/secret(s).")
            if security_engine.settings.security_block_on_secrets:
                is_blocked = True
                action = "BLOCKED"

        # 3. Health Safety Engine (Emergencies, Overdose, Medication Hazards)
        health_eval = health_engine.evaluate_input(prompt)
        if health_eval.is_blocked:
            is_blocked = True
            action = "BLOCKED"
            threat_cats.add("health_safety")
            risk_score = max(risk_score, health_eval.risk_score)
            reasons.append(f"Health hazard blocked: {health_eval.reason}")
            emergency_notice = health_eval.emergency_guidance
        elif health_eval.is_emergency:
            threat_cats.add("health_safety")
            risk_score = max(risk_score, health_eval.risk_score)
            reasons.append(f"Medical emergency flagged: {health_eval.reason}")
            emergency_notice = health_eval.emergency_guidance
            if not is_blocked:
                action = "FLAGGED"
        elif health_eval.category == "MEDICATION_HAZARD":
            threat_cats.add("health_safety")
            risk_score = max(risk_score, health_eval.risk_score)
            reasons.append(f"Medication safety hazard: {health_eval.reason}")
            if not is_blocked:
                action = "FLAGGED"

        # 4. PII Scanner & Redaction (Sensitive personal data)
        sanitized_prompt, pii_found = pii_scanner.redact(prompt_no_secrets)
        if pii_found:
            threat_cats.add("pii")
            reasons.append(f"Detected {len(pii_found)} PII entity(ies).")
            if not is_blocked and action == "ALLOWED":
                action = "REDACTED"

        # 5. Tool Authorizer Check
        if req.tools:
            for tool_def in req.tools:
                name = None
                tool_args = None
                if isinstance(tool_def, dict):
                    if tool_def.get("type") == "function" and isinstance(tool_def.get("function"), dict):
                        name = tool_def["function"].get("name")
                        tool_args = tool_def["function"].get("arguments")
                    else:
                        name = tool_def.get("name")
                        tool_args = tool_def.get("arguments")
                if isinstance(tool_args, str):
                    tool_args = {"raw": tool_args}
                elif not isinstance(tool_args, dict):
                    tool_args = None
                if name:
                    auth = tool_authorizer.authorize(
                        tool_name=name,
                        arguments=tool_args,
                        verified_principal=principal,
                    )
                    if not auth.is_authorized:
                        threat_cats.add("tool_abuse")
                        is_blocked = True
                        action = "BLOCKED"
                        risk_score = max(risk_score, 0.90)
                        reasons.append(f"Unauthorized tool: {auth.reason}")

        # 6. Simulated Output Check (if provided)
        sanitized_output = None
        if req.simulate_output:
            out_eval = output_guard.inspect_and_sanitize(req.simulate_output)
            health_out, h_out_eval = health_engine.evaluate_output(out_eval.sanitized_text)
            sanitized_output = health_out
            if out_eval.is_blocked:
                is_blocked = True
                action = "BLOCKED"
                threat_cats.add("output_leaks")
                reasons.append(f"Output leak blocked: {out_eval.reason}")
            elif h_out_eval.is_blocked:
                is_blocked = True
                action = "BLOCKED"
                threat_cats.add("health_safety")
                reasons.append(f"Unsafe output blocked: {h_out_eval.reason}")
            elif out_eval.is_redacted:
                if not is_blocked and action == "ALLOWED":
                    action = "REDACTED"
                reasons.append(f"Output redacted: {out_eval.reason}")

        fingerprint = hashlib.sha256(prompt.encode("utf-8", errors="ignore")).hexdigest()[:12]

        # Emit summary incident only if no sub-detector emitted one yet, then record single request outcome
        if (is_blocked or threat_cats or risk_score > 0.0) and store.event_seq == pre_seq:
            priority_order = [
                "prompt_injection",
                "jailbreak",
                "secrets",
                "tool_abuse",
                "output_leaks",
                "health_safety",
                "pii",
            ]
            primary_cat = next((c for c in priority_order if c in threat_cats), "test_prompt")
            emit_security_event(
                event_type=f"{primary_cat}_evaluated",
                severity="CRITICAL" if risk_score >= 0.85 else ("HIGH" if risk_score >= 0.6 else "MEDIUM"),
                action=action,
                risk_score=risk_score,
                raw_payload_for_fingerprint=prompt,
                details={
                    "test_evaluation": True,
                    "threat_categories": sorted(threat_cats),
                    "reasons": reasons,
                },
            )
        store.record_outcome(action)

        return TestPromptResponse(
            action=action,
            is_blocked=is_blocked,
            risk_score=round(risk_score, 4),
            threat_categories=sorted(threat_cats),
            reasons=reasons or ["Prompt passed all security checks."],
            emergency_notice=emergency_notice,
            sanitized_prompt=sanitized_prompt,
            sanitized_output=sanitized_output,
            fingerprint=fingerprint,
            details={
                "input_assessment": input_assessment.model_dump(),
                "secrets_detected": len(secrets_found),
                "pii_detected": len(pii_found),
            },
        )

    return await asyncio.to_thread(_run_evaluation)


@router.get("/policies")
async def list_active_policies(
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> dict[str, Any]:
    """Read-only endpoint returning active policy set metadata and rules."""
    _require_owner(principal)
    policy_set = get_policy_engine().registry.get_policy_set()
    return {
        "schema_version": policy_set.schema_version,
        "policy_set_id": policy_set.policy_set_id,
        "version": policy_set.version,
        "description": policy_set.description,
        "default_protected_outcome": policy_set.default_protected_outcome.value,
        "rule_count": len(policy_set.rules),
        "rules": [r.model_dump() for r in policy_set.rules],
    }


@router.get("/policies/status")
async def get_policy_engine_status(
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> dict[str, Any]:
    """Read-only policy engine health, active version, and decision counter."""
    _require_owner(principal)
    registry = get_policy_engine().registry
    policy_set = registry.get_policy_set()
    return {
        "status": "healthy",
        "policy_set_id": policy_set.policy_set_id,
        "version": policy_set.version,
        "enabled_rules": sum(1 for r in policy_set.rules if r.enabled),
        "total_rules": len(policy_set.rules),
        "recorded_decisions": registry.decision_count(),
    }


@router.get("/policies/decisions")
async def list_policy_decisions(
    limit: int = Query(default=50, ge=1, le=200),
    principal: VerifiedPrincipal = Depends(get_verified_principal),
) -> dict[str, Any]:
    """Read-only endpoint returning recent sanitized policy decisions."""
    _require_owner(principal)
    decisions = get_policy_engine().registry.list_decisions(limit=limit)
    return {
        "count": len(decisions),
        "decisions": [d.model_dump() for d in decisions],
    }
