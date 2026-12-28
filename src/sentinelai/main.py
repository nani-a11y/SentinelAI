import logging
from pathlib import Path
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles

from sentinelai.api.routes.agents import router as agents_router
from sentinelai.api.routes.chat import router as chat_router
from sentinelai.api.routes.dashboard import router as dashboard_router
from sentinelai.api.routes.health import router as health_router
from sentinelai.api.routes.monitoring import router as monitoring_router
from sentinelai.api.routes.security import router as security_router
from sentinelai.config import Settings, get_settings
from sentinelai.database import close_db_engine
from sentinelai.exceptions import register_exception_handlers
from sentinelai.logging import setup_logging
from sentinelai.mcp import create_mcp_http_app, create_mcp_server
from sentinelai.security.events import get_event_store

logger = logging.getLogger("sentinelai.app")

UI_HTML_PATHS = {"/dashboard", "/privacy", "/terms"}
UI_CSP_POLICY = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)
CONSOLE_CSP_POLICY = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan context manager for startup and shutdown."""
    settings: Settings = getattr(app.state, "settings", None) or get_settings()
    setup_logging(settings.log_level)
    logger.info(
        "Starting %s v%s in %s mode",
        settings.app_name,
        settings.app_version,
        settings.environment,
        extra=settings.redacted_summary(),
    )
    for warning in settings.validate_production_config():
        logger.warning("Production configuration notice: %s", warning)
    mcp_server = getattr(app.state, "mcp_server", None)
    if mcp_server is not None:
        async with mcp_server.session_manager.run():
            yield
    else:
        yield
    logger.info("Shutting down %s", settings.app_name)
    await close_db_engine()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """FastAPI application factory."""
    settings = settings_override or get_settings()

    hide_docs = settings.is_production and settings.disable_docs_in_production
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="SentinelAI Security Reverse Proxy Service",
        docs_url=None if hide_docs else "/docs",
        redoc_url=None if hide_docs else "/redoc",
        openapi_url=None if hide_docs else "/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings

    # Trusted Host validation when explicit hosts or public_domain are configured
    allowed_hosts = settings.effective_allowed_hosts()
    if allowed_hosts != ["*"]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

    # Optional direct HTTP -> HTTPS enforcement
    if settings.force_https_redirect:
        app.add_middleware(HTTPSRedirectMiddleware)

    # CORS Middleware (never combine wildcard origin '*' with allow_credentials=True)
    cors_origins = settings.effective_cors_origins()
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=cors_origins != ["*"],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    # Request logging, timing, and security headers middleware
    @app.middleware("http")
    async def request_logging_and_headers_middleware(request: Request, call_next) -> Response:
        start_time = time.monotonic()
        response: Response = await call_next(request)
        process_time_ms = round((time.monotonic() - start_time) * 1000, 2)
        response.headers["X-Process-Time-Ms"] = str(process_time_ms)

        # Standard hardening headers
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

        if request.url.path in UI_HTML_PATHS:
            response.headers.setdefault("Content-Security-Policy", UI_CSP_POLICY)
        elif request.url.path.startswith("/console"):
            response.headers.setdefault("Content-Security-Policy", CONSOLE_CSP_POLICY)

        if request.url.path.startswith("/v1/monitoring") or request.url.path.startswith("/v1/auth"):
            response.headers.setdefault("Cache-Control", "no-store")

        # Emit HSTS over HTTPS or TLS-terminating reverse proxy
        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        is_https = request.url.scheme == "https" or forwarded_proto == "https"
        if settings.is_production and settings.enable_hsts and is_https:
            response.headers.setdefault(
                "Strict-Transport-Security",
                f"max-age={settings.hsts_max_age}; includeSubDomains",
            )

        # Track request in security event store
        get_event_store().record_request(request.method, request.url.path, response.status_code)

        logger.info(
            "%s %s -> %s (%sms)",
            request.method,
            request.url.path,
            response.status_code,
            process_time_ms,
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": process_time_ms,
            },
        )
        return response

    # Exception Handlers
    register_exception_handlers(app)

    # Routes
    app.include_router(health_router)
    app.include_router(chat_router)
    app.include_router(security_router)
    app.include_router(agents_router)
    app.include_router(monitoring_router)
    app.include_router(dashboard_router)
    mcp_server = create_mcp_server()
    app.state.mcp_server = mcp_server
    app.mount("/mcp", create_mcp_http_app(mcp_server))

    console_dist_dir = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if (console_dist_dir / "index.html").is_file():
        app.mount(
            "/console",
            StaticFiles(directory=str(console_dist_dir), html=True),
            name="security-console",
        )

    @app.get("/", tags=["Root"])
    async def root() -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": settings.app_name,
            "version": settings.app_version,
            "environment": settings.environment,
            "status": "running",
            "health_url": "/health",
            "dashboard_url": "/dashboard",
            "privacy_url": "/privacy",
            "terms_url": "/terms",
        }
        if not hide_docs:
            payload["docs_url"] = "/docs"
        return payload

    return app


app = create_app()

if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "sentinelai.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug and not settings.is_production,
        proxy_headers=settings.trust_proxy_headers,
        forwarded_allow_ips=settings.forwarded_allow_ips,
    )
