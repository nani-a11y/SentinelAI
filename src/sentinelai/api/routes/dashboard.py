from fastapi import APIRouter
from fastapi.responses import HTMLResponse, Response

from sentinelai.api.ui import (
    FAVICON_ICO_BYTES,
    FAVICON_SVG,
    render_dashboard_html,
    render_privacy_html,
    render_terms_html,
)
from sentinelai.config import get_settings

router = APIRouter(tags=["Security Dashboard & Legal"])

DASHBOARD_HTML = render_dashboard_html()


@router.get(
    "/dashboard",
    response_class=HTMLResponse,
    summary="SentinelAI Real-Time Security Dashboard",
    description="Responsive security dashboard for proxy telemetry, threat audit history, and interactive prompt evaluation.",
)
async def get_dashboard() -> HTMLResponse:
    """Serve the responsive security dashboard."""
    settings = get_settings()
    return HTMLResponse(
        content=render_dashboard_html(app_version=settings.app_version),
        status_code=200,
    )


@router.get(
    "/privacy",
    response_class=HTMLResponse,
    summary="SentinelAI Privacy Policy",
    description="Privacy policy detailing request inspection, audit sanitization, credential isolation, and storage behavior.",
)
async def get_privacy_policy() -> HTMLResponse:
    """Serve the Privacy Policy page."""
    settings = get_settings()
    return HTMLResponse(
        content=render_privacy_html(app_version=settings.app_version),
        status_code=200,
    )


@router.get(
    "/terms",
    response_class=HTMLResponse,
    summary="SentinelAI Terms and Conditions",
    description="Terms and conditions covering licensing, security boundaries, and health safety disclaimers.",
)
async def get_terms_and_conditions() -> HTMLResponse:
    """Serve the Terms and Conditions page."""
    settings = get_settings()
    return HTMLResponse(
        content=render_terms_html(app_version=settings.app_version),
        status_code=200,
    )


@router.get("/favicon.svg", include_in_schema=False)
async def get_favicon_svg() -> Response:
    """Serve the vector SVG favicon."""
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@router.get("/favicon.ico", include_in_schema=False)
async def get_favicon_ico() -> Response:
    """Serve the ICO favicon."""
    return Response(content=FAVICON_ICO_BYTES, media_type="image/x-icon")
