import pytest
from httpx import ASGITransport, AsyncClient

from sentinelai.config import Settings
from sentinelai.main import create_app


def test_settings_production_domain_normalization_and_defaults():
    s = Settings(
        environment="production",
        debug=False,
        public_domain="https://guard.example.invalid/",
    )
    assert s.is_production is True
    assert s.public_domain == "guard.example.invalid"
    assert s.effective_allowed_hosts() == ["guard.example.invalid", "127.0.0.1", "localhost"]
    assert s.effective_cors_origins() == ["https://guard.example.invalid"]
    assert s.validate_production_config() == []


def test_settings_production_validation_warnings_and_redacted_summary():
    s = Settings(
        environment="production",
        debug=True,
        public_domain="",
        default_llm_provider="gemini",
        gemini_api_key="AIzaSyFakeSecretValueForTesting12345",
        database_url="postgresql+asyncpg://pguser:SuperSecretDbPass@db:5432/sentinelai",
    )
    warnings = s.validate_production_config()
    assert any("DEBUG=true" in w for w in warnings)
    assert any("PUBLIC_DOMAIN" in w for w in warnings)
    assert any("ALLOWED_HOSTS" in w for w in warnings)
    assert any("CORS_ORIGINS" in w for w in warnings)

    summary = s.redacted_summary()
    summary_str = str(summary)
    assert "AIzaSyFakeSecretValueForTesting12345" not in summary_str
    assert "SuperSecretDbPass" not in summary_str
    assert summary["gemini_api_key_configured"] is True
    assert "pguser:***@db:5432" in summary["database_url"]


@pytest.mark.asyncio
async def test_production_app_security_headers_trusted_host_and_ui_routes():
    prod_settings = Settings(
        environment="production",
        debug=False,
        public_domain="guard.example.invalid",
        enable_hsts=True,
    )
    prod_app = create_app(settings_override=prod_settings)
    transport = ASGITransport(app=prod_app)

    async with AsyncClient(transport=transport, base_url="https://guard.example.invalid") as client:
        # 1. Verify Host allowlist accepts configured domain and rejects spoofed Host
        bad_host_resp = await client.get("/health", headers={"Host": "evil.attacker.invalid"})
        assert bad_host_resp.status_code == 400

        # 2. Verify all UI, legal, favicon, and docs routes succeed in production mode
        for path in ("/dashboard", "/privacy", "/terms", "/favicon.svg", "/favicon.ico", "/health", "/docs"):
            resp = await client.get(path, headers={"X-Forwarded-Proto": "https"})
            assert resp.status_code == 200, f"Expected 200 for {path}, got {resp.status_code}"
            assert resp.headers.get("x-content-type-options") == "nosniff"
            assert resp.headers.get("x-frame-options") == "DENY"
            assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
            assert "strict-transport-security" in resp.headers
            assert "max-age=31536000" in resp.headers["strict-transport-security"]

        # 3. Verify CSP emitted on HTML pages
        dash_resp = await client.get("/dashboard", headers={"X-Forwarded-Proto": "https"})
        assert "content-security-policy" in dash_resp.headers
        assert "frame-ancestors 'none'" in dash_resp.headers["content-security-policy"]

        # 4. Verify CORS restricts origin to configured HTTPS domain
        cors_resp = await client.options(
            "/v1/security/metrics",
            headers={
                "Origin": "https://guard.example.invalid",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_resp.status_code == 200
        assert cors_resp.headers.get("access-control-allow-origin") == "https://guard.example.invalid"

        blocked_cors = await client.options(
            "/v1/security/metrics",
            headers={
                "Origin": "https://untrusted.invalid",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert blocked_cors.headers.get("access-control-allow-origin") is None


@pytest.mark.asyncio
async def test_https_redirect_enforced_when_configured():
    prod_settings = Settings(
        environment="production",
        debug=False,
        public_domain="guard.example.invalid",
        force_https_redirect=True,
    )
    prod_app = create_app(settings_override=prod_settings)
    transport = ASGITransport(app=prod_app)

    async with AsyncClient(transport=transport, base_url="http://guard.example.invalid", follow_redirects=False) as client:
        resp = await client.get("/dashboard")
        assert resp.status_code == 307
        assert resp.headers["location"].startswith("https://guard.example.invalid/dashboard")
