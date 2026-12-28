from fastapi.testclient import TestClient

from sentinelai.main import create_app


def test_console_csp_and_monitoring_no_store_headers():
    with TestClient(create_app(), base_url="http://127.0.0.1:8001") as client:
        # Unauthenticated monitoring endpoint includes Cache-Control: no-store
        mon_resp = client.get("/v1/monitoring/summary")
        assert mon_resp.status_code == 401
        assert mon_resp.headers.get("cache-control") == "no-store"

        # If frontend/dist is built, /console/ serves HTML with strict script-src 'self' CSP
        console_resp = client.get("/console/")
        if console_resp.status_code == 200:
            csp = console_resp.headers.get("content-security-policy", "")
            assert "script-src 'self'" in csp
            assert "'unsafe-inline'" not in csp
