# Web Security Dashboard

SentinelAI provides two web interfaces with distinct purposes:

1. **Security Operations Console (`/console/`, `Implemented`)**: React 19 + TypeScript + Vite SPA in `frontend/` integrated with the owner-only `/v1/monitoring/*` APIs. Mounts automatically when `frontend/dist/index.html` is built.
2. **Built-in Legacy Dashboard (`/dashboard`, `Implemented`)**: Server-rendered telemetry, threat category summary, and interactive prompt testing panel (`src/sentinelai/api/routes/dashboard.py`), alongside `/privacy` and `/terms`.

## Security Operations Console (`/console/`) Features

- **Authentication**: Owner signs in via `POST /v1/auth/owner/login`. The bearer token is stored **strictly in React in-memory state** (never `localStorage`, `sessionStorage`, or cookies). Reloading the browser clears the session intentionally.
- **Overview**: Real KPIs from `GET /v1/monitoring/summary` (`total_events`, `open_alerts`, `acknowledged_alerts`, `resolved_alerts`, `integrity_valid`, `storage_mode`), degraded-storage alert banner, severity/outcome breakdowns (labeled `latest 100 events` when `total_events > 100`), and recent security activity.
- **Audit Explorer**: Server-side filtering (`severity`, `outcome`, `event_type`, `actor_id`, `start_time`, `end_time`), server-side pagination, and an XSS-safe detail modal rendering `metadata` strictly as escaped React text nodes.
- **Alert Management**: Status/severity filtering and confirmation modals (`role="alertdialog"`) for `Acknowledge` and `Resolve` (with `resolution_note` max 256 chars).
- **Audit Integrity**: Displays `valid`, `checked_records`, `broken_sequence`, `reason`, `Re-verify Integrity` action, and the tamper-evidence limitation notice.

## Building & Running the Console

```bash
cd frontend
npm ci
npm test
npm run build
```

Once built, FastAPI serves `/console/` with strict `CONSOLE_CSP_POLICY` (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`) and `Cache-Control: no-store` on `/v1/monitoring/*` and `/v1/auth/*`.
