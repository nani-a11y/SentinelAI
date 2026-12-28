# SentinelAI Web Security Dashboard (Phase 7)

## Overview

Phase 7 implements a dark-first, monochrome Security Operations Console under `frontend/` (React 19 + TypeScript + Vite) integrated with Phase 6's owner-only `/v1/monitoring/*` APIs. Existing `/dashboard`, `/privacy`, `/terms`, `/favicon.svg`, and `/favicon.ico` routes remain intact.

## Architecture

- **Frontend SPA (`frontend/src/`)**:
  - `api/monitoringClient.ts`: typed `fetch` client with `AbortController` cancellation and normalized `ApiError` handling (`401`, `403`, `422`, `429`, `5xx`).
  - `components/LoginPanel.tsx`: Owner authentication via `POST /v1/auth/owner/login`.
  - `components/OverviewPanel.tsx`: Real-time KPIs (`total_events`, alert counts, `integrity_valid`, `storage_mode`), degraded-storage `role="alert"` banner, severity/outcome breakdowns, and recent activity.
  - `components/AuditExplorerPanel.tsx`: Server-side filtering (`severity`, `outcome`, `event_type`, `actor_id`, `start_time`, `end_time`), server-side pagination, and XSS-safe `role="dialog"` event detail inspection.
  - `components/AlertsPanel.tsx`: Status/severity filtering, explicit `role="alertdialog"` confirmation modal for `Acknowledge` and `Resolve` (with `resolution_note` max 256 chars), and post-action refresh.
  - `components/IntegrityPanel.tsx`: Hash-chain verification status (`valid`, `checked_records`, `broken_sequence`, `reason`), re-verify trigger, and explicit tamper-evidence limitation notice.
- **FastAPI Serving (`src/sentinelai/main.py`)**:
  - When `frontend/dist/index.html` is present, FastAPI serves the built SPA at `/console/` with strict `CONSOLE_CSP_POLICY` (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).
  - `/v1/monitoring/*` and `/v1/auth/*` responses include `Cache-Control: no-store`.

## Setup & Development

```bash
cd frontend
npm install
npm run dev      # Vite dev server with /v1 proxy to http://127.0.0.1:8000
npm test         # Vitest + Testing Library unit/security/UI tests
npm run build    # TypeScript check + production bundle in frontend/dist/
```

## Security & Authentication

- **Memory-Only Token Storage**: The owner bearer token is kept strictly in React component memory and cleared on sign-out or `401`. It is never written to `localStorage`, `sessionStorage`, or cookies, and no credentials are hardcoded.
- **Backend Authority**: Every `/v1/monitoring/*` endpoint enforces Owner-only RBAC on the server (`401`/`403`).
- **XSS Resistance**: Untrusted `AuditEvent` metadata, actor IDs, and alert descriptions are rendered exclusively as React text nodes (no `dangerouslySetInnerHTML`).

## Known Limitations

- Reloading the browser clears the in-memory owner session token (intentional security tradeoff to avoid persistent browser token storage).
- Event trend charts are not fabricated because `/v1/monitoring/summary` provides aggregate counts and the latest 100-event severity/outcome breakdown rather than a time-series bucket endpoint.
- Local SHA-256 hash chaining provides tamper-evidence against post-hoc edits on disk, not cryptographic immutability against an attacker who can rewrite the entire local chain.
