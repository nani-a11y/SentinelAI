# Development Guide

## Repository Structure

```text
SentinelAI/
├── src/sentinelai/
│   ├── agents/       # Agent integration client, adapters, connection manager
│   ├── api/routes/   # FastAPI routes (health, chat, security, agents, monitoring, dashboard)
│   ├── detection/    # Threat detection engine & detectors
│   ├── mcp/          # MCP Gateway (/mcp/) & hardened UpstreamMCPManager
│   ├── monitoring/   # DurableAuditLog, SecurityAlertManager, SecurityMonitoringService
│   ├── policy/       # Centralized PolicyEngine, PolicySet, config_loader, defaults
│   └── security/     # AuthService, rules, OutputGuard, SecretScanner, ToolAuthorizer
├── frontend/         # Phase 7 React + TypeScript + Vite Console
├── docs-site/        # Phase 8 VitePress Public Documentation Website
├── tests/            # Pytest unit, security, and integration test suite
└── .github/workflows/ci.yml
```

## Running Tests

### Backend (Python 3.11 / 3.12 / 3.13)

```bash
.venv/bin/pytest -v --tb=short
```

### Frontend Console (Vitest & Vite Build)

```bash
cd frontend
npm test
npm run build
```

### Documentation Website (VitePress)

```bash
cd docs-site
npm run docs:dev    # Local dev server
npm run docs:build  # Static build + dead internal link validation
```

## CI Workflows (`.github/workflows/ci.yml`)

- **`test` job**: Runs `pytest -v --tb=short` across Python `3.11`, `3.12`, and `3.13`.
- **`frontend` job**: Runs `npm ci`, `npm test`, and `npm run build` in `frontend/`.
- **`docs` job**: Runs `npm ci` and `npm run docs:build` in `docs-site/`.

## Coding Conventions

- Keep Python code compatible with Python `3.11+` (avoid 3.12-only syntax such as backslashes inside f-string expressions).
- Never weaken security assertions or bypass `AuthService`, `PolicyEngine`, or `ThreatDetectionEngine`.
- Never commit `.env` files, real tokens, or `node_modules/` / `dist/` artifacts.
