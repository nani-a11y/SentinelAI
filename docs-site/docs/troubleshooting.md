# Troubleshooting

## Installation & Environment

- **`ModuleNotFoundError: No module named 'sentinelai'`**: Activate `.venv` and run `pip install -e ".[dev]"`.
- **YAML Policy Parsing Fails**: JSON policy loading is built-in; YAML loading requires `PyYAML` in the active Python environment.

## Authentication & Rate Limiting

- **`401 Unauthorized` on `/v1/monitoring/*` or `/v1/agents/*`**: Caller is unauthenticated or session expired. Sign in again via `POST /v1/auth/owner/login`.
- **`403 Forbidden` on `/v1/monitoring/*` or `/v1/agents/register`**: Caller is authenticated as an external agent rather than the Owner. Only Owner sessions may access monitoring and agent registration endpoints.
- **`429 Too Many Requests` on `/v1/auth/owner/login` or `/sudo`**: `AuthRateLimiter` triggered temporary brute-force backoff. Wait for the `Retry-After` window before retrying.

## MCP & Upstream Proxy

- **`SSRFBlockedError` when registering upstream server**: Upstream URL targets `localhost`, loopback, private/CGNAT IP, link-local metadata (`169.254.169.254`), `.internal`, or redirects (`3xx`). Use an approved public HTTPS endpoint or an explicit local `stdio` allowlisted binary.
- **Upstream tool missing from `list_upstream_tools`**: The tool was quarantined during `discover()` due to poisoned metadata, schema anomalies, or `allowed_tools` filtering.

## Web Security Console (`/console/`)

- **`/console/` returns 404**: Build the frontend bundle (`cd frontend && npm ci && npm run build`) so `frontend/dist/index.html` exists before starting FastAPI.
- **Session cleared on browser refresh**: Intentional behavior—the bearer token is stored strictly in React memory (`useState`) and never persisted to `localStorage`.
