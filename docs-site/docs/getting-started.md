# Getting Started

## Prerequisites

- **Python**: `3.11`, `3.12`, or `3.13` (CI-tested matrix; `pyproject.toml` declares `>=3.10`).
- **Node.js**: `22+` (only required if building the Phase 7 Web Security Console in `frontend/` or these docs).
- **Git**: For cloning the repository.

## Installation

Clone the repository and install SentinelAI in an isolated Python virtual environment:

```bash
git clone https://github.com/nani-a11y/SentinelAI.git
cd SentinelAI
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Environment Configuration

Copy `.env.example` to `.env` for local development and configure only the providers you use:

```bash
cp .env.example .env
```

Key settings in `src/sentinelai/config.py` (`Settings`):

| Variable | Default (`Settings`) | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | `development`, `staging`, or `production` |
| `HOST` / `PORT` | `0.0.0.0` / `8000` | Uvicorn bind address and port |
| `DEFAULT_LLM_PROVIDER` | `ollama` | `ollama` or `gemini` |
| `GEMINI_API_KEY` | `None` | Optional Gemini API key (`<YOUR_GEMINI_API_KEY>`) |
| `SECURITY_ENABLED` | `True` | Enable input security evaluation |
| `SECURITY_BLOCK_THRESHOLD` | `0.60` | Risk score threshold for blocking |
| `OUTPUT_PROTECTION_ENABLED` | `True` | Enable `OutputGuard` response scanning |
| `DB_TIMEOUT_SECONDS` | `3.0` | Database timeout (`Settings` default is `3.0`; `.env.example` sets `5.0`) |

> **Never commit `.env` files or real credentials.** Use synthetic placeholder values in configuration examples.

## Starting SentinelAI Locally

Run the FastAPI application using Uvicorn (SentinelAI does not define a separate `sentinelai` CLI entrypoint):

```bash
.venv/bin/python -m uvicorn sentinelai.main:app --host 127.0.0.1 --port 8000 --reload
```

Or run the module entrypoint directly:

```bash
.venv/bin/python -m sentinelai.main
```

## Verification Steps

1. **Check API health**:

```bash
curl -s http://127.0.0.1:8000/health
```

2. **Open interactive OpenAPI documentation** (enabled in development):
   - `http://127.0.0.1:8000/docs`
3. **Open the built-in dashboard**:
   - `http://127.0.0.1:8000/dashboard`
4. **Run the test suite**:

```bash
.venv/bin/pytest -v --tb=short
```

## Common Setup Errors

- **`ModuleNotFoundError: No module named 'sentinelai'`**: Ensure `.venv` is activated and `pip install -e ".[dev]"` has been run.
- **`/console/` returns 404**: `/console/` mounts only when `frontend/dist/index.html` exists. Build it via `cd frontend && npm ci && npm run build`.
- **YAML policy loading fails**: JSON policy loading is built-in; YAML loading requires `PyYAML` to be installed in your Python environment.
