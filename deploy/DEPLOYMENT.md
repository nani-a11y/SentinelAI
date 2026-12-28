# SentinelAI Production Deployment Guide

## Recommended Architecture: Containerized ASGI + TLS Reverse Proxy

SentinelAI runs as a single long-lived FastAPI/Uvicorn container behind a TLS-terminating reverse proxy (Caddy v2).

Why this approach fits SentinelAI:
- **In-memory security audit telemetry**: `SecurityEventStore` retains up to 2,000 events and request metrics in process memory; a single persistent container preserves real-time counters and incident history across requests without serverless cold-start resets.
- **Preloaded NLP/PII pipeline**: Presidio + spaCy remain warm in memory without per-invocation startup penalties.
- **Unbuffered SSE streaming**: Caddy (`flush_interval -1`) and Uvicorn handle long-lived `/v1/chat/completions` streams reliably.
- **Automated HTTPS/TLS**: Caddy provisions Let's Encrypt certificates for your `PUBLIC_DOMAIN` and redirects port 80 HTTP traffic to port 443 HTTPS.

## Deployment Prerequisites (User Actions Required)

1. **Provision a host & DNS record**
   - Provision a Linux host/VM (or container host) with ports `80` and `443` reachable.
   - Create an `A` (and optional `AAAA`) DNS record pointing your custom domain to the host's public IP address.

2. **Create `.env.production` (do not commit)**
   ```bash
   cp .env.production.example .env.production
   ```
   Set at minimum:
   - `ENVIRONMENT=production`
   - `DEBUG=false`
   - `PUBLIC_DOMAIN=your-domain.example` (hostname only, without `https://`)
   - `GEMINI_API_KEY=...` (if routing via Gemini) or `OLLAMA_BASE_URL=...` (if routing to Ollama)
   - Strong `DATABASE_URL` credentials if connecting PostgreSQL.

3. **Start the production stack**
   ```bash
   PUBLIC_DOMAIN=your-domain.example docker compose -f deploy/docker-compose.prod.yml up -d --build
   ```

4. **Post-deploy verification**
   - `https://your-domain.example/health` returns `200 OK`
   - `https://your-domain.example/dashboard` loads with valid TLS certificate and `Strict-Transport-Security` header
   - `https://your-domain.example/favicon.ico` and `/favicon.svg` return `200 OK`
   - `https://your-domain.example/privacy`, `/terms`, and `/docs` return `200 OK`
   - Spoofed `Host` headers are rejected with `400 Invalid host header` by `TrustedHostMiddleware`
