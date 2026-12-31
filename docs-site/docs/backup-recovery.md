# Backup, Recovery & Database Operations

SentinelAI supports **PostgreSQL (`postgresql+asyncpg`)** for production deployments and **SQLite (`sqlite+aiosqlite`)** for isolated local development and CI tests, managed through **Alembic** schema migrations.

## Database Schema Migrations (Alembic)

Alembic reads `DATABASE_URL` dynamically from `sentinelai.config.get_settings()` (never hardcoding production credentials in `alembic.ini`).

```bash
# Apply all migrations
alembic upgrade head

# Roll back one revision (only when explicitly required)
alembic downgrade -1
```

In Docker Compose deployments, run migrations as a pre-start step:

```bash
docker compose -f deploy/docker-compose.prod.yml --env-file .env.production run --rm sentinelai alembic upgrade head
```

## PostgreSQL Backup & Restore

### Backup (`pg_dump`)

```bash
docker compose -f deploy/docker-compose.prod.yml --env-file .env.production exec -T postgres \
  pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc > "sentinelai_backup_$(date -u +%Y%m%dT%H%M%SZ).dump"
```

### Restore (`pg_restore`)

> **Warning:** Stop the `sentinelai` gateway container before restoring so active connections do not interfere with schema/data replacement.

```bash
docker compose -f deploy/docker-compose.prod.yml --env-file .env.production stop sentinelai
docker compose -f deploy/docker-compose.prod.yml --env-file .env.production exec -T postgres \
  pg_restore --clean --if-exists -U "$POSTGRES_USER" -d "$POSTGRES_DB" < sentinelai_backup_YYYYMMDDTHHMMSSZ.dump
docker compose -f deploy/docker-compose.prod.yml --env-file .env.production start sentinelai
```

## SQLite Online Backup (Local Development)

Do **not** copy an active SQLite file with `cp` while WAL mode is active. Use SQLite's online backup command:

```bash
sqlite3 sentinelai_dev.db ".backup 'sentinelai_dev_backup.db'"
```

## Post-Restore Integrity Verification

After restoring either the database or a JSONL audit log, verify SHA-256 hash-chain continuity:

```python
import asyncio
from sentinelai.persistence import PersistenceRepository

async def main():
    res = await PersistenceRepository().verify_audit_chain()
    assert res.valid, f"Audit chain check failed at seq {res.broken_sequence}: {res.reason}"
    print(f"Verified {res.checked_records} persistent audit records.")

asyncio.run(main())
```

## Backup Security & Retention

- Encrypt backup files at rest (e.g., KMS/SSE-encrypted object storage) and restrict filesystem permissions (`chmod 600`).
- Never store backups inside Git repositories or public web directories.
- Remember that SHA-256 hash chaining provides **tamper-evidence** against post-hoc edits, not cryptographic immutability against an attacker with database superuser/filesystem write privileges.
