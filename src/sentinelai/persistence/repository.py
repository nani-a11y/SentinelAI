from __future__ import annotations

import asyncio
from collections.abc import Callable
import logging
import time
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinelai.database import Base, get_engine, get_session_factory
from sentinelai.monitoring.models import (
    AlertStatus,
    AuditEvent,
    AuditOutcome,
    AuditSeverity,
    AuditVerificationResult,
    SecurityAlert,
)
from sentinelai.monitoring.storage import compute_record_hash
from sentinelai.persistence.models import (
    AuditEventRecord,
    AuthSessionRecord,
    PolicyDecisionRecord,
    PolicySetRecord,
    RegisteredAgentRecord,
    SecurityAlertRecord,
)
from sentinelai.policy.models import PolicyDecision, PolicySet

logger = logging.getLogger("sentinelai.persistence.repository")


class PersistenceRepository:
    """Parameterized async persistence repository with explicit transaction boundaries."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._session_factory = session_factory

    def _factory(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory or get_session_factory()

    async def init_schema_for_testing(self) -> None:
        """Create tables for isolated test runs only (never used in production)."""
        engine = get_engine()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def persist_audit_event(self, event: AuditEvent) -> AuditEvent:
        """Persist a hash-chained AuditEvent idempotently inside an explicit transaction."""
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                # Serialize sequence assignment on PostgreSQL via transaction advisory lock
                dialect_name = session.bind.dialect.name if session.bind else ""
                if dialect_name == "postgresql":
                    await session.execute(text("SELECT pg_advisory_xact_lock(9042001)"))

                existing = await session.scalar(
                    select(AuditEventRecord).where(AuditEventRecord.event_id == event.event_id)
                )
                if existing is not None:
                    return self._to_audit_event(existing)

                last_rec = await session.scalar(
                    select(AuditEventRecord)
                    .order_by(AuditEventRecord.sequence_number.desc())
                    .limit(1)
                )
                next_seq = (last_rec.sequence_number + 1) if last_rec else 1
                prev_hash = last_rec.record_hash if last_rec else "GENESIS"

                chained = event.model_copy(
                    update={"sequence_number": next_seq, "prev_hash": prev_hash}
                )
                rec_hash = compute_record_hash(chained)
                final_ev = chained.model_copy(update={"record_hash": rec_hash})

                row = AuditEventRecord(
                    event_id=final_ev.event_id,
                    sequence_number=final_ev.sequence_number,
                    schema_version=final_ev.schema_version,
                    timestamp=final_ev.timestamp,
                    event_type=final_ev.event_type,
                    severity=final_ev.severity.value,
                    outcome=final_ev.outcome.value,
                    actor_id=final_ev.actor_id,
                    correlation_id=final_ev.correlation_id,
                    target=final_ev.target,
                    policy_decision_id=final_ev.policy_decision_id,
                    threat_category=final_ev.threat_category,
                    metadata_json=final_ev.metadata,
                    prev_hash=final_ev.prev_hash,
                    record_hash=final_ev.record_hash,
                )
                session.add(row)
                return final_ev

    @staticmethod
    def _to_audit_event(row: AuditEventRecord) -> AuditEvent:
        return AuditEvent(
            schema_version=row.schema_version,
            event_id=row.event_id,
            sequence_number=row.sequence_number,
            timestamp=row.timestamp,
            event_type=row.event_type,
            severity=AuditSeverity(row.severity),
            outcome=AuditOutcome(row.outcome),
            actor_id=row.actor_id,
            correlation_id=row.correlation_id,
            target=row.target,
            policy_decision_id=row.policy_decision_id,
            threat_category=row.threat_category,
            metadata=dict(row.metadata_json or {}),
            prev_hash=row.prev_hash,
            record_hash=row.record_hash,
        )

    async def list_audit_events(
        self,
        *,
        severity: str | None = None,
        actor_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEvent]:
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        stmt = select(AuditEventRecord).order_by(AuditEventRecord.sequence_number.desc())
        if severity:
            stmt = stmt.where(AuditEventRecord.severity == severity)
        if actor_id:
            stmt = stmt.where(AuditEventRecord.actor_id == actor_id)
        stmt = stmt.limit(bounded_limit).offset(bounded_offset)

        factory = self._factory()
        async with factory() as session:
            rows = (await session.scalars(stmt)).all()
            return [self._to_audit_event(r) for r in rows]

    async def verify_audit_chain(self) -> AuditVerificationResult:
        """Verify monotonic sequence, prev_hash links, and SHA-256 hashes in DB."""
        factory = self._factory()
        async with factory() as session:
            rows = (
                await session.scalars(
                    select(AuditEventRecord).order_by(AuditEventRecord.sequence_number.asc())
                )
            ).all()

        if not rows:
            return AuditVerificationResult(
                valid=True,
                checked_records=0,
                reason="Persistent audit table is empty; integrity verified.",
            )

        expected_prev = "GENESIS"
        expected_seq = rows[0].sequence_number
        for idx, row in enumerate(rows):
            ev = self._to_audit_event(row)
            if idx == 0 and expected_seq == 1 and ev.prev_hash != "GENESIS":
                return AuditVerificationResult(
                    valid=False,
                    checked_records=idx + 1,
                    broken_sequence=ev.sequence_number,
                    reason="Genesis record prev_hash mismatch.",
                )
            if idx > 0:
                if ev.sequence_number != expected_seq:
                    return AuditVerificationResult(
                        valid=False,
                        checked_records=idx + 1,
                        broken_sequence=ev.sequence_number,
                        reason="Non-monotonic or missing sequence number.",
                    )
                if ev.prev_hash != expected_prev:
                    return AuditVerificationResult(
                        valid=False,
                        checked_records=idx + 1,
                        broken_sequence=ev.sequence_number,
                        reason="Hash chain link broken (prev_hash mismatch).",
                    )
            if compute_record_hash(ev) != ev.record_hash:
                return AuditVerificationResult(
                    valid=False,
                    checked_records=idx + 1,
                    broken_sequence=ev.sequence_number,
                    reason="Record hash mismatch (tampering detected).",
                )
            expected_prev = ev.record_hash
            expected_seq = ev.sequence_number + 1

        return AuditVerificationResult(
            valid=True,
            checked_records=len(rows),
            reason="All persistent audit records passed hash-chain verification.",
        )

    async def upsert_alert(self, alert: SecurityAlert) -> None:
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                existing = await session.get(SecurityAlertRecord, alert.alert_id)
                if existing is None:
                    session.add(
                        SecurityAlertRecord(
                            alert_id=alert.alert_id,
                            rule_id=alert.rule_id,
                            title=alert.title,
                            severity=alert.severity.value,
                            description=alert.description,
                            actor_id=alert.actor_id,
                            status=alert.status.value,
                            related_event_ids=list(alert.related_event_ids),
                            first_observed_at=alert.first_observed_at,
                            last_observed_at=alert.last_observed_at,
                            occurrence_count=alert.occurrence_count,
                            acknowledged_by=alert.acknowledged_by,
                            acknowledged_at=alert.acknowledged_at,
                            resolved_by=alert.resolved_by,
                            resolved_at=alert.resolved_at,
                            resolution_note=alert.resolution_note,
                        )
                    )
                else:
                    existing.status = alert.status.value
                    existing.last_observed_at = alert.last_observed_at
                    existing.occurrence_count = alert.occurrence_count
                    existing.related_event_ids = list(alert.related_event_ids)
                    existing.acknowledged_by = alert.acknowledged_by
                    existing.acknowledged_at = alert.acknowledged_at
                    existing.resolved_by = alert.resolved_by
                    existing.resolved_at = alert.resolved_at
                    existing.resolution_note = alert.resolution_note

    async def list_alerts(self, limit: int = 500) -> list[SecurityAlert]:
        bounded = max(1, min(limit, 1000))
        factory = self._factory()
        async with factory() as session:
            rows = (
                await session.scalars(
                    select(SecurityAlertRecord)
                    .order_by(SecurityAlertRecord.first_observed_at.asc())
                    .limit(bounded)
                )
            ).all()
            return [
                SecurityAlert(
                    alert_id=r.alert_id,
                    rule_id=r.rule_id,
                    title=r.title,
                    severity=AuditSeverity(r.severity),
                    description=r.description,
                    actor_id=r.actor_id,
                    status=AlertStatus(r.status),
                    related_event_ids=list(r.related_event_ids or []),
                    first_observed_at=r.first_observed_at,
                    last_observed_at=r.last_observed_at,
                    occurrence_count=r.occurrence_count,
                    acknowledged_by=r.acknowledged_by,
                    acknowledged_at=r.acknowledged_at,
                    resolved_by=r.resolved_by,
                    resolved_at=r.resolved_at,
                    resolution_note=r.resolution_note,
                )
                for r in rows
            ]

    async def save_policy_set(self, policy_set: PolicySet, *, activate: bool = True) -> None:
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                if activate:
                    await session.execute(
                        update(PolicySetRecord).values(is_active=False)
                    )
                existing = await session.scalar(
                    select(PolicySetRecord).where(
                        PolicySetRecord.policy_set_id == policy_set.policy_set_id,
                        PolicySetRecord.version == policy_set.version,
                    )
                )
                rules_dump = [r.model_dump(mode="json") for r in policy_set.rules]
                if existing is None:
                    session.add(
                        PolicySetRecord(
                            policy_set_id=policy_set.policy_set_id,
                            version=policy_set.version,
                            schema_version=policy_set.schema_version,
                            description=policy_set.description,
                            default_protected_outcome=policy_set.default_protected_outcome.value,
                            rules_json=rules_dump,
                            is_active=activate,
                        )
                    )
                else:
                    existing.description = policy_set.description
                    existing.default_protected_outcome = policy_set.default_protected_outcome.value
                    existing.rules_json = rules_dump
                    existing.is_active = activate

    async def get_active_policy_set(self) -> PolicySet | None:
        factory = self._factory()
        async with factory() as session:
            row = await session.scalar(
                select(PolicySetRecord)
                .where(PolicySetRecord.is_active.is_(True))
                .order_by(PolicySetRecord.id.desc())
                .limit(1)
            )
            if row is None:
                return None
            return PolicySet.model_validate(
                {
                    "schema_version": row.schema_version,
                    "policy_set_id": row.policy_set_id,
                    "version": row.version,
                    "description": row.description,
                    "default_protected_outcome": row.default_protected_outcome,
                    "rules": row.rules_json,
                }
            )

    async def persist_policy_decision(self, decision: PolicyDecision) -> None:
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                existing = await session.get(PolicyDecisionRecord, decision.decision_id)
                if existing is not None:
                    return
                session.add(
                    PolicyDecisionRecord(
                        decision_id=decision.decision_id,
                        outcome=decision.outcome.value,
                        policy_id=decision.policy_id,
                        policy_version=decision.policy_version,
                        reason_code=decision.reason_code,
                        explanation=decision.explanation,
                        evaluated_principal_id=decision.evaluated_principal_id,
                        evaluated_principal_type=decision.evaluated_principal_type,
                        requested_action=decision.requested_action,
                        target=decision.target,
                        relevant_threat_rules=list(decision.relevant_threat_rules),
                        matched_policy_ids=list(decision.matched_policy_ids),
                        evidence_refs=list(decision.evidence_refs),
                        timestamp=decision.timestamp,
                        latency_ms=decision.latency_ms,
                    )
                )

    async def list_policy_decisions(self, limit: int = 256) -> list[PolicyDecision]:
        bounded = max(1, min(limit, 500))
        factory = self._factory()
        async with factory() as session:
            rows = (
                await session.scalars(
                    select(PolicyDecisionRecord)
                    .order_by(PolicyDecisionRecord.timestamp.desc())
                    .limit(bounded)
                )
            ).all()
            return [
                PolicyDecision.model_validate(
                    {
                        "decision_id": r.decision_id,
                        "outcome": r.outcome,
                        "policy_id": r.policy_id,
                        "policy_version": r.policy_version,
                        "reason_code": r.reason_code,
                        "explanation": r.explanation,
                        "evaluated_principal_id": r.evaluated_principal_id,
                        "evaluated_principal_type": r.evaluated_principal_type,
                        "requested_action": r.requested_action,
                        "target": r.target,
                        "relevant_threat_rules": list(r.relevant_threat_rules or []),
                        "matched_policy_ids": list(r.matched_policy_ids or []),
                        "evidence_refs": list(r.evidence_refs or []),
                        "timestamp": r.timestamp,
                        "latency_ms": r.latency_ms,
                    }
                )
                for r in rows
            ]

    async def upsert_agent(self, agent_record: dict[str, Any]) -> None:
        """Persist external agent metadata & HMAC digest (never raw tokens)."""
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                agent_id = str(agent_record["agent_id"])
                existing = await session.get(RegisteredAgentRecord, agent_id)
                if existing is None:
                    session.add(
                        RegisteredAgentRecord(
                            agent_id=agent_id,
                            name=str(agent_record.get("name", agent_id)),
                            description=str(agent_record.get("description", "")),
                            framework=str(agent_record.get("framework", "generic_mcp")),
                            status=str(agent_record.get("status", "active")),
                            secret_digest=str(agent_record.get("secret_digest", "")),
                            scoped_permissions=list(agent_record.get("scoped_permissions", [])),
                            created_at=float(agent_record.get("created_at", 0.0)),
                            rotated_at=agent_record.get("rotated_at"),
                            expires_at=float(agent_record.get("expires_at", 0.0)),
                        )
                    )
                else:
                    existing.name = str(agent_record.get("name", existing.name))
                    existing.description = str(agent_record.get("description", existing.description))
                    existing.framework = str(agent_record.get("framework", existing.framework))
                    existing.status = str(agent_record.get("status", existing.status))
                    existing.secret_digest = str(agent_record.get("secret_digest", existing.secret_digest))
                    existing.scoped_permissions = list(agent_record.get("scoped_permissions", []))
                    existing.rotated_at = agent_record.get("rotated_at")
                    existing.expires_at = float(agent_record.get("expires_at", existing.expires_at))

    async def list_agents(self) -> list[dict[str, Any]]:
        factory = self._factory()
        async with factory() as session:
            rows = (await session.scalars(select(RegisteredAgentRecord))).all()
            return [
                {
                    "agent_id": r.agent_id,
                    "name": r.name,
                    "description": r.description,
                    "framework": r.framework,
                    "status": r.status,
                    "secret_digest": r.secret_digest,
                    "scoped_permissions": list(r.scoped_permissions or []),
                    "created_at": r.created_at,
                    "rotated_at": r.rotated_at,
                    "expires_at": r.expires_at,
                }
                for r in rows
            ]

    async def upsert_auth_session(self, session_record: dict[str, Any]) -> None:
        """Persist opaque owner session metadata (never raw signed tokens)."""
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                session_id = str(session_record["session_id"])
                existing = await session.get(AuthSessionRecord, session_id)
                ptype = session_record.get("principal_type", "owner")
                ptype_str = ptype.value if hasattr(ptype, "value") else str(ptype)
                if existing is None:
                    session.add(
                        AuthSessionRecord(
                            session_id=session_id,
                            principal_type=ptype_str,
                            principal_id=str(session_record.get("principal_id", "owner")),
                            scoped_permissions=list(session_record.get("scoped_permissions", [])),
                            expires_at=float(session_record.get("expires_at", 0.0)),
                            revoked_at=session_record.get("revoked_at"),
                            created_at=float(session_record.get("created_at", time.time())),
                        )
                    )
                else:
                    existing.scoped_permissions = list(session_record.get("scoped_permissions", []))
                    existing.expires_at = float(session_record.get("expires_at", existing.expires_at))
                    if session_record.get("revoked_at") is not None:
                        existing.revoked_at = session_record.get("revoked_at")

    async def revoke_auth_session(self, session_id: str, revoked_at: float) -> None:
        factory = self._factory()
        async with factory() as session:
            async with session.begin():
                existing = await session.get(AuthSessionRecord, session_id)
                if existing is not None:
                    existing.revoked_at = revoked_at

    async def list_auth_sessions(self) -> list[dict[str, Any]]:
        now = time.time()
        factory = self._factory()
        async with factory() as session:
            rows = (
                await session.scalars(
                    select(AuthSessionRecord).where(AuthSessionRecord.expires_at > now)
                )
            ).all()
            return [
                {
                    "session_id": r.session_id,
                    "principal_type": r.principal_type,
                    "principal_id": r.principal_id,
                    "scoped_permissions": list(r.scoped_permissions or []),
                    "expires_at": r.expires_at,
                    "revoked_at": r.revoked_at,
                    "created_at": r.created_at,
                }
                for r in rows
            ]


class PersistenceWorker:
    """Bounded async background queue for non-blocking persistence with graceful drain."""

    def __init__(self, maxsize: int = 1000) -> None:
        self._queue: asyncio.Queue[Callable[[], Any]] = asyncio.Queue(maxsize=maxsize)
        self._task: asyncio.Task[None] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._dropped = 0

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="sentinelai-persistence-worker")

    def _enqueue_on_loop(self, coro_factory: Callable[[], Any]) -> bool:
        try:
            self._queue.put_nowait(coro_factory)
            return True
        except asyncio.QueueFull:
            self._dropped += 1
            if self._dropped % 50 == 1:
                logger.warning("Persistence queue full; dropped %d background write(s).", self._dropped)
            return False

    def enqueue(self, coro_factory: Callable[[], Any]) -> bool:
        loop = self._loop
        if loop is None or loop.is_closed():
            return self._enqueue_on_loop(coro_factory)
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            return self._enqueue_on_loop(coro_factory)
        loop.call_soon_threadsafe(self._enqueue_on_loop, coro_factory)
        return True

    async def _run(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                await item()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Background persistence write failed: %s", type(exc).__name__)
            finally:
                self._queue.task_done()

    async def stop(self, timeout_seconds: float = 5.0) -> None:
        if self._task is None:
            return
        try:
            await asyncio.wait_for(self._queue.join(), timeout=timeout_seconds)
        except asyncio.TimeoutError:
            logger.warning("Persistence queue drain timed out after %.1fs.", timeout_seconds)
        self._task.cancel()
        try:
            await self._task
        except asyncio.CancelledError:
            pass
        self._task = None
