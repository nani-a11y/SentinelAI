from __future__ import annotations

from collections import deque
import hashlib
import json
import logging
from pathlib import Path
import threading

from sentinelai.monitoring.models import (
    AuditEvent,
    AuditOutcome,
    AuditSeverity,
    AuditVerificationResult,
)

logger = logging.getLogger("sentinelai.monitoring.storage")


def compute_record_hash(event: AuditEvent) -> str:
    """Compute canonical SHA-256 hash over all event fields except record_hash."""
    payload = event.model_dump(exclude={"record_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class DurableAuditLog:
    """Thread-safe, append-oriented, hash-chained audit store with bounded memory index.

    Provides tamper-evidence via SHA-256 hash chaining (`prev_hash` -> `record_hash`)
    and durable JSONL persistence when `log_path` is configured. On disk I/O errors,
    degrades safely to in-memory retention without interrupting gateway enforcement.
    """

    def __init__(
        self,
        log_path: str | Path | None = None,
        *,
        max_memory_events: int = 2000,
    ) -> None:
        self._lock = threading.Lock()
        self._log_path = Path(log_path) if log_path is not None else None
        self._max_memory_events = max_memory_events
        self._events: deque[AuditEvent] = deque(maxlen=max_memory_events)
        self._by_id: dict[str, AuditEvent] = {}
        self._seen_ids: deque[str] = deque(maxlen=max(2048, max_memory_events))
        self._seen_id_set: set[str] = set()
        self._last_seq = 0
        self._last_hash = "GENESIS"
        self._storage_degraded = False
        self._degraded_logged = False

        if self._log_path is not None:
            self._load_existing()

    @property
    def storage_degraded(self) -> bool:
        with self._lock:
            return self._storage_degraded

    @property
    def storage_mode(self) -> str:
        return "jsonl_file" if self._log_path is not None else "in_memory"

    def _load_existing(self) -> None:
        assert self._log_path is not None
        try:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            if not self._log_path.exists():
                return
            with self._log_path.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    ev = AuditEvent.model_validate_json(line)
                    self._index_event(ev)
                    self._last_seq = ev.sequence_number
                    self._last_hash = ev.record_hash
        except Exception as exc:
            self._storage_degraded = True
            logger.warning("Audit log load failed (%s); continuing in degraded mode.", type(exc).__name__)

    def _index_event(self, ev: AuditEvent) -> None:
        if len(self._events) == self._events.maxlen and self._events:
            evicted = self._events[0]
            self._by_id.pop(evicted.event_id, None)
        self._events.append(ev)
        self._by_id[ev.event_id] = ev

        if len(self._seen_ids) == self._seen_ids.maxlen and self._seen_ids:
            old_id = self._seen_ids.popleft()
            self._seen_id_set.discard(old_id)
        self._seen_ids.append(ev.event_id)
        self._seen_id_set.add(ev.event_id)

    def append(self, event: AuditEvent) -> AuditEvent | None:
        """Append a structured event with monotonic sequence and hash chaining.

        Returns None if the event_id is a duplicate.
        """
        with self._lock:
            if event.event_id in self._seen_id_set:
                return None

            next_seq = self._last_seq + 1
            chained = event.model_copy(
                update={
                    "sequence_number": next_seq,
                    "prev_hash": self._last_hash,
                }
            )
            record_hash = compute_record_hash(chained)
            final_ev = chained.model_copy(update={"record_hash": record_hash})

            if self._log_path is not None:
                try:
                    self._log_path.parent.mkdir(parents=True, exist_ok=True)
                    with self._log_path.open("a", encoding="utf-8") as fh:
                        fh.write(final_ev.model_dump_json() + "\n")
                        fh.flush()
                except Exception as exc:
                    self._storage_degraded = True
                    if not self._degraded_logged:
                        self._degraded_logged = True
                        logger.warning(
                            "Durable audit write failed (%s); retaining events in memory.",
                            type(exc).__name__,
                        )

            self._index_event(final_ev)
            self._last_seq = next_seq
            self._last_hash = record_hash
            return final_ev

    def verify_integrity(self) -> AuditVerificationResult:
        """Verify monotonic sequence numbers, prev_hash links, and SHA-256 hashes."""
        with self._lock:
            if self._log_path is not None and self._log_path.exists():
                try:
                    records = []
                    with self._log_path.open("r", encoding="utf-8") as fh:
                        for raw_line in fh:
                            line = raw_line.strip()
                            if line:
                                records.append(AuditEvent.model_validate_json(line))
                except Exception as exc:
                    return AuditVerificationResult(
                        valid=False,
                        checked_records=0,
                        broken_sequence=1,
                        reason=f"Audit file unreadable or malformed: {type(exc).__name__}",
                    )
            else:
                records = list(self._events)

        if not records:
            return AuditVerificationResult(
                valid=True,
                checked_records=0,
                reason="Audit log is empty; integrity verified.",
            )

        expected_prev = "GENESIS"
        expected_seq = records[0].sequence_number
        for idx, rec in enumerate(records):
            if idx == 0 and expected_seq == 1 and rec.prev_hash != "GENESIS":
                return AuditVerificationResult(
                    valid=False,
                    checked_records=idx + 1,
                    broken_sequence=rec.sequence_number,
                    reason="Genesis record prev_hash mismatch.",
                )
            if idx > 0:
                if rec.sequence_number != expected_seq:
                    return AuditVerificationResult(
                        valid=False,
                        checked_records=idx + 1,
                        broken_sequence=rec.sequence_number,
                        reason="Non-monotonic or missing sequence number.",
                    )
                if rec.prev_hash != expected_prev:
                    return AuditVerificationResult(
                        valid=False,
                        checked_records=idx + 1,
                        broken_sequence=rec.sequence_number,
                        reason="Hash chain link broken (prev_hash mismatch).",
                    )
            computed = compute_record_hash(rec)
            if computed != rec.record_hash:
                return AuditVerificationResult(
                    valid=False,
                    checked_records=idx + 1,
                    broken_sequence=rec.sequence_number,
                    reason="Record hash mismatch (tampering detected).",
                )
            expected_prev = rec.record_hash
            expected_seq = rec.sequence_number + 1

        return AuditVerificationResult(
            valid=True,
            checked_records=len(records),
            reason="All audit records passed hash-chain verification.",
        )

    def get_event(self, event_id: str) -> AuditEvent | None:
        with self._lock:
            ev = self._by_id.get(event_id)
            return ev.model_copy(deep=True) if ev else None

    def query_events(
        self,
        *,
        severity: AuditSeverity | None = None,
        event_type: str | None = None,
        actor_id: str | None = None,
        outcome: AuditOutcome | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[AuditEvent]]:
        """Filter and paginate events safely (newest first)."""
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)
        with self._lock:
            items = list(reversed(self._events))

        filtered: list[AuditEvent] = []
        for ev in items:
            if severity is not None and ev.severity != severity:
                continue
            if event_type is not None and ev.event_type != event_type:
                continue
            if actor_id is not None and ev.actor_id != actor_id:
                continue
            if outcome is not None and ev.outcome != outcome:
                continue
            if start_time is not None and ev.timestamp < start_time:
                continue
            if end_time is not None and ev.timestamp > end_time:
                continue
            filtered.append(ev.model_copy(deep=True))

        total = len(filtered)
        page = filtered[bounded_offset : bounded_offset + bounded_limit]
        return total, page

    def hydrate_events(self, events: list[AuditEvent]) -> None:
        """Load previously persisted audit events in sequence order."""
        with self._lock:
            self._events.clear()
            self._by_id.clear()
            self._seen_ids.clear()
            self._seen_id_set.clear()
            self._last_seq = 0
            self._last_hash = "GENESIS"
            for ev in sorted(events, key=lambda e: e.sequence_number):
                self._index_event(ev)
                self._last_seq = ev.sequence_number
                self._last_hash = ev.record_hash

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._by_id.clear()
            self._seen_ids.clear()
            self._seen_id_set.clear()
            self._last_seq = 0
            self._last_hash = "GENESIS"
            self._storage_degraded = False
            self._degraded_logged = False
            if self._log_path is not None and self._log_path.exists():
                try:
                    self._log_path.unlink()
                except OSError:
                    pass
