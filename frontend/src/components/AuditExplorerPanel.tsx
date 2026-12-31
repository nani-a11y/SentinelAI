import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  ApiError,
  monitoringClient,
  type AuditEvent,
  type AuditOutcome,
  type AuditSeverity,
} from "../api/monitoringClient";
import { SeverityBadge } from "./SeverityBadge";

interface AuditExplorerPanelProps {
  token: string;
  onUnauthorized: () => void;
}

const PAGE_SIZE = 20;

export function AuditExplorerPanel({ token, onUnauthorized }: AuditExplorerPanelProps) {
  const [severity, setSeverity] = useState<AuditSeverity | "">("");
  const [outcome, setOutcome] = useState<AuditOutcome | "">("");
  const [eventType, setEventType] = useState("");
  const [actorId, setActorId] = useState("");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [appliedText, setAppliedText] = useState({
    eventType: "",
    actorId: "",
    startTime: "",
    endTime: "",
  });
  const [offset, setOffset] = useState(0);

  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  const fetchEvents = useCallback(
    async (nextOffset: number, signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await monitoringClient.getEvents(
          token,
          {
            severity,
            outcome,
            event_type: appliedText.eventType,
            actor_id: appliedText.actorId,
            start_time: appliedText.startTime,
            end_time: appliedText.endTime,
            limit: PAGE_SIZE,
            offset: nextOffset,
          },
          signal
        );
        setEvents(res.events);
        setTotal(res.total);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load audit events.");
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [token, severity, outcome, appliedText, onUnauthorized]
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void fetchEvents(offset, ctrl.signal);
    return () => ctrl.abort();
  }, [fetchEvents, offset]);

  useEffect(() => {
    if (!selectedEvent) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelectedEvent(null);
        triggerRef.current?.focus();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEvent]);

  function handleFilterSubmit(e: FormEvent) {
    e.preventDefault();
    setOffset(0);
    setAppliedText({
      eventType,
      actorId,
      startTime,
      endTime,
    });
  }

  function handleReset() {
    setSeverity("");
    setOutcome("");
    setEventType("");
    setActorId("");
    setStartTime("");
    setEndTime("");
    setAppliedText({
      eventType: "",
      actorId: "",
      startTime: "",
      endTime: "",
    });
    setOffset(0);
  }

  const hasNext = offset + PAGE_SIZE < total;
  const hasPrev = offset > 0;

  return (
    <section aria-labelledby="explorer-heading">
      <div className="panel-header">
        <div>
          <h2 id="explorer-heading" className="panel-title">
            Audit Event Explorer
          </h2>
          <p className="panel-desc">
            Server-side filtered, paginated inspection of hash-chained SentinelAI security events.
          </p>
        </div>
      </div>

      <form className="card filter-bar" onSubmit={handleFilterSubmit}>
        <div className="field">
          <label htmlFor="flt-severity">Severity</label>
          <select
            id="flt-severity"
            className="select"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as AuditSeverity | "");
              setOffset(0);
            }}
          >
            <option value="">All</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="flt-outcome">Outcome</label>
          <select
            id="flt-outcome"
            className="select"
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value as AuditOutcome | "");
              setOffset(0);
            }}
          >
            <option value="">All</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="DENIED">DENIED</option>
            <option value="QUARANTINED">QUARANTINED</option>
            <option value="FLAGGED">FLAGGED</option>
            <option value="REDACTED">REDACTED</option>
            <option value="ALLOWED">ALLOWED</option>
            <option value="ERROR">ERROR</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="flt-type">Event Type</label>
          <input
            id="flt-type"
            className="input"
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            placeholder="e.g. tool_blocked"
            maxLength={128}
          />
        </div>

        <div className="field">
          <label htmlFor="flt-actor">Actor / Agent</label>
          <input
            id="flt-actor"
            className="input"
            value={actorId}
            onChange={(e) => setActorId(e.target.value)}
            placeholder="e.g. owner or agent-1"
            maxLength={128}
          />
        </div>

        <div className="field">
          <label htmlFor="flt-start">Start Time (ISO-8601)</label>
          <input
            id="flt-start"
            className="input"
            value={startTime}
            onChange={(e) => setStartTime(e.target.value)}
            placeholder="2026-12-28T00:00:00Z"
          />
        </div>

        <div className="field">
          <label htmlFor="flt-end">End Time (ISO-8601)</label>
          <input
            id="flt-end"
            className="input"
            value={endTime}
            onChange={(e) => setEndTime(e.target.value)}
            placeholder="2026-12-28T23:59:59Z"
          />
        </div>

        <div style={{ display: "flex", gap: 8 }}>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            Apply
          </button>
          <button type="button" className="btn" onClick={handleReset} disabled={loading}>
            Reset
          </button>
        </div>
      </form>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      <div aria-live="polite" className="panel-desc" style={{ marginBottom: 10 }}>
        {loading ? "Loading audit events..." : `Showing ${events.length} of ${total} matching event(s).`}
      </div>

      {loading && events.length === 0 ? (
        <div className="empty-state">Loading audit events...</div>
      ) : !loading && events.length === 0 ? (
        <div className="empty-state">No audit events match the selected filters.</div>
      ) : (
        <div className="table-wrap" tabIndex={0} aria-label="Audit events table">
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Event ID</th>
                <th>Timestamp (UTC)</th>
                <th>Severity</th>
                <th>Event Type</th>
                <th>Actor</th>
                <th>Outcome</th>
                <th>Correlation ID</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {events.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="mono">{ev.sequence_number}</td>
                  <td className="mono">{ev.event_id.slice(0, 8)}...</td>
                  <td className="mono">{ev.timestamp}</td>
                  <td>
                    <SeverityBadge severity={ev.severity} />
                  </td>
                  <td className="mono">{ev.event_type}</td>
                  <td className="mono">{ev.actor_id}</td>
                  <td>
                    <span className="badge">{ev.outcome}</span>
                  </td>
                  <td className="mono">{ev.correlation_id || "-"}</td>
                  <td>
                    <button
                      type="button"
                      className="btn"
                      onClick={(e) => {
                        triggerRef.current = e.currentTarget;
                        setSelectedEvent(ev);
                      }}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="pagination-bar">
        <span className="panel-desc">
          Page {Math.floor(offset / PAGE_SIZE) + 1} (offset {offset})
        </span>
        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className="btn"
            disabled={!hasPrev || loading}
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn"
            disabled={!hasNext || loading}
            onClick={() => setOffset(offset + PAGE_SIZE)}
          >
            Next
          </button>
        </div>
      </div>

      {selectedEvent && (
        <div className="modal-backdrop">
          <div
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="event-detail-title"
          >
            <div className="panel-header" style={{ marginBottom: 12 }}>
              <h3 id="event-detail-title" className="panel-title">
                Audit Event Detail
              </h3>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setSelectedEvent(null);
                  triggerRef.current?.focus();
                }}
              >
                Close
              </button>
            </div>
            <dl className="breakdown-list" style={{ marginBottom: 12 }}>
              <div className="breakdown-row">
                <dt>Event ID</dt>
                <dd className="mono">{selectedEvent.event_id}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Timestamp</dt>
                <dd className="mono">{selectedEvent.timestamp}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Event Type</dt>
                <dd className="mono">{selectedEvent.event_type}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Actor</dt>
                <dd className="mono">{selectedEvent.actor_id}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Target</dt>
                <dd className="mono">{selectedEvent.target || "-"}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Policy Decision ID</dt>
                <dd className="mono">{selectedEvent.policy_decision_id || "-"}</dd>
              </div>
              <div className="breakdown-row">
                <dt>Record Hash</dt>
                <dd className="mono">{selectedEvent.record_hash}</dd>
              </div>
            </dl>
            <h4 className="section-heading">Sanitized Metadata</h4>
            <pre className="code-block">
              <code>{JSON.stringify(selectedEvent.metadata, null, 2)}</code>
            </pre>
          </div>
        </div>
      )}
    </section>
  );
}
