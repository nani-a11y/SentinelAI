import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  monitoringClient,
  type AlertStatus,
  type AuditSeverity,
  type SecurityAlert,
} from "../api/monitoringClient";
import { SeverityBadge } from "./SeverityBadge";

interface AlertsPanelProps {
  token: string;
  onUnauthorized: () => void;
}

interface PendingAction {
  kind: "acknowledge" | "resolve";
  alert: SecurityAlert;
}

export function AlertsPanel({ token, onUnauthorized }: AlertsPanelProps) {
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "">("");
  const [severityFilter, setSeverityFilter] = useState<AuditSeverity | "">("");
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<PendingAction | null>(null);
  const [resolutionNote, setResolutionNote] = useState("");
  const [mutating, setMutating] = useState(false);

  const loadAlerts = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await monitoringClient.getAlerts(
          token,
          { status: statusFilter, severity: severityFilter, limit: 50 },
          signal
        );
        setAlerts(res.alerts);
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load security alerts.");
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [token, statusFilter, severityFilter, onUnauthorized]
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadAlerts(ctrl.signal);
    return () => ctrl.abort();
  }, [loadAlerts]);

  useEffect(() => {
    if (!pendingAction) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !mutating) {
        setModalError(null);
        setPendingAction(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [pendingAction, mutating]);

  async function confirmAction() {
    if (!pendingAction || mutating) return;
    setMutating(true);
    setModalError(null);
    setFeedback(null);
    try {
      if (pendingAction.kind === "acknowledge") {
        await monitoringClient.acknowledgeAlert(token, pendingAction.alert.alert_id);
        setFeedback(`Alert ${pendingAction.alert.rule_id} acknowledged.`);
      } else {
        await monitoringClient.resolveAlert(
          token,
          pendingAction.alert.alert_id,
          resolutionNote.trim() || "Resolved by security administrator."
        );
        setFeedback(`Alert ${pendingAction.alert.rule_id} resolved.`);
      }
      setPendingAction(null);
      setResolutionNote("");
      await loadAlerts();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setModalError(err instanceof Error ? err.message : "Failed to update alert.");
    } finally {
      setMutating(false);
    }
  }

  return (
    <section aria-labelledby="alerts-heading">
      <div className="panel-header">
        <div>
          <h2 id="alerts-heading" className="panel-title">
            Security Alert Management
          </h2>
          <p className="panel-desc">
            Investigate, acknowledge, and resolve aggregated deterministic security alerts.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadAlerts()} disabled={loading}>
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      <div className="card filter-bar">
        <div className="field">
          <label htmlFor="alert-status-flt">Status</label>
          <select
            id="alert-status-flt"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as AlertStatus | "")}
          >
            <option value="">All</option>
            <option value="OPEN">OPEN</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
        </div>

        <div className="field">
          <label htmlFor="alert-sev-flt">Severity</label>
          <select
            id="alert-sev-flt"
            className="select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as AuditSeverity | "")}
          >
            <option value="">All</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFO">INFO</option>
          </select>
        </div>

        <div>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setStatusFilter("");
              setSeverityFilter("");
            }}
          >
            Reset
          </button>
        </div>
      </div>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      {feedback && (
        <div className="banner" role="status" aria-live="polite">
          {feedback}
        </div>
      )}

      {loading && alerts.length === 0 ? (
        <div className="empty-state">Loading security alerts...</div>
      ) : alerts.length === 0 ? (
        <div className="empty-state">No security alerts match the current filters.</div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {alerts.map((al) => (
            <article key={al.alert_id} className="card">
              <div className="panel-header" style={{ marginBottom: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <SeverityBadge severity={al.severity} />
                  <span className="badge">{al.status}</span>
                  <span className="mono">{al.rule_id}</span>
                  <strong>{al.title}</strong>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button
                    type="button"
                    className="btn"
                    disabled={al.status !== "OPEN" || mutating}
                    onClick={() => {
                      setModalError(null);
                      setPendingAction({ kind: "acknowledge", alert: al });
                    }}
                  >
                    Acknowledge
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={al.status === "RESOLVED" || mutating}
                    onClick={() => {
                      setModalError(null);
                      setResolutionNote("");
                      setPendingAction({ kind: "resolve", alert: al });
                    }}
                  >
                    Resolve
                  </button>
                </div>
              </div>

              <p style={{ margin: "0 0 10px" }}>{al.description}</p>

              <div className="panel-desc mono">
                Actor: {al.actor_id} | Occurrences: {al.occurrence_count} | First:{" "}
                {al.first_observed_at} | Last: {al.last_observed_at}
              </div>

              {al.related_event_ids.length > 0 && (
                <div className="panel-desc mono" style={{ marginTop: 6 }}>
                  Related events: {al.related_event_ids.slice(0, 5).join(", ")}
                </div>
              )}

              {al.status === "RESOLVED" && (
                <div className="panel-desc" style={{ marginTop: 8 }}>
                  Resolved by <span className="mono">{al.resolved_by ?? "-"}</span> at{" "}
                  <span className="mono">{al.resolved_at ?? "-"}</span> — Note:{" "}
                  {al.resolution_note ?? "-"}
                </div>
              )}
            </article>
          ))}
        </div>
      )}

      {pendingAction && (
        <div className="modal-backdrop">
          <div
            className="modal-card"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="confirm-alert-title"
            aria-describedby="confirm-alert-desc"
          >
            <h3 id="confirm-alert-title" className="panel-title" style={{ marginBottom: 8 }}>
              Confirm Alert{" "}
              {pendingAction.kind === "acknowledge" ? "Acknowledgement" : "Resolution"}
            </h3>
            <p id="confirm-alert-desc" className="panel-desc" style={{ marginBottom: 14 }}>
              Rule <span className="mono">{pendingAction.alert.rule_id}</span> (actor:{" "}
              <span className="mono">{pendingAction.alert.actor_id}</span>) will be marked as{" "}
              {pendingAction.kind === "acknowledge" ? "ACKNOWLEDGED" : "RESOLVED"}.
            </p>

            {modalError && (
              <div className="banner banner-error" role="alert" style={{ marginBottom: 14 }}>
                {modalError}
              </div>
            )}

            {pendingAction.kind === "resolve" && (
              <div className="field" style={{ marginBottom: 14 }}>
                <label htmlFor="resolution-note">Resolution Note (max 256 chars)</label>
                <input
                  id="resolution-note"
                  className="input"
                  value={resolutionNote}
                  onChange={(e) => setResolutionNote(e.target.value)}
                  maxLength={256}
                  placeholder="Describe remediation or verification"
                  disabled={mutating}
                />
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button
                type="button"
                className="btn"
                disabled={mutating}
                onClick={() => {
                  setModalError(null);
                  setPendingAction(null);
                }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={mutating}
                onClick={() => void confirmAction()}
              >
                {mutating
                  ? "Saving..."
                  : pendingAction.kind === "acknowledge"
                    ? "Confirm Acknowledge"
                    : "Confirm Resolve"}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
