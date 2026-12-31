import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  monitoringClient,
  type AuditEvent,
  type AuditOutcome,
  type AuditSeverity,
  type MonitoringSummary,
} from "../api/monitoringClient";
import { SeverityBadge } from "./SeverityBadge";

interface OverviewPanelProps {
  token: string;
  onUnauthorized: () => void;
}

const SEVERITIES: AuditSeverity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const OUTCOMES: AuditOutcome[] = [
  "BLOCKED",
  "DENIED",
  "QUARANTINED",
  "FLAGGED",
  "REDACTED",
  "ALLOWED",
  "ERROR",
];

export function OverviewPanel({ token, onUnauthorized }: OverviewPanelProps) {
  const [summary, setSummary] = useState<MonitoringSummary | null>(null);
  const [recentEvents, setRecentEvents] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [sumRes, evRes] = await Promise.allSettled([
          monitoringClient.getSummary(token, signal),
          monitoringClient.getEvents(token, { limit: 8, offset: 0 }, signal),
        ]);
        const errors: string[] = [];
        let unauthorized = false;
        if (sumRes.status === "fulfilled") {
          setSummary(sumRes.value);
        } else {
          const reason = sumRes.reason as Error;
          if (reason.name === "AbortError") return;
          if (reason instanceof ApiError && reason.status === 401) {
            unauthorized = true;
          } else {
            errors.push(reason instanceof Error ? reason.message : "Failed to load monitoring summary.");
          }
        }
        if (evRes.status === "fulfilled") {
          setRecentEvents(evRes.value.events);
        } else {
          const reason = evRes.reason as Error;
          if (reason.name === "AbortError") return;
          if (reason instanceof ApiError && reason.status === 401) {
            unauthorized = true;
          } else {
            errors.push(reason instanceof Error ? reason.message : "Failed to load recent events.");
          }
        }
        if (unauthorized) {
          onUnauthorized();
          return;
        }
        if (errors.length > 0) {
          setError(errors.join(" "));
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [token, onUnauthorized]
  );

  useEffect(() => {
    const ctrl = new AbortController();
    void loadData(ctrl.signal);
    return () => ctrl.abort();
  }, [loadData]);

  return (
    <section aria-labelledby="overview-heading">
      <div className="panel-header">
        <div>
          <h2 id="overview-heading" className="panel-title">
            Security Monitoring Overview
          </h2>
          <p className="panel-desc">
            Live audit telemetry, alert counts, and storage integrity status from SentinelAI.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadData()} disabled={loading}>
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      {summary?.storage_degraded && (
        <div className="banner banner-warn" role="alert">
          Audit storage is operating in degraded in-memory mode due to a disk I/O error. Gateway
          security enforcement remains active.
        </div>
      )}

      {loading && !summary ? (
        <div className="empty-state">Loading monitoring summary...</div>
      ) : summary ? (
        <>
          <div className="kpi-grid">
            <div className="card">
              <div className="kpi-label">Total Audit Events</div>
              <div className="kpi-value">{summary.total_events}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Open Alerts</div>
              <div className="kpi-value">{summary.open_alerts}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Acknowledged Alerts</div>
              <div className="kpi-value">{summary.acknowledged_alerts}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Resolved Alerts</div>
              <div className="kpi-value">{summary.resolved_alerts}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Audit Chain Integrity</div>
              <div style={{ marginTop: 4 }}>
                <span className={summary.integrity_valid ? "badge badge-ok" : "badge badge-critical"}>
                  {summary.integrity_valid ? "VERIFIED" : "INTEGRITY_FAILED"}
                </span>
              </div>
              <div className="panel-desc" style={{ marginTop: 6 }}>
                Storage: <span className="mono">{summary.storage_mode}</span>
              </div>
            </div>
          </div>

          <div className="split-grid">
            <div className="card">
              <h3 className="section-heading">
                Severity Breakdown{summary.total_events > 100 ? " (latest 100 events)" : ""}
              </h3>
              <ul className="breakdown-list">
                {SEVERITIES.map((sev) => (
                  <li key={sev} className="breakdown-row">
                    <SeverityBadge severity={sev} />
                    <span className="mono">{summary.events_by_severity[sev] ?? 0}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="card">
              <h3 className="section-heading">
                Outcome Breakdown{summary.total_events > 100 ? " (latest 100 events)" : ""}
              </h3>
              <ul className="breakdown-list">
                {OUTCOMES.map((out) => (
                  <li key={out} className="breakdown-row">
                    <span className="badge">{out}</span>
                    <span className="mono">{summary.events_by_outcome[out] ?? 0}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="card">
            <h3 className="section-heading">Recent Security Activity</h3>
            {recentEvents.length === 0 ? (
              <div className="empty-state">No audit events recorded yet.</div>
            ) : (
              <div className="table-wrap" tabIndex={0} aria-label="Recent security events">
                <table>
                  <thead>
                    <tr>
                      <th>Timestamp (UTC)</th>
                      <th>Severity</th>
                      <th>Event Type</th>
                      <th>Actor</th>
                      <th>Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentEvents.map((ev) => (
                      <tr key={ev.event_id}>
                        <td className="mono">{ev.timestamp}</td>
                        <td>
                          <SeverityBadge severity={ev.severity} />
                        </td>
                        <td className="mono">{ev.event_type}</td>
                        <td className="mono">{ev.actor_id}</td>
                        <td>
                          <span className="badge">{ev.outcome}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : null}
    </section>
  );
}
