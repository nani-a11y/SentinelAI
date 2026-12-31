import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  monitoringClient,
  type AuditVerificationResult,
} from "../api/monitoringClient";

interface IntegrityPanelProps {
  token: string;
  onUnauthorized: () => void;
}

export function IntegrityPanel({ token, onUnauthorized }: IntegrityPanelProps) {
  const [result, setResult] = useState<AuditVerificationResult | null>(null);
  const [verifiedAt, setVerifiedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const runVerification = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const res = await monitoringClient.verifyIntegrity(token, signal);
        setResult(res);
        setVerifiedAt(new Date().toISOString());
      } catch (err) {
        if ((err as Error).name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to verify audit integrity.");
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
    void runVerification(ctrl.signal);
    return () => ctrl.abort();
  }, [runVerification]);

  return (
    <section aria-labelledby="integrity-heading">
      <div className="panel-header">
        <div>
          <h2 id="integrity-heading" className="panel-title">
            Audit Chain Integrity Verification
          </h2>
          <p className="panel-desc">
            Verify SHA-256 hash chaining and monotonic sequence continuity across stored audit logs.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => void runVerification()}
          disabled={loading}
        >
          {loading ? "Verifying..." : "Re-verify Integrity"}
        </button>
      </div>

      {error && (
        <div className="banner banner-error" role="alert">
          {error}
        </div>
      )}

      {loading && !result && (
        <div className="empty-state">Verifying audit chain integrity...</div>
      )}

      {result && (
        <div className="card" style={{ marginBottom: 16 }}>
          <dl className="breakdown-list">
            <div className="breakdown-row">
              <dt>Verification Status</dt>
              <dd>
                <span className={result.valid ? "badge badge-ok" : "badge badge-critical"}>
                  {result.valid ? "VALID" : "TAMPERING_DETECTED"}
                </span>
              </dd>
            </div>
            <div className="breakdown-row">
              <dt>Verified Record Count</dt>
              <dd className="mono">{result.checked_records}</dd>
            </div>
            <div className="breakdown-row">
              <dt>Broken Sequence</dt>
              <dd className="mono">{result.broken_sequence ?? "None"}</dd>
            </div>
            <div className="breakdown-row">
              <dt>Verification Detail</dt>
              <dd>{result.reason}</dd>
            </div>
            <div className="breakdown-row">
              <dt>Last Verified (UTC)</dt>
              <dd className="mono">{verifiedAt ?? "-"}</dd>
            </div>
          </dl>
        </div>
      )}

      <div className="banner">
        <strong>Tamper-Evidence Scope &amp; Limitations:</strong> Local SHA-256 hash chaining
        provides tamper-evidence against post-hoc edits, deletions, or reordering of stored audit
        records on disk. It does not guarantee cryptographic immutability against an attacker who
        gains direct filesystem write access and rewrites the entire local chain. External WORM/KMS
        log signing is deferred.
      </div>
    </section>
  );
}
