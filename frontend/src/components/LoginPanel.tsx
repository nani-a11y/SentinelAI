import { useState, type FormEvent } from "react";
import { ApiError, monitoringClient } from "../api/monitoringClient";

interface LoginPanelProps {
  onAuthenticated: (token: string) => void;
  sessionMessage?: string | null;
  onBack?: () => void;
}

export function LoginPanel({ onAuthenticated, sessionMessage, onBack }: LoginPanelProps) {
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!password.trim() || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const res = await monitoringClient.loginOwner(password);
      setPassword("");
      onAuthenticated(res.access_token);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach SentinelAI authentication service.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-shell">
      <div className="card">
        <div className="brand-group" style={{ marginBottom: 16 }}>
          <div className="brand-mark" aria-hidden="true">
            S
          </div>
          <div>
            <h1 className="brand-title">SentinelAI Security Console</h1>
            <p className="brand-subtitle">Owner-authenticated monitoring &amp; audit</p>
          </div>
        </div>

        {sessionMessage && (
          <div className="banner banner-warn" role="status">
            {sessionMessage}
          </div>
        )}

        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="field" style={{ marginBottom: 14 }}>
            <label htmlFor="owner-password">Owner Password</label>
            <input
              id="owner-password"
              type="password"
              className="input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
              disabled={submitting}
            />
          </div>
          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%" }}
            disabled={submitting || !password.trim()}
          >
            {submitting ? "Verifying..." : "Sign In"}
          </button>
        </form>

        <p className="panel-desc" style={{ marginTop: 14 }}>
          Session credentials are kept strictly in browser memory and are never written to
          localStorage.
        </p>

        {onBack && (
          <button
            type="button"
            className="btn"
            style={{ width: "100%", marginTop: 10 }}
            onClick={onBack}
          >
            Back to overview
          </button>
        )}
      </div>
    </div>
  );
}
