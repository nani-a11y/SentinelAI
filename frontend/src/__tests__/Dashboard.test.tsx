import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { SecurityAlert } from "../api/monitoringClient";

const SAMPLE_EVENT = {
  schema_version: "1.0",
  event_id: "evt-1111-2222-3333",
  sequence_number: 1,
  timestamp: "2026-12-28T10:00:00+00:00",
  event_type: "prompt_injection_blocked",
  severity: "CRITICAL",
  outcome: "BLOCKED",
  actor_id: "<script>alert(1)</script>",
  correlation_id: "corr-99",
  target: "calculator",
  policy_decision_id: "INV-THREAT-BLOCK",
  threat_category: "prompt_injection",
  metadata: {
    xss_probe: '<img src="x" onerror="alert(1)" />',
  },
  prev_hash: "GENESIS",
  record_hash: "abc123hash",
};

const SAMPLE_ALERT: SecurityAlert = {
  alert_id: "alt-1",
  rule_id: "MON-THREAT-001",
  title: "High-Severity Security Threat Detected",
  severity: "CRITICAL",
  description: "Security event resulted in BLOCKED.",
  actor_id: "agent-bad",
  status: "OPEN",
  related_event_ids: ["evt-1111-2222-3333"],
  first_observed_at: "2026-12-28T10:00:00+00:00",
  last_observed_at: "2026-12-28T10:00:00+00:00",
  occurrence_count: 2,
  acknowledged_by: null,
  acknowledged_at: null,
  resolved_by: null,
  resolved_at: null,
  resolution_note: null,
};

describe("SentinelAI Web Security Dashboard", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  function installFetchMock(overrides?: { degraded?: boolean; integrityValid?: boolean }) {
    let alertState = { ...SAMPLE_ALERT };
    const degraded = overrides?.degraded ?? false;
    const integrityValid = overrides?.integrityValid ?? true;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/v1/auth/owner/login")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({
            access_token: "signed-owner-session-token",
            session_id: "sess-dashboard-1",
            expires_at: "2026-12-30T14:30:00+00:00",
            scoped_permissions: ["monitoring:read"],
          }),
        };
      }
      if (url.endsWith("/v1/auth/owner/logout")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({ status: "logged_out", session_id: "sess-dashboard-1" }),
        };
      }
      if (url.endsWith("/v1/monitoring/summary")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({
            total_events: 1,
            events_by_severity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
            events_by_outcome: {
              ALLOWED: 0,
              BLOCKED: 1,
              DENIED: 0,
              REDACTED: 0,
              FLAGGED: 0,
              QUARANTINED: 0,
              ERROR: 0,
            },
            open_alerts: alertState.status === "OPEN" ? 1 : 0,
            acknowledged_alerts: alertState.status === "ACKNOWLEDGED" ? 1 : 0,
            resolved_alerts: alertState.status === "RESOLVED" ? 1 : 0,
            integrity_valid: integrityValid,
            storage_mode: "jsonl_file",
            storage_degraded: degraded,
          }),
        };
      }
      if (url.includes("/v1/monitoring/events")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({
            total: 1,
            limit: 20,
            offset: 0,
            events: [SAMPLE_EVENT],
          }),
        };
      }
      if (url.includes("/v1/monitoring/alerts/alt-1/acknowledge") && init?.method === "POST") {
        alertState = { ...alertState, status: "ACKNOWLEDGED", acknowledged_by: "owner" };
        return { ok: true, status: 200, headers: new Headers(), json: async () => alertState };
      }
      if (url.includes("/v1/monitoring/alerts/alt-1/resolve") && init?.method === "POST") {
        const parsed = JSON.parse(String(init.body || "{}")) as { resolution_note?: string };
        alertState = {
          ...alertState,
          status: "RESOLVED",
          resolved_by: "owner",
          resolution_note: parsed.resolution_note ?? "Resolved",
        };
        return { ok: true, status: 200, headers: new Headers(), json: async () => alertState };
      }
      if (url.includes("/v1/monitoring/alerts")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({ count: 1, alerts: [alertState] }),
        };
      }
      if (url.endsWith("/v1/monitoring/integrity")) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: async () => ({
            valid: integrityValid,
            checked_records: 1,
            broken_sequence: integrityValid ? null : 1,
            reason: integrityValid
              ? "All audit records passed hash-chain verification."
              : "Record hash mismatch (tampering detected).",
          }),
        };
      }
      return { ok: false, status: 404, headers: new Headers(), json: async () => ({}) };
    });

    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  async function signIn() {
    render(<App />);
    const openSignIn = screen.queryByRole("button", { name: "Sign in" });
    if (openSignIn) {
      fireEvent.click(openSignIn);
    }
    const pwdInput = screen.getByLabelText("Owner Password");
    fireEvent.change(pwdInput, { target: { value: "OwnerSecret#2026" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));
    await waitFor(() => {
      expect(screen.getByText("Security Monitoring Overview")).toBeInTheDocument();
    });
  }

  it("keeps bearer token strictly in memory and never writes to localStorage", async () => {
    installFetchMock();
    await signIn();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("displays degraded storage alert banner and real KPIs on overview", async () => {
    installFetchMock({ degraded: true });
    await signIn();
    await waitFor(() => {
      expect(
        screen.getByText(/Audit storage is operating in degraded in-memory mode/i)
      ).toBeInTheDocument();
    });
    expect(screen.getByText("Total Audit Events")).toBeInTheDocument();
  });

  it("escapes untrusted XSS payloads in Audit Explorer table and detail modal", async () => {
    installFetchMock();
    const { container } = render(<App />);
    const openSignIn = screen.queryByRole("button", { name: "Sign in" });
    if (openSignIn) {
      fireEvent.click(openSignIn);
    }
    fireEvent.change(screen.getByLabelText("Owner Password"), {
      target: { value: "OwnerSecret#2026" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));
    await waitFor(() => {
      expect(screen.getByText("Security Monitoring Overview")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: "Audit Explorer" }));
    await waitFor(() => {
      expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument();
    });

    // Ensure no <script> or <img> DOM injection occurred
    expect(container.querySelectorAll("script").length).toBe(0);
    expect(container.querySelectorAll("img").length).toBe(0);

    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/<img src=\\"x\\" onerror=\\"alert\(1\)\\" \/>/)).toBeInTheDocument();
    expect(container.querySelectorAll("img").length).toBe(0);
  });

  it("requires confirmation before acknowledging and resolving alerts", async () => {
    installFetchMock();
    await signIn();
    fireEvent.click(screen.getByRole("tab", { name: "Alert Management" }));

    await waitFor(() => {
      expect(screen.getByText("MON-THREAT-001")).toBeInTheDocument();
    });

    // Acknowledge with confirmation modal
    fireEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    const ackDialog = screen.getByRole("alertdialog");
    fireEvent.click(within(ackDialog).getByRole("button", { name: "Confirm Acknowledge" }));

    await waitFor(() => {
      expect(screen.getByText("ACKNOWLEDGED")).toBeInTheDocument();
    });

    // Resolve with resolution_note
    fireEvent.click(screen.getByRole("button", { name: "Resolve" }));
    const resDialog = screen.getByRole("alertdialog");
    fireEvent.change(within(resDialog).getByLabelText(/Resolution Note/i), {
      target: { value: "Verified blocked by gateway" },
    });
    fireEvent.click(within(resDialog).getByRole("button", { name: "Confirm Resolve" }));

    await waitFor(() => {
      expect(screen.getByText("RESOLVED")).toBeInTheDocument();
    });
  });

  it("renders audit integrity verification status and tamper-evidence notice", async () => {
    installFetchMock({ integrityValid: false });
    await signIn();
    fireEvent.click(screen.getByRole("tab", { name: "Audit Integrity" }));

    await waitFor(() => {
      expect(screen.getByText("TAMPERING_DETECTED")).toBeInTheDocument();
    });
    expect(
      screen.getByText(/does not guarantee cryptographic immutability/i)
    ).toBeInTheDocument();
  });

  it("displays modal errors inside alertdialog and calls server logout on sign out", async () => {
    const fetchMock = installFetchMock();
    await signIn();

    fireEvent.click(screen.getByRole("tab", { name: "Alert Management" }));
    await waitFor(() => {
      expect(screen.getByText("MON-THREAT-001")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    const ackDialog = screen.getByRole("alertdialog");
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 500,
      headers: new Headers(),
      json: async () => ({
        error: { code: "INTERNAL_ERROR", message: "Alert store unavailable", details: null },
      }),
    } as Response);
    fireEvent.click(within(ackDialog).getByRole("button", { name: "Confirm Acknowledge" }));

    await waitFor(() => {
      expect(within(ackDialog).getByRole("alert")).toHaveTextContent("Alert store unavailable");
    });

    fireEvent.click(within(ackDialog).getByRole("button", { name: "Cancel" }));
    fireEvent.click(screen.getByRole("button", { name: "Sign Out" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/v1/auth/owner/logout",
        expect.objectContaining({ method: "POST" })
      );
    });
  });

  it("submits AuditExplorer filters once without duplicate requests", async () => {
    const fetchMock = installFetchMock();
    await signIn();

    fireEvent.click(screen.getByRole("tab", { name: "Audit Explorer" }));
    await waitFor(() => {
      expect(screen.getByText("Audit Event Explorer")).toBeInTheDocument();
    });

    const beforeCalls = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes("/v1/monitoring/events")
    ).length;

    fireEvent.change(screen.getByLabelText("Actor / Agent"), {
      target: { value: "agent-bad" },
    });
    // Typing alone must not fire a request
    const afterTypingCalls = fetchMock.mock.calls.filter(([u]) =>
      String(u).includes("/v1/monitoring/events")
    ).length;
    expect(afterTypingCalls).toBe(beforeCalls);

    fireEvent.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => {
      const afterApplyCalls = fetchMock.mock.calls.filter(([u]) =>
        String(u).includes("/v1/monitoring/events")
      ).length;
      expect(afterApplyCalls).toBe(beforeCalls + 1);
    });
  });
});
