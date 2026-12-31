import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, monitoringClient } from "../api/monitoringClient";

describe("monitoringClient", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends bearer token and filter query params to /v1/monitoring/events", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ total: 0, limit: 20, offset: 0, events: [] }),
    });
    vi.stubGlobal("fetch", fetchMock);

    const res = await monitoringClient.getEvents("owner-tok-123", {
      severity: "CRITICAL",
      outcome: "BLOCKED",
      actor_id: "agent-1",
      limit: 20,
      offset: 0,
    });

    expect(res.total).toBe(0);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/v1/monitoring/events?");
    expect(url).toContain("severity=CRITICAL");
    expect(url).toContain("outcome=BLOCKED");
    expect(url).toContain("actor_id=agent-1");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer owner-tok-123");
  });

  it("normalizes 401, 403, and 429 API errors without leaking internals", async () => {
    for (const [status, expectedSub] of [
      [401, "Authentication required"],
      [403, "Access denied"],
      [429, "Too many authentication attempts"],
    ] as const) {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue({
          ok: false,
          status,
          headers: new Headers(),
          json: async () => ({ detail: "internal" }),
        })
      );
      await expect(monitoringClient.getSummary("tok")).rejects.toMatchObject({
        name: "ApiError",
        status,
        message: expect.stringContaining(expectedSub),
      });
    }
  });

  it("surfaces 422 validation errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 422,
        headers: new Headers(),
        json: async () => ({
          error: {
            code: "VALIDATION_ERROR",
            message: "Request validation failed",
            details: [{ msg: "Invalid ISO-8601 timestamp for 'start_time'." }],
          },
        }),
      })
    );
    try {
      await monitoringClient.getEvents("tok", { start_time: "bad" });
      throw new Error("Expected ApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).status).toBe(422);
      expect((err as ApiError).message).toContain("Invalid ISO-8601");
    }
  });

  it("parses backend error.message envelope, 429 Retry-After, and login/logout schemas", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        headers: new Headers(),
        json: async () => ({
          error: { code: "HTTP_ERROR", message: "Alert is already resolved.", details: null },
        }),
      })
    );
    await expect(monitoringClient.acknowledgeAlert("tok", "alt-1")).rejects.toMatchObject({
      status: 400,
      message: "Alert is already resolved.",
    });

    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 429,
        headers: new Headers({ "Retry-After": "45" }),
        json: async () => ({ error: { code: "HTTP_ERROR", message: "Rate limited" } }),
      })
    );
    await expect(monitoringClient.loginOwner("bad")).rejects.toMatchObject({
      status: 429,
      retryAfter: "45",
      message: expect.stringContaining("45s"),
    });

    const authMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        access_token: "tok-xyz",
        session_id: "sess-1",
        expires_at: "2026-12-30T14:30:00+00:00",
        scoped_permissions: ["monitoring:read"],
      }),
    });
    vi.stubGlobal("fetch", authMock);
    const loginRes = await monitoringClient.loginOwner("pw");
    expect(loginRes.session_id).toBe("sess-1");
    expect(loginRes.scoped_permissions).toEqual(["monitoring:read"]);

    await monitoringClient.logoutOwner("tok-xyz");
    expect(authMock).toHaveBeenLastCalledWith(
      "/v1/auth/owner/logout",
      expect.objectContaining({ method: "POST" })
    );
  });
});
