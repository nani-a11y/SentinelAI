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
        json: async () => ({ detail: "Invalid ISO-8601 timestamp for 'start_time'." }),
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
});
