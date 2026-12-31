export type AuditSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type AuditOutcome =
  | "ALLOWED"
  | "BLOCKED"
  | "DENIED"
  | "REDACTED"
  | "FLAGGED"
  | "QUARANTINED"
  | "ERROR";

export type AlertStatus = "OPEN" | "ACKNOWLEDGED" | "RESOLVED";

export interface AuditEvent {
  schema_version: string;
  event_id: string;
  sequence_number: number;
  timestamp: string;
  event_type: string;
  severity: AuditSeverity;
  outcome: AuditOutcome;
  actor_id: string;
  correlation_id: string;
  target: string;
  policy_decision_id: string;
  threat_category: string;
  metadata: Record<string, unknown>;
  prev_hash: string;
  record_hash: string;
}

export interface EventsPageResponse {
  total: number;
  limit: number;
  offset: number;
  events: AuditEvent[];
}

export interface EventFilterParams {
  severity?: AuditSeverity | "";
  outcome?: AuditOutcome | "";
  event_type?: string;
  actor_id?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
  offset?: number;
}

export interface SecurityAlert {
  alert_id: string;
  rule_id: string;
  title: string;
  severity: AuditSeverity;
  description: string;
  actor_id: string;
  status: AlertStatus;
  related_event_ids: string[];
  first_observed_at: string;
  last_observed_at: string;
  occurrence_count: number;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_by: string | null;
  resolved_at: string | null;
  resolution_note: string | null;
}

export interface AlertsResponse {
  count: number;
  alerts: SecurityAlert[];
}

export interface AuditVerificationResult {
  valid: boolean;
  checked_records: number;
  broken_sequence: number | null;
  reason: string;
}

export interface MonitoringSummary {
  total_events: number;
  events_by_severity: Record<AuditSeverity, number>;
  events_by_outcome: Record<AuditOutcome, number>;
  open_alerts: number;
  acknowledged_alerts: number;
  resolved_alerts: number;
  integrity_valid: boolean;
  storage_mode: string;
  storage_degraded: boolean;
}

export interface OwnerLoginResponse {
  access_token: string;
  session_id: string;
  expires_at: string;
  scoped_permissions: string[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly retryAfter?: string;

  constructor(status: number, message: string, retryAfter?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

async function parseErrorMessage(resp: Response): Promise<string> {
  if (resp.status === 401) {
    return "Authentication required. Please sign in as the SentinelAI owner.";
  }
  if (resp.status === 403) {
    return "Access denied. Owner privileges are required for this operation.";
  }
  if (resp.status === 429) {
    const retryAfter = resp.headers.get("Retry-After");
    return retryAfter
      ? `Too many authentication attempts. Please wait ${retryAfter}s before trying again.`
      : "Too many authentication attempts. Please wait before trying again.";
  }
  try {
    const body = (await resp.json()) as {
      error?: {
        code?: string;
        message?: string;
        details?: Array<{ msg?: string }> | Record<string, unknown> | null;
      };
      detail?: string | Array<{ msg?: string }>;
    };
    if (body.error) {
      if (Array.isArray(body.error.details) && body.error.details.length > 0) {
        return body.error.details.map((item) => item.msg || "Validation error").join("; ");
      }
      if (typeof body.error.message === "string" && body.error.message.trim()) {
        return body.error.message;
      }
    }
    if (typeof body.detail === "string" && body.detail.trim()) {
      return body.detail;
    }
    if (Array.isArray(body.detail) && body.detail.length > 0) {
      return body.detail.map((item) => item.msg || "Validation error").join("; ");
    }
  } catch {
    // Ignore non-JSON error bodies
  }
  return `Request failed with status ${resp.status}.`;
}

async function requestJson<T>(
  url: string,
  options: {
    method?: "GET" | "POST";
    token?: string;
    body?: unknown;
    signal?: AbortSignal;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const resp = await fetch(url, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  if (!resp.ok) {
    const message = await parseErrorMessage(resp);
    throw new ApiError(resp.status, message, resp.headers.get("Retry-After") ?? undefined);
  }
  return (await resp.json()) as T;
}

export const monitoringClient = {
  loginOwner(password: string, signal?: AbortSignal): Promise<OwnerLoginResponse> {
    return requestJson<OwnerLoginResponse>("/v1/auth/owner/login", {
      method: "POST",
      body: { password },
      signal,
    });
  },

  logoutOwner(token: string, signal?: AbortSignal): Promise<{ status: string; session_id: string }> {
    return requestJson<{ status: string; session_id: string }>("/v1/auth/owner/logout", {
      method: "POST",
      token,
      signal,
    });
  },

  getSummary(token: string, signal?: AbortSignal): Promise<MonitoringSummary> {
    return requestJson<MonitoringSummary>("/v1/monitoring/summary", { token, signal });
  },

  getEvents(
    token: string,
    params: EventFilterParams = {},
    signal?: AbortSignal
  ): Promise<EventsPageResponse> {
    const qs = new URLSearchParams();
    if (params.severity) qs.set("severity", params.severity);
    if (params.outcome) qs.set("outcome", params.outcome);
    if (params.event_type?.trim()) qs.set("event_type", params.event_type.trim());
    if (params.actor_id?.trim()) qs.set("actor_id", params.actor_id.trim());
    if (params.start_time?.trim()) qs.set("start_time", params.start_time.trim());
    if (params.end_time?.trim()) qs.set("end_time", params.end_time.trim());
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    const queryStr = qs.toString();
    return requestJson<EventsPageResponse>(
      `/v1/monitoring/events${queryStr ? `?${queryStr}` : ""}`,
      { token, signal }
    );
  },

  getEventById(token: string, eventId: string, signal?: AbortSignal): Promise<AuditEvent> {
    return requestJson<AuditEvent>(
      `/v1/monitoring/events/${encodeURIComponent(eventId)}`,
      { token, signal }
    );
  },

  getAlerts(
    token: string,
    params: { status?: AlertStatus | ""; severity?: AuditSeverity | ""; limit?: number } = {},
    signal?: AbortSignal
  ): Promise<AlertsResponse> {
    const qs = new URLSearchParams();
    if (params.status) qs.set("status", params.status);
    if (params.severity) qs.set("severity", params.severity);
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    const queryStr = qs.toString();
    return requestJson<AlertsResponse>(
      `/v1/monitoring/alerts${queryStr ? `?${queryStr}` : ""}`,
      { token, signal }
    );
  },

  acknowledgeAlert(token: string, alertId: string): Promise<SecurityAlert> {
    return requestJson<SecurityAlert>(
      `/v1/monitoring/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      { method: "POST", token }
    );
  },

  resolveAlert(
    token: string,
    alertId: string,
    resolutionNote: string
  ): Promise<SecurityAlert> {
    return requestJson<SecurityAlert>(
      `/v1/monitoring/alerts/${encodeURIComponent(alertId)}/resolve`,
      {
        method: "POST",
        token,
        body: { resolution_note: resolutionNote.slice(0, 256) },
      }
    );
  },

  verifyIntegrity(token: string, signal?: AbortSignal): Promise<AuditVerificationResult> {
    return requestJson<AuditVerificationResult>("/v1/monitoring/integrity", {
      token,
      signal,
    });
  },
};
