import type { AuditSeverity } from "../api/monitoringClient";

export function SeverityBadge({ severity }: { severity: AuditSeverity }) {
  const cls =
    severity === "CRITICAL"
      ? "badge badge-critical"
      : severity === "HIGH"
        ? "badge badge-high"
        : severity === "MEDIUM"
          ? "badge badge-medium"
          : severity === "LOW"
            ? "badge badge-low"
            : "badge badge-info";

  return <span className={cls}>{severity}</span>;
}
