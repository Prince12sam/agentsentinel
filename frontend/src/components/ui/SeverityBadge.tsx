import type { AlertStatus, Severity } from "@/types/api";

const SEVERITY: Record<Severity, { text: string; bg: string; dot: string }> = {
  critical: { text: "text-severity-critical", bg: "bg-severity-critical-soft", dot: "bg-severity-critical" },
  high: { text: "text-severity-high", bg: "bg-severity-high-soft", dot: "bg-severity-high" },
  medium: { text: "text-severity-medium", bg: "bg-severity-medium-soft", dot: "bg-severity-medium" },
  low: { text: "text-severity-low", bg: "bg-severity-low-soft", dot: "bg-severity-low" },
  info: { text: "text-severity-info", bg: "bg-severity-info-soft", dot: "bg-severity-info" },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-badge px-2 py-0.5 text-label capitalize ${s.bg} ${s.text}`}>
      <span className={`h-1.5 w-1.5 rounded-pill ${s.dot}`} aria-hidden />
      {severity}
    </span>
  );
}

const STATUS: Record<AlertStatus, string> = {
  open: "border-accent-teal text-accent-teal",
  investigating: "border-severity-medium text-severity-medium",
  contained: "border-severity-info text-severity-info",
  resolved: "border-accent-green text-accent-green",
};

export function StatusPill({ status }: { status: AlertStatus }) {
  return (
    <span className={`inline-flex rounded-pill border px-2 py-px text-caption capitalize ${STATUS[status]}`}>
      {status}
    </span>
  );
}

export const STATUS_COLOR: Record<AlertStatus, string> = {
  open: "#1FC7A8",
  investigating: "#F2B23A",
  contained: "#5B9BD5",
  resolved: "#3DC95C",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#E5484D",
  high: "#F2703A",
  medium: "#F2B23A",
  low: "#E3D35A",
  info: "#5B9BD5",
};
