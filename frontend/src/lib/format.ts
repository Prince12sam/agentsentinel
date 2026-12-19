const num = new Intl.NumberFormat("en-US");

export const formatCount = (n: number) => num.format(n);

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null) return "—";
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  if (seconds < 3600) return `${(seconds / 60).toFixed(1)} min`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

export const CATEGORY_LABEL: Record<string, string> = {
  prompt_injection: "Prompt injection",
  secret_exposure: "Secret exposure",
  dependency_confusion: "Dependency confusion",
  unauthorized_execution: "Shell execution",
  data_exfiltration: "Data exfiltration",
  malicious_git_activity: "Git / CI tampering",
};

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export function timeAgo(iso: string): string {
  // The API returns naive UTC timestamps from SQLite; treat them as UTC.
  const ms = toDate(iso).getTime();
  const sec = Math.round((ms - Date.now()) / 1000);
  const abs = Math.abs(sec);
  if (abs < 60) return rtf.format(sec, "second");
  if (abs < 3600) return rtf.format(Math.round(sec / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(sec / 3600), "hour");
  return rtf.format(Math.round(sec / 86400), "day");
}

/** API timestamps are UTC; SQLite returns them without an offset. */
export function toDate(iso: string): Date {
  return new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : `${iso}Z`);
}

const timeFmt = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC" });
const dateTimeFmt = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC",
});

export const formatTime = (iso: string | null | undefined) => (iso ? `${timeFmt.format(toDate(iso))}` : "—");
export const formatDateTime = (iso: string | null | undefined) => (iso ? `${dateTimeFmt.format(toDate(iso))} UTC` : "—");
export const formatPct = (v: number | null | undefined, digits = 0) => (v == null ? "—" : `${(v * 100).toFixed(digits)}%`);

export const STATUS_LABEL: Record<string, string> = {
  open: "Open", investigating: "Investigating", contained: "Contained", resolved: "Resolved", closed: "Closed",
};

export const DISPOSITION_LABEL: Record<string, string> = {
  true_positive: "True positive", benign_true_positive: "Benign true positive", false_positive: "False positive",
};

export const EVENT_TYPE_LABEL: Record<string, string> = {
  prompt_submitted: "Prompt", file_read: "File read", file_write: "File write", shell_execution: "Shell",
  git_operation: "Git", dependency_operation: "Dependency", api_request: "API request",
  network_connection: "Network", secret_detected: "Secret scan",
};
