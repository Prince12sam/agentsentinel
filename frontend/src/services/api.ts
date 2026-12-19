import type {
  AgentProfile,
  AgentRow,
  AlertDetail,
  AlertFull,
  AlertPage,
  AlertPageFull,
  AuditPage,
  CaseDetail,
  CaseList,
  DashboardSummary,
  EventDetail,
  EventPage,
  EventStats,
  Health,
  ManualAction,
  MitreTechnique,
  ReplayResult,
  ReportMetrics,
  ResponseRunResult,
  Rule,
  SettingsPayload,
  SettingsSections,
  TrendSeries,
  WebhookReceipt,
} from "@/types/api";

const BASE = "/api/v1";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

type Params = Record<string, string | number | boolean | string[] | null | undefined>;

function query(params?: Params): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params ?? {})) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => qs.append(k, x));
    else qs.set(k, String(v));
  }
  return qs.size ? `?${qs}` : "";
}

async function parse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    const msg = body?.error?.message ?? res.statusText;
    throw new ApiError(res.status, body?.error?.code ?? "http_error", typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return res.json() as Promise<T>;
}

async function get<T>(path: string, params?: Params, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`${BASE}${path}${query(params)}`, { signal, headers: { Accept: "application/json" } });
  return parse<T>(res);
}

/**
 * Writes carry X-AgentSentinel-UI. The proxy (nginx / Vite) adds the API key only to requests with
 * that header on the console's write paths, so the key is never in the browser bundle.
 */
async function send<T>(method: "POST" | "PATCH" | "PUT", path: string, body: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { "Content-Type": "application/json", Accept: "application/json", "X-AgentSentinel-UI": "1" },
    body: JSON.stringify(body),
  });
  return parse<T>(res);
}

export interface Period {
  from: string;
  to: string;
}

export interface AlertFilters {
  severity?: string[];
  status?: string[];
  category?: string[];
  rule_id?: string[];
  agent_id?: string;
  repository?: string;
  session_id?: string;
  q?: string;
  sort?: string;
  limit?: number;
  cursor?: string;
}

export interface EventFilters {
  hq?: string;
  agent_id?: string;
  session_id?: string;
  limit?: number;
  cursor?: string;
}

export const api = {
  health: (signal?: AbortSignal) => get<Health>("/health", undefined, signal),
  replayDemo: () => send<ReplayResult>("POST", "/demo/replay", {}),

  alerts: (params: { period: Period; limit?: number; sort?: string }, signal?: AbortSignal) =>
    get<AlertPage>("/alerts", { from: params.period.from, to: params.period.to, limit: params.limit ?? 50, sort: params.sort }, signal),
  searchAlerts: (period: Period, f: AlertFilters, signal?: AbortSignal) =>
    get<AlertPageFull>("/alerts", { from: period.from, to: period.to, ...f }, signal),
  alert: (id: string, signal?: AbortSignal) => get<AlertDetail>(`/alerts/${encodeURIComponent(id)}`, undefined, signal),
  updateAlert: (id: string, body: Record<string, unknown>) => send<AlertFull>("PATCH", `/alerts/${encodeURIComponent(id)}`, body),

  rules: (signal?: AbortSignal) => get<Rule[]>("/rules", undefined, signal),
  updateRule: (id: string, body: { enabled: boolean; reason: string; actor?: string }) =>
    send<Rule>("PATCH", `/rules/${encodeURIComponent(id)}`, body),

  events: (period: Period, f: EventFilters, signal?: AbortSignal) =>
    get<EventPage>("/events", { from: period.from, to: period.to, ...f }, signal),
  eventStats: (period: Period, f: EventFilters, signal?: AbortSignal) =>
    get<EventStats>("/events/stats", { from: period.from, to: period.to, hq: f.hq }, signal),
  event: (id: string, signal?: AbortSignal) => get<EventDetail>(`/events/${encodeURIComponent(id)}`, undefined, signal),

  agents: (signal?: AbortSignal) => get<{ items: AgentRow[] }>("/agents", undefined, signal),
  agent: (id: string, signal?: AbortSignal) => get<AgentProfile>(`/agents/${encodeURIComponent(id)}`, undefined, signal),
  updateAgent: (id: string, body: { status: "active" | "suspended"; reason: string; actor?: string }) =>
    send<AgentProfile>("PATCH", `/agents/${encodeURIComponent(id)}`, body),

  runResponse: (alertId: string, body: { action: ManualAction; reason: string; actor?: string }) =>
    send<ResponseRunResult>("POST", `/response/${encodeURIComponent(alertId)}`, body),
  settings: (signal?: AbortSignal) => get<SettingsPayload>("/settings", undefined, signal),
  saveSettings: <K extends keyof SettingsSections>(section: K, value: SettingsSections[K], actor?: string) =>
    send<SettingsPayload>("PUT", `/settings/${section}`, { value, actor }),
  webhookReceipts: async (signal?: AbortSignal) => {
    const res = await fetch("/mock/webhook/received", { signal, headers: { Accept: "application/json" } });
    return parse<{ items: WebhookReceipt[]; simulated: boolean }>(res);
  },

  cases: (params: { status?: string[] }, signal?: AbortSignal) => get<CaseList>("/investigations", params, signal),
  case: (id: string, signal?: AbortSignal) => get<CaseDetail>(`/investigations/${encodeURIComponent(id)}`, undefined, signal),
  createCase: (body: { title?: string; alert_ids: string[]; owner?: string; actor?: string }) =>
    send<CaseDetail>("POST", "/investigations", body),
  updateCase: (id: string, body: Record<string, unknown>) =>
    send<CaseDetail>("PATCH", `/investigations/${encodeURIComponent(id)}`, body),

  audit: (params: { target_type?: string; target_id?: string; limit?: number }, signal?: AbortSignal) =>
    get<AuditPage>("/audit", params, signal),
  mitre: (period: Period, signal?: AbortSignal) =>
    get<{ techniques: MitreTechnique[] }>("/dashboard/mitre", { from: period.from, to: period.to }, signal),
  summary: (period: Period, signal?: AbortSignal) =>
    get<DashboardSummary>("/dashboard/summary", { from: period.from, to: period.to }, signal),
  trends: (period: Period, p: { metric: string; interval: string; group_by?: string }, signal?: AbortSignal) =>
    get<TrendSeries>("/dashboard/trends", { from: period.from, to: period.to, ...p }, signal),
  report: (period: Period, p: { repository?: string; agent_id?: string; interval?: string }, signal?: AbortSignal) =>
    get<ReportMetrics>("/reports/metrics", { from: period.from, to: period.to, ...p }, signal),
};
