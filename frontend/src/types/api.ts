// Mirrors backend/app/schemas. Keep in sync with docs/api.md.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "open" | "investigating" | "contained" | "resolved";

export interface Health {
  status: "ok" | "degraded";
  version: string;
  database: "ok" | "unavailable";
  demo_mode: boolean;
  /** A shared, publicly reachable demo (e.g. the Vercel deployment). */
  public_demo?: boolean;
}

export interface DashboardSummary {
  alerts: { total: number; critical: number; high: number; medium: number; low: number };
  by_category: Record<string, number>;
  by_status: Record<AlertStatus, number>;
  agents: { monitored: number; high_risk: number };
  repositories: number;
  events_ingested: number;
  findings: number;
  rules: { enabled: number; triggered: number };
  false_positive_rate: number | null;
  mttd_seconds: number | null;
  mttr_seconds: number | null;
}

export interface ReplayResult {
  datasets: { dataset: string; accepted: number; duplicates: number; rejected: number }[];
  accepted: number;
  duplicates: number;
  rejected: number;
  alerts_created: number;
  rebased_by_seconds: number | null;
  simulated: boolean;
}

export interface MitreRef {
  framework: string;
  technique_id: string;
  name: string;
  tactic?: string | null;
  verified: boolean;
  verified_against?: string;
  verified_on?: string;
}

export interface Alert {
  alert_id: string;
  rule_id: string;
  title: string;
  threat_category: string;
  severity: Severity;
  confidence: number;
  risk_score: number;
  status: AlertStatus;
  agent_id: string | null;
  repository: string | null;
  session_id: string | null;
  mitre_mapping: MitreRef[];
  created_at: string;
}

export interface AlertPage {
  items: Alert[];
  total: number;
  next_cursor: string | null;
}

export interface MitreTechnique extends MitreRef {
  alerts: number;
}

/* ------------------------------------------------------------------ milestone 4 */

export type Disposition = "true_positive" | "benign_true_positive" | "false_positive";

export interface EvidenceItem {
  signal: string;
  weight: number;
  summary: string;
  event_id: string;
  mitre?: string[];
  /** Verbatim excerpt of the event, redacted at ingestion. */
  snippet?: string;
}

export interface EvidenceSnippet {
  event_id: string | null;
  signal: string | null;
  text: string;
}

export interface AlertFull extends Alert {
  rule_version: number;
  disposition: Disposition | null;
  user_id: string | null;
  evidence: EvidenceItem[];
  evidence_snippet: EvidenceSnippet | null;
  related_alert_ids: string[];
  recommended_action: string | null;
  occurrences: number;
  assignee: string | null;
  first_event_at: string | null;
  last_event_at: string | null;
  updated_at: string;
}

export interface TimelineItem {
  event_id: string;
  timestamp: string;
  received_at: string | null;
  event_type: string;
  action: string | null;
  resource_path: string | null;
  summary: string;
  is_evidence: boolean;
}

export interface AuditEntry {
  audit_id?: string;
  timestamp: string;
  actor: string;
  actor_type?: string;
  action: string;
  target_type?: string;
  target_id?: string | null;
  details: Record<string, unknown>;
}

export interface AlertDetail extends AlertFull {
  timeline: TimelineItem[];
  findings: { finding_id: string; rule_id: string; event_id: string; confidence: number; signals: EvidenceItem[]; created_at: string }[];
  responses: ResponseRow[];
  audit: AuditEntry[];
  related_alerts: { alert_id: string; rule_id: string; title: string; severity: Severity; status: AlertStatus }[];
}

export interface AlertPageFull {
  items: AlertFull[];
  total: number;
  next_cursor: string | null;
}

export interface RuleSignal {
  name: string;
  weight: number;
  description: string;
  mitigation: boolean;
}

export interface Rule {
  rule_id: string;
  name: string;
  category: string;
  default_severity: Severity;
  enabled: boolean;
  version: number;
  event_types: string[];
  mitre_mapping: (MitreRef & { tactic?: string | null })[];
  description: string;
  correlation_window_seconds: number;
  signals: RuleSignal[];
  findings: number;
  alerts: number;
  open_alerts: number;
  resolved_alerts: number;
  false_positives: number;
  false_positive_rate: number | null;
  last_hit: string | null;
}

export interface EventRow {
  event_id: string;
  timestamp: string;
  received_at: string;
  agent_id: string;
  user_id: string | null;
  session_id: string | null;
  repository: string | null;
  event_type: string;
  action: string | null;
  resource_type: string | null;
  resource_path: string | null;
  result: string | null;
  sensitivity: string | null;
  normalized: Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
}

export interface EventDetail extends EventRow {
  raw_event: Record<string, unknown>;
  ingest_hash: string;
}

export interface EventPage {
  items: EventRow[];
  next_cursor: string | null;
}

export interface EventStats {
  total: number;
  with_alert: number;
  facets: Record<string, { value: string; count: number }[]>;
  bucket_seconds: number;
  histogram: { bucket: string; all: number; matched: number }[];
}

export interface AgentRow {
  agent_id: string;
  name: string;
  vendor: string | null;
  version: string | null;
  status: string;
  active: boolean;
  first_seen: string;
  last_seen: string | null;
  repositories: string[];
  sessions: number;
  events_24h: number;
  events_total: number;
  open_alerts: number;
  critical_open: number;
  risk_score: number;
  top_category: string | null;
}

export interface AgentProfile extends AgentRow {
  users: string[];
  risk_definition: string;
  risk_trend: { date: string; risk: number }[];
  activity: { event_type: string; count: number }[];
  alerts: AlertFull[];
}

export interface TrendSeries {
  metric: string;
  interval: string;
  group_by: string;
  buckets: string[];
  series: { key: string; points: [string, number | null][] }[];
}

export type CaseStatus = "open" | "investigating" | "contained" | "closed";

export interface CaseRow {
  case_id: string;
  title: string;
  severity: Severity;
  status: CaseStatus;
  owner: string | null;
  scope: { agents?: string[]; sessions?: string[]; repositories?: string[]; fingerprints?: string[] };
  alert_count: number;
  open_alerts: number;
  tasks_done: number;
  tasks_total: number;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface CaseDetail extends CaseRow {
  tasks: { id: string; text: string; rule_id: string | null; done: boolean; done_by?: string | null }[];
  notes: { id: string; author: string; text: string; at: string }[];
  alerts: AlertFull[];
  history: AuditEntry[];
}

export interface CaseList {
  items: CaseRow[];
  kpis: {
    open: number;
    investigating: number;
    contained: number;
    closed_30d: number;
    avg_time_to_contain_seconds: number | null;
    alerts_linked: number;
  };
}

export interface SlaBlock {
  by_severity: Record<string, { target_seconds: number | null; met: number; breached: number; pending: number; compliance: number | null }>;
  compliance: number | null;
  target: number;
}

export interface ReportMetrics {
  alerts: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  kpis: {
    mttd_seconds: number | null;
    mtta_seconds: number | null;
    mtta_critical_seconds: number | null;
    mttr_seconds: number | null;
    sla_compliance: number | null;
    automated_containment_rate: number | null;
    false_positive_rate: number | null;
    resolved: number;
  };
  sla: { acknowledge: SlaBlock; contain: SlaBlock };
  false_positive_by_rule: { rule_id: string; name: string; alerts: number; resolved: number; false_positives: number; rate: number | null }[];
  fp_review_threshold: number;
  alerts_over_time: TrendSeries;
  coverage_by_tactic: { tactic: string; rules: string[]; techniques: string[]; alerts: number }[];
  response_actions: { action: string; status: string; count: number }[];
}

export interface AuditPage {
  items: AuditEntry[];
  chain_valid: boolean;
  first_invalid: string | null;
}

/* ----------------------------------------------------------------------------- milestone 5 */

export type ResponseActionName = "quarantine_flag" | "soc_webhook" | "audit_log" | "analyst_queue";
export type ManualAction = "quarantine_flag" | "soc_webhook";
export type ResponseStatus = "pending_approval" | "succeeded" | "failed" | "skipped";

export interface ResponseRow {
  response_id: string;
  action: ResponseActionName;
  status: ResponseStatus;
  outcome: string | null;
  executed_at: string | null;
  attempts: number;
  severity: Severity | null;
  trigger: string | null;
  actor: string | null;
  details: Record<string, unknown>;
}

export interface ResponseRunResult {
  response_id: string;
  alert_id: string;
  action: ManualAction;
  status: ResponseStatus;
  outcome: string | null;
  attempts: number;
}

export type PolicySeverity = "critical" | "high" | "medium" | "low";

export interface SettingsSections {
  detection: { alert_min_confidence: number; correlation_window_seconds: number };
  sla: {
    acknowledge: Record<PolicySeverity, number | null>;
    contain: Record<PolicySeverity, number | null>;
    target: number;
  };
  allowlists: { egress_hosts: string[] };
  response: {
    severities: Record<PolicySeverity, { actions: ResponseActionName[]; set_status: "contained" | null }>;
    overrides: { rule_id: string; when_result: "blocked" | "success" | "failure" | null; actions: ResponseActionName[] }[];
    manual_allowed: ManualAction[];
    require_approval_for_quarantine: boolean;
  };
  integrations: { simulate_webhook_failure: boolean };
}

export interface SettingsPayload {
  sections: SettingsSections;
  defaults: SettingsSections;
  environment: {
    webhook_url: string;
    webhook_is_mock: boolean;
    webhook_signed: boolean;
    webhook_timeout_seconds: number;
    webhook_attempts: number;
    quarantine_root: string;
    console_url: string;
    env: string;
    telemetry: string;
  };
}

export interface WebhookReceipt {
  received_at: string;
  signature_valid: boolean;
  payload: Record<string, unknown> & { alert_id?: string; severity?: Severity; type?: string; title?: string };
}
