import {
  ArrowLeft,
  Braces,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  CircleDashed,
  ClipboardList,
  Crosshair,
  FolderPlus,
  GitBranch,
  History,
  Link2,
  ListTree,
  RefreshCw,
  ShieldAlert,
  ShieldX,
  UserPlus,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";

import { ACTION_LABEL, ResponseDialog, type ResponseMode } from "@/components/alerts/ResponseDialog";
import { AssignDialog, StatusDialog } from "@/components/alerts/TriageDialogs";
import { EmptyState } from "@/components/ui/EmptyState";
import { Button, CopyButton, ErrorBanner, JsonView, Loading, Panel, Segmented, riskColor } from "@/components/ui/controls";
import { SEVERITY_COLOR, SeverityBadge, StatusPill } from "@/components/ui/SeverityBadge";
import { getActor } from "@/hooks/useActor";
import { useResource } from "@/hooks/useResource";
import { CATEGORY_LABEL, DISPOSITION_LABEL, formatDateTime, formatDuration, formatTime, toDate } from "@/lib/format";
import { api } from "@/services/api";
import type { AlertDetail as Detail, AlertStatus, Disposition, EvidenceItem } from "@/types/api";

const BASE_CONFIDENCE = 10;

export default function AlertDetail() {
  const { alertId = "" } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  const nav = (location.state ?? {}) as { ids?: string[]; from?: string };
  const alert = useResource((s) => api.alert(alertId, s), [alertId], 15000);
  const [dialog, setDialog] = useState<null | "status" | "assign" | "fp" | "response">(null);
  const [responseMode, setResponseMode] = useState<ResponseMode>({ kind: "run" });
  const [selectedEvent, setSelectedEvent] = useState<string | null>(null);
  const [caseBusy, setCaseBusy] = useState(false);
  const [caseError, setCaseError] = useState<Error | null>(null);
  const a = alert.data;

  useEffect(() => setSelectedEvent(null), [alertId]);
  const evidenceEvents = useMemo(() => [...new Set((a?.evidence ?? []).map((e) => e.event_id))], [a]);
  const eventId = selectedEvent ?? evidenceEvents[evidenceEvents.length - 1] ?? null;

  if (alert.error && !a) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3">
        <EmptyState message={alert.error.message} hint="The alert may have been removed by a demo reset." />
        <Link to="/alerts" className="text-label text-accent-teal">Back to alerts</Link>
      </div>
    );
  }
  if (!a) return <Loading label={`Loading ${alertId}`} />;

  const idx = nav.ids?.indexOf(a.alert_id) ?? -1;
  const go = (id: string) => navigate(`/alerts/${id}`, { state: nav });
  const done = () => {
    setDialog(null);
    alert.reload();
  };
  const openCase = async () => {
    setCaseBusy(true);
    setCaseError(null);
    try {
      const actor = getActor();
      const c = await api.createCase({ alert_ids: [a.alert_id, ...a.related_alert_ids], owner: actor, actor });
      navigate(`/investigations?case=${c.case_id}`);
    } catch (e) {
      setCaseError(e as Error);
      setCaseBusy(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-[1340px] min-w-[1000px] flex-col gap-3">
      <div className="flex items-center justify-between text-label">
        <Link to={nav.from ?? "/alerts"} className="flex items-center gap-1.5 text-accent-teal hover:underline">
          <ArrowLeft className="h-4 w-4" /> Back to alerts
        </Link>
        {idx >= 0 && nav.ids && (
          <div className="flex items-center gap-2 text-caption text-text-muted">
            {idx + 1} of {nav.ids.length} in current view
            <Button size="sm" icon={ChevronLeft} aria-label="Previous alert" disabled={idx === 0} onClick={() => go(nav.ids![idx - 1])} />
            <Button size="sm" icon={ChevronRight} aria-label="Next alert" disabled={idx === nav.ids.length - 1} onClick={() => go(nav.ids![idx + 1])} />
          </div>
        )}
      </div>

      <Summary a={a} onAction={(d) => { if (d === "response") setResponseMode({ kind: "run" }); setDialog(d); }} onCase={openCase} caseBusy={caseBusy} />
      <ErrorBanner error={caseError} />

      <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] items-start gap-3">
        <div className="flex min-w-0 flex-col gap-3">
          <WhyFired a={a} onEvent={setSelectedEvent} />
          <Timeline a={a} selected={eventId} onSelect={setSelectedEvent} />
          <RawEvent eventId={eventId} />
        </div>
        <div className="flex min-w-0 flex-col gap-3">
          <MitrePanel a={a} />
          <ResponsePanel a={a} onAct={(m) => { setResponseMode(m); setDialog("response"); }} />
          <Recommended a={a} />
          <Related a={a} />
          <AuditPanel a={a} />
        </div>
      </div>

      <StatusDialog alert={a} open={dialog === "status"} onClose={() => setDialog(null)} onDone={done} />
      <StatusDialog alert={a} open={dialog === "fp"} onClose={() => setDialog(null)} onDone={done}
        preset={{ to: "resolved" as AlertStatus, disposition: "false_positive" as Disposition }} />
      <AssignDialog alert={a} open={dialog === "assign"} onClose={() => setDialog(null)} onDone={done} />
      <ResponseDialog alertId={a.alert_id} open={dialog === "response"} mode={responseMode} onClose={() => setDialog(null)} onDone={done} />
    </div>
  );
}

/* --------------------------------------------------------------------------- summary */

function Summary({ a, onAction, onCase, caseBusy }: { a: Detail; onAction: (d: "status" | "assign" | "fp" | "response") => void; onCase: () => void; caseBusy: boolean }) {
  const evidenceIds = new Set(a.evidence.map((e) => e.event_id));
  // Detection latency, as MTTD defines it: alert creation minus ingestion of the first evidence event.
  const received = a.timeline.filter((t) => t.is_evidence && t.received_at).map((t) => toDate(t.received_at!).getTime());
  const detectedAfter = received.length ? Math.max(0, (toDate(a.created_at).getTime() - Math.min(...received)) / 1000) : null;
  const positives = topSignals(a.evidence).filter((s) => s.weight > 0).slice(0, 3);
  const facts: [string, React.ReactNode][] = [
    ["Rule", <span key="r" className="font-mono">{a.rule_id} · v{a.rule_version}</span>],
    ["Category", CATEGORY_LABEL[a.threat_category] ?? a.threat_category],
    ["Agent", <Link key="a" className="font-mono text-accent-teal hover:underline" to={`/agents?agent=${a.agent_id}`}>{a.agent_id}</Link>],
    ["User", a.user_id ?? "—"],
    ["Repository", a.repository ?? "—"],
    ["Session", <Link key="s" className="font-mono text-accent-teal hover:underline" to={`/hunting?hq=${encodeURIComponent(`session:${a.session_id}`)}`}>{a.session_id}</Link>],
    ["First event", formatDateTime(a.first_event_at)],
    ["Created", formatDateTime(a.created_at)],
    ["Assignee", a.assignee ?? "Unassigned"],
  ];
  return (
    <section className="relative overflow-hidden rounded-card border border-border-subtle bg-bg-surface p-5">
      <span className="absolute inset-y-0 left-0 w-1" style={{ background: SEVERITY_COLOR[a.severity] }} aria-hidden />
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={a.severity} />
            <StatusPill status={a.status} />
            {a.disposition && <span className="text-caption text-text-secondary">{DISPOSITION_LABEL[a.disposition]}</span>}
            <span className="font-mono text-mono text-text-secondary">{a.alert_id}</span>
            <CopyButton text={a.alert_id} label="Copy alert ID" />
            {a.occurrences > 1 && <span className="text-caption text-text-muted">· {a.occurrences} occurrences</span>}
          </div>
          <h2 className="mt-2 text-title text-text-primary">{a.title}</h2>
          <p className="mt-1 max-w-[760px] text-body text-text-secondary">
            {positives.map((s) => s.summary).join(". ")}.
          </p>
        </div>
        <div className="flex flex-col items-end gap-3">
          <div className="flex gap-2">
            <Button icon={UserPlus} onClick={() => onAction("assign")}>Assign</Button>
            <Button icon={RefreshCw} onClick={() => onAction("status")}>Change status</Button>
            <Button icon={ShieldX} variant="danger" disabled={a.status === "resolved" || a.status === "contained"} onClick={() => onAction("fp")}>
              Mark false positive
            </Button>
            <Button icon={FolderPlus} busy={caseBusy} onClick={onCase} title="Open a case with this alert and its related alerts">Open case</Button>
            <Button icon={Zap} variant="primary" disabled={a.status === "resolved"} title={a.status === "resolved" ? "Reopen the alert to run a response" : "Run a quarantine flag or SOC webhook by hand"} onClick={() => onAction("response")}>
              Run response
            </Button>
          </div>
          <div className="grid grid-cols-4 gap-2">
            <Tile label="Risk score" value={a.risk_score} color={riskColor(a.risk_score)} caption="severity × confidence × repo" />
            <Tile label="Confidence" value={a.confidence} caption="10 + Σ signals, clamped" />
            <Tile label="Evidence events" value={evidenceIds.size} caption={`of ${a.timeline.length} in window`} />
            <Tile label="Detected after" value={formatDuration(detectedAfter)} caption="first evidence ingested" />
          </div>
        </div>
      </div>
      <dl className="mt-4 grid grid-cols-9 gap-3 border-t border-border-subtle pt-3">
        {facts.map(([k, v]) => (
          <div key={k} className="min-w-0">
            <dt className="text-caption text-text-muted">{k}</dt>
            <dd className="truncate text-label text-text-primary">{v}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

function Tile({ label, value, caption, color }: { label: string; value: React.ReactNode; caption: string; color?: string }) {
  return (
    <div className="w-[128px] rounded-card border border-border-subtle bg-bg-raised px-3 py-2">
      <div className="text-caption text-text-muted">{label}</div>
      <div className="text-metric" style={{ color: color ?? "#E6EBED" }}>{value}</div>
      <div className="truncate text-caption text-text-muted">{caption}</div>
    </div>
  );
}

/** One row per distinct signal at its strongest weight, as the alert's confidence is computed. */
function topSignals(evidence: EvidenceItem[]) {
  const by = new Map<string, EvidenceItem & { count: number }>();
  for (const e of evidence) {
    const cur = by.get(e.signal);
    if (!cur) by.set(e.signal, { ...e, count: 1 });
    else {
      cur.count += 1;
      if (Math.abs(e.weight) > Math.abs(cur.weight)) Object.assign(cur, { ...e, count: cur.count });
    }
  }
  return [...by.values()].sort((x, y) => y.weight - x.weight);
}

/* --------------------------------------------------------------------------- why */

function WhyFired({ a, onEvent }: { a: Detail; onEvent: (id: string) => void }) {
  const rows = topSignals(a.evidence);
  const raw = BASE_CONFIDENCE + rows.reduce((n, r) => n + r.weight, 0);
  const mitigations = rows.filter((r) => r.weight < 0);
  const max = Math.max(BASE_CONFIDENCE, ...rows.map((r) => Math.abs(r.weight)));
  return (
    <Panel title="Why this fired" icon={Zap}>
      <p className="mb-2 text-caption text-text-muted">
        Confidence = base {BASE_CONFIDENCE} + signal weights − mitigations, clamped to 0–100. Each distinct signal counts once, at its strongest weight.
      </p>
      {a.evidence_snippet && (
        <div className="mb-3 rounded-card border border-border-subtle bg-bg-raised">
          <div className="flex items-center justify-between border-b border-border-subtle px-3 py-1.5 text-caption text-text-muted">
            <span>
              Evidence snippet · <span className="font-mono text-accent-teal">{a.evidence_snippet.signal}</span>
            </span>
            <span className="flex items-center gap-3">
              <span>verbatim, secrets redacted at ingestion</span>
              {a.evidence_snippet.event_id && (
                <button type="button" onClick={() => onEvent(a.evidence_snippet!.event_id!)} className="font-mono text-mono text-text-secondary hover:text-accent-teal">
                  {a.evidence_snippet.event_id}
                </button>
              )}
              <CopyButton text={a.evidence_snippet.text} label="Copy evidence snippet" />
            </span>
          </div>
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all px-3 py-2 font-mono text-mono text-text-primary">{a.evidence_snippet.text}</pre>
        </div>
      )}
      <table className="w-full table-fixed text-left text-body">
        <thead className="text-caption uppercase tracking-wide text-text-muted">
          <tr className="[&>th]:py-1.5 [&>th]:font-normal">
            <th className="w-[230px]">Signal</th><th>Evidence</th><th className="w-[110px]">Event</th><th className="w-[130px] text-right">Weight</th>
          </tr>
        </thead>
        <tbody className="[&>tr]:border-t [&>tr]:border-border-subtle [&_td]:py-2">
          <tr>
            <td className="font-mono text-mono text-text-secondary">base</td>
            <td className="text-text-secondary">Rule base score</td>
            <td className="text-text-muted">—</td>
            <td><WeightBar w={BASE_CONFIDENCE} max={max} /></td>
          </tr>
          {rows.map((r) => (
            <tr key={r.signal}>
              <td className={`truncate font-mono text-mono ${r.weight < 0 ? "text-accent-green" : "text-accent-teal"}`}>{r.signal}</td>
              <td className="truncate text-text-primary" title={r.snippet ? `${r.summary}\n\n${r.snippet}` : r.summary}>{r.summary}{r.count > 1 && <span className="text-text-muted"> · ×{r.count}</span>}</td>
              <td>
                <button type="button" onClick={() => onEvent(r.event_id)} className="font-mono text-mono text-text-secondary hover:text-accent-teal">{r.event_id}</button>
              </td>
              <td><WeightBar w={r.weight} max={max} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="mt-2 flex items-center justify-between rounded-card border border-border-subtle bg-bg-raised px-3 py-2 text-caption">
        <span className="text-text-secondary">
          {mitigations.length ? `Mitigations applied: ${mitigations.map((m) => m.signal).join(", ")}` : "No mitigations applied"}
        </span>
        <span className="text-text-muted">
          Σ {raw} → clamped <span className="text-text-primary">confidence {a.confidence}</span>
        </span>
      </div>
    </Panel>
  );
}

function WeightBar({ w, max }: { w: number; max: number }) {
  const pct = Math.round((Math.abs(w) / max) * 100);
  return (
    <span className="flex items-center justify-end gap-2">
      <span className="h-1 w-[72px] overflow-hidden rounded-pill bg-border-subtle">
        <span className="block h-full rounded-pill" style={{ width: `${pct}%`, background: w < 0 ? "#3DC95C" : w >= 40 ? "#E5484D" : "#9BA5AB" }} />
      </span>
      <span className={`w-9 text-right text-label ${w < 0 ? "text-accent-green" : "text-text-primary"}`}>{w > 0 ? `+${w}` : w}</span>
    </span>
  );
}

/* --------------------------------------------------------------------------- timeline */

type TimelineRow =
  | { kind: "event"; ts: string; id: string; type: string; summary: string; evidence: boolean; path: string | null }
  | { kind: "system"; ts: string; id: string; type: string; summary: string };

function Timeline({ a, selected, onSelect }: { a: Detail; selected: string | null; onSelect: (id: string) => void }) {
  const [mode, setMode] = useState<"all" | "evidence">("all");
  const evidenceCount = a.timeline.filter((t) => t.is_evidence).length;
  const rows: TimelineRow[] = [
    ...a.timeline.map((t) => ({ kind: "event" as const, ts: t.timestamp, id: t.event_id, type: t.event_type, summary: t.summary, evidence: t.is_evidence, path: t.resource_path })),
    ...a.audit.map((e, i) => ({ kind: "system" as const, ts: e.timestamp, id: `audit-${i}`, type: e.action, summary: auditSummary(e.action, e.details, e.actor) })),
  ]
    .filter((r) => mode === "all" || (r.kind === "event" && r.evidence))
    .sort((x, y) => toDate(x.ts).getTime() - toDate(y.ts).getTime());
  return (
    <Panel title={`Session timeline · ${a.session_id}`} icon={ListTree}
      actions={<Segmented label="Timeline filter" value={mode} onChange={setMode} options={[["all", `All · ${a.timeline.length}`], ["evidence", `Evidence · ${evidenceCount}`]]} />}>
      <p className="mb-2 text-caption text-text-muted">Every event in the correlation window around the alert, plus system actions. Select an event to inspect it.</p>
      <ol className="relative flex flex-col gap-1 before:absolute before:bottom-2 before:left-[83px] before:top-2 before:w-px before:bg-border-subtle">
        {rows.map((r) => (
          <li key={r.id} className="relative flex items-start gap-3">
            <span className="w-[68px] shrink-0 pt-2 text-right font-mono text-mono text-text-muted">{formatTime(r.ts)}</span>
            <span className={`relative z-10 mt-3 h-2 w-2 shrink-0 rounded-pill ${r.kind === "system" ? "bg-accent-teal" : r.evidence ? "bg-severity-critical" : "bg-border-strong"}`} aria-hidden />
            {r.kind === "event" ? (
              <button
                type="button"
                onClick={() => onSelect(r.id)}
                className={`flex min-w-0 flex-1 flex-col rounded-card border px-3 py-1.5 text-left ${
                  selected === r.id ? "border-accent-teal bg-accent-teal-soft/60" : r.evidence ? "border-severity-critical-line bg-severity-critical-soft" : "border-transparent hover:bg-bg-raised"
                }`}
              >
                <span className="flex items-center gap-2">
                  <span className="rounded-badge bg-bg-raised px-1.5 font-mono text-caption text-text-secondary">{r.type}</span>
                  <span className="truncate text-body text-text-primary">{r.summary}</span>
                  {r.evidence && <span className="ml-auto text-caption font-medium uppercase text-severity-critical">Evidence</span>}
                </span>
                <span className="font-mono text-caption text-text-muted">{r.id}</span>
              </button>
            ) : (
              <div className="flex min-w-0 flex-1 flex-col px-3 py-1.5">
                <span className="flex items-center gap-2">
                  <span className="rounded-badge bg-accent-teal-soft px-1.5 font-mono text-caption text-accent-teal">{r.type}</span>
                  <span className="truncate text-body text-text-primary">{r.summary}</span>
                </span>
                <span className="text-caption text-text-muted">system / analyst action</span>
              </div>
            )}
          </li>
        ))}
      </ol>
    </Panel>
  );
}

function auditSummary(action: string, d: Record<string, unknown>, actor: string): string {
  switch (action) {
    case "alert.created":
      return `Alert raised · ${d.severity} · confidence ${d.confidence}`;
    case "alert.escalated":
      return `Escalated to ${d.severity} · confidence ${d.confidence}`;
    case "alert.status_changed":
      return `${actor}: ${d.from} → ${d.to}${d.disposition ? ` (${DISPOSITION_LABEL[String(d.disposition)] ?? d.disposition})` : ""}${d.reason ? ` · “${d.reason}”` : ""}`;
    case "alert.assigned":
      return `${actor}: assigned to ${d.to ?? "nobody"}`;
    case "alert.disposition_changed":
      return `${actor}: disposition ${d.from} → ${d.to}`;
    default:
      return `${actor}: ${action}`;
  }
}

/* --------------------------------------------------------------------------- raw event */

function RawEvent({ eventId }: { eventId: string | null }) {
  const [mode, setMode] = useState<"normalized" | "raw">("normalized");
  const ev = useResource((s) => (eventId ? api.event(eventId, s) : Promise.resolve(null)), [eventId]);
  const value = ev.data ? (mode === "raw" ? ev.data.raw_event : ev.data.normalized) : null;
  return (
    <Panel title={`Raw event${eventId ? ` · ${eventId}` : ""}`} icon={Braces}
      actions={
        <div className="flex items-center gap-3">
          <span className="text-caption text-text-muted">Secrets redacted at ingestion</span>
          <Segmented label="Event view" value={mode} onChange={setMode} options={[["normalized", "Normalized"], ["raw", "Raw (as received, redacted)"]]} />
          {value && <CopyButton text={JSON.stringify(value, null, 2)} label="Copy JSON" />}
        </div>
      }>
      {ev.loading && !ev.data ? <Loading /> : value ? <JsonView value={value} /> : <EmptyState message="Select an event in the timeline" />}
    </Panel>
  );
}

/* --------------------------------------------------------------------------- right column */

function MitrePanel({ a }: { a: Detail }) {
  return (
    <Panel title="MITRE mapping" icon={GitBranch}>
      {a.mitre_mapping.length ? (
        <ul className="flex flex-col gap-3">
          {a.mitre_mapping.map((m) => (
            <li key={m.technique_id} className="flex items-start gap-2">
              <span className="mt-0.5 shrink-0 rounded-badge border border-accent-teal px-1.5 text-caption text-accent-teal">
                {m.framework.replace("MITRE ", "")}
              </span>
              <div className="min-w-0">
                <div className="text-label text-text-primary">
                  <span className="font-mono text-accent-teal">{m.technique_id}</span> {m.name}
                </div>
                <div className="text-caption text-text-muted">
                  {m.tactic ? `Tactic: ${m.tactic} · ` : ""}{m.verified ? `checked against ${m.verified_against}` : "not yet verified against the official definition"}
                </div>
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState message="No technique mapped" />
      )}
    </Panel>
  );
}

const RESPONSE_ICON = { succeeded: CircleCheck, failed: CircleAlert, pending_approval: CircleDashed, skipped: CircleDashed } as const;
const RESPONSE_TONE = { succeeded: "text-accent-green", failed: "text-severity-critical", pending_approval: "text-severity-medium", skipped: "text-text-muted" } as const;

function ResponsePanel({ a, onAct }: { a: Detail; onAct: (m: ResponseMode) => void }) {
  const open = a.status !== "resolved";
  return (
    <Panel title="Response actions" icon={ShieldAlert}>
      {a.responses.length ? (
        <ul className="flex flex-col gap-2.5">
          {a.responses.map((r) => {
            const Icon = RESPONSE_ICON[r.status] ?? CircleDashed;
            const manual = r.action === "quarantine_flag" || r.action === "soc_webhook";
            return (
              <li key={r.response_id} className="flex items-start gap-2 text-label">
                <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${RESPONSE_TONE[r.status] ?? "text-text-muted"}`} aria-label={r.status} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="text-text-primary">{ACTION_LABEL[r.action] ?? r.action}</span>
                    {r.severity && <span className="text-caption text-text-muted">· {r.severity}</span>}
                    {r.status === "pending_approval" && <span className="text-caption text-severity-medium">· needs approval</span>}
                    {r.status === "failed" && <span className="text-caption text-severity-critical">· failed</span>}
                  </div>
                  <div className="text-caption text-text-secondary">{r.outcome}</div>
                  <div className="text-caption text-text-muted">
                    {r.actor === "system" ? "Automatic" : r.actor ?? "—"}
                    {r.attempts > 1 ? ` · ${r.attempts} attempts` : ""}
                    {r.executed_at ? ` · ${formatTime(r.executed_at)}` : ""}
                  </div>
                </div>
                {open && manual && r.status === "failed" && (
                  <Button size="sm" onClick={() => onAct({ kind: "retry", action: r.action as "soc_webhook" | "quarantine_flag" })}>Retry</Button>
                )}
                {open && r.status === "pending_approval" && (
                  <Button size="sm" variant="primary" onClick={() => onAct({ kind: "approve", action: "quarantine_flag" })}>Approve</Button>
                )}
              </li>
            );
          })}
        </ul>
      ) : (
        <EmptyState message="No response actions" hint="Actions run when an alert is created or escalates; see Settings → Response policy." />
      )}
    </Panel>
  );
}

function Recommended({ a }: { a: Detail }) {
  const fps = [...new Set(a.evidence.flatMap((e) => [...e.summary.matchAll(/\bfp ([0-9a-f]{8})\b/g)].map((m) => m[1])))];
  const steps = (a.recommended_action ?? "").split(/,\s*(?:and\s+)?|\.\s+/).map((s) => s.trim()).filter(Boolean);
  const hunts = [
    { label: `Everything in ${a.session_id}`, hq: `session:${a.session_id}` },
    ...fps.map((fp) => ({ label: `Fingerprint ${fp} in other sessions`, hq: `fingerprint:${fp} AND NOT session:${a.session_id}` })),
    { label: `${a.agent_id}: other alerting events`, hq: `agent:${a.agent_id} AND has:alert` },
  ];
  return (
    <Panel title="Recommended actions" icon={ClipboardList}>
      <ul className="flex list-disc flex-col gap-1.5 pl-5 text-body text-text-primary">
        {steps.map((s) => <li key={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</li>)}
      </ul>
      <p className="mb-1 mt-3 text-caption uppercase tracking-wide text-text-muted">Pivot to hunting</p>
      <ul className="flex flex-col gap-1">
        {hunts.map((h) => (
          <li key={h.hq}>
            <Link to={`/hunting?hq=${encodeURIComponent(h.hq)}`} className="flex items-center gap-1.5 text-label text-accent-teal hover:underline">
              <Crosshair className="h-3.5 w-3.5" /> {h.label}
            </Link>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Related({ a }: { a: Detail }) {
  return (
    <Panel title={`Related alerts · ${a.related_alerts.length}`} icon={Link2}>
      {a.related_alerts.length ? (
        <ul className="flex flex-col gap-2">
          {a.related_alerts.map((r) => (
            <li key={r.alert_id}>
              <Link to={`/alerts/${r.alert_id}`} className="flex items-center gap-2 rounded-card border border-border-subtle px-3 py-2 hover:bg-bg-raised">
                <SeverityBadge severity={r.severity} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-label text-text-primary">{r.title}</div>
                  <div className="text-caption text-text-muted"><span className="font-mono">{r.alert_id}</span> · {r.rule_id} · same session</div>
                </div>
                <StatusPill status={r.status} />
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState message="No related alerts in this session" />
      )}
    </Panel>
  );
}

function AuditPanel({ a }: { a: Detail }) {
  const chain = useResource((s) => api.audit({ limit: 1 }, s), [a.updated_at]);
  return (
    <Panel title="Audit trail" icon={History}>
      <ul className="flex flex-col divide-y divide-border-subtle">
        {a.audit.map((e, i) => (
          <li key={i} className="grid grid-cols-[64px_110px_1fr] gap-2 py-1.5 text-caption">
            <span className="font-mono text-text-muted">{formatTime(e.timestamp)}</span>
            <span className="truncate font-mono text-accent-teal" title={e.actor}>{e.actor}</span>
            <span className="truncate text-text-secondary" title={JSON.stringify(e.details)}>{e.action}</span>
          </li>
        ))}
      </ul>
      {chain.data && (
        <p className={`mt-2 flex items-center gap-1.5 text-caption ${chain.data.chain_valid ? "text-accent-green" : "text-severity-critical"}`}>
          <CircleCheck className="h-3.5 w-3.5" />
          {chain.data.chain_valid ? `Hash chain verified · ${a.audit.length} entries for this alert` : `Hash chain broken at ${chain.data.first_invalid}`}
        </p>
      )}
    </Panel>
  );
}
