import { Ban, Bot, Crosshair, Play, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { EmptyState } from "@/components/ui/EmptyState";
import { Button, Dialog, ErrorBanner, FieldLabel, Kpi, Loading, Panel, RiskBar, TextArea, riskColor } from "@/components/ui/controls";
import { getActor } from "@/hooks/useActor";
import { SeverityBadge, StatusPill } from "@/components/ui/SeverityBadge";
import { useResource } from "@/hooks/useResource";
import { CATEGORY_LABEL, EVENT_TYPE_LABEL, formatDateTime, timeAgo } from "@/lib/format";
import { api } from "@/services/api";

const TOOLTIP = { background: "#1A1E21", border: "1px solid #2E353A", fontSize: 11 };

export default function Agents() {
  const [params, setParams] = useSearchParams();
  const agents = useResource((s) => api.agents(s), [], 15000);
  const items = agents.data?.items ?? [];
  const selectedId = params.get("agent") ?? items[0]?.agent_id;
  const repos = new Set(items.flatMap((a) => a.repositories));

  return (
    <div className="flex min-w-[1100px] flex-col gap-3">
      <div className="grid grid-cols-5 gap-3">
        <Kpi label="Monitored agents" value={items.length} caption={`${items.filter((a) => a.status === "suspended").length} suspended`} />
        <Kpi label="Active now" value={items.filter((a) => a.active).length} caption="event in the last hour" />
        <Kpi label="High risk" value={items.filter((a) => a.risk_score >= 70).length} tone={items.some((a) => a.risk_score >= 70) ? "text-severity-critical" : undefined} caption="risk ≥ 70 from open alerts" />
        <Kpi label="Repositories" value={repos.size} caption="with agent activity" />
        <Kpi label="Events (24 h)" value={items.reduce((n, a) => n + a.events_24h, 0)} caption="simulated telemetry in v0.1" />
      </div>
      <ErrorBanner error={agents.error} />

      <div className="grid grid-cols-[minmax(0,1fr)_420px] items-start gap-3">
        <section className="overflow-hidden rounded-card border border-border-subtle bg-bg-surface">
          <table className="w-full table-fixed text-left">
            <thead className="border-b border-border-subtle text-caption uppercase tracking-wide text-text-muted">
              <tr className="[&>th]:px-3 [&>th]:py-2.5 [&>th]:font-normal">
                <th>Agent</th><th className="w-[170px]">Repositories</th><th className="w-[80px]">State</th><th className="w-[100px]">Last seen</th>
                <th className="w-[80px]">Events 24 h</th><th className="w-[90px]">Open alerts</th><th className="w-[120px]">Risk</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.agent_id} onClick={() => setParams({ agent: a.agent_id }, { replace: true })}
                  className={`h-[56px] cursor-pointer border-b border-border-subtle last:border-0 hover:bg-bg-raised [&>td]:px-3 ${a.agent_id === selectedId ? "bg-accent-teal-soft/50" : ""}`}>
                  <td className="min-w-0">
                    <div className="font-mono text-mono text-text-primary">{a.agent_id}</div>
                    <div className="truncate text-caption text-text-muted">{a.name}{a.version ? ` ${a.version}` : ""}{a.vendor ? ` · ${a.vendor}` : ""}</div>
                  </td>
                  <td className="truncate text-caption text-text-secondary" title={a.repositories.join(", ")}>{a.repositories.join(", ") || "—"}</td>
                  <td>
                    <span className={`flex items-center gap-1.5 text-caption ${a.active ? "text-accent-green" : "text-text-muted"}`}>
                      <span className={`h-1.5 w-1.5 rounded-pill ${a.active ? "bg-accent-green" : "bg-text-muted"}`} />{a.active ? "Active" : "Idle"}
                    </span>
                    {a.status === "suspended" && <span className="text-caption text-severity-critical">Suspended</span>}
                  </td>
                  <td className="text-caption text-text-muted">{a.last_seen ? timeAgo(a.last_seen) : "—"}</td>
                  <td className="text-body text-text-primary">{a.events_24h}</td>
                  <td>
                    <Link to={`/alerts?agent=${a.agent_id}`} onClick={(e) => e.stopPropagation()} className="text-body text-text-primary hover:text-accent-teal">
                      {a.open_alerts}{a.critical_open > 0 && <span className="text-caption text-severity-critical"> · {a.critical_open} crit.</span>}
                    </Link>
                  </td>
                  <td><RiskBar score={a.risk_score} width={48} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {agents.loading && !agents.data && <Loading />}
          {agents.data && !items.length && <div className="py-10"><EmptyState message="No agents yet" hint="Replay the demo or ingest telemetry; agents register on their first event." /></div>}
        </section>

        {selectedId ? <Profile agentId={selectedId} onChange={agents.reload} /> : null}
      </div>
    </div>
  );
}

function Profile({ agentId, onChange }: { agentId: string; onChange: () => void }) {
  const p = useResource((s) => api.agent(agentId, s), [agentId], 15000);
  const [dialog, setDialog] = useState(false);
  if (!p.data) return p.error ? <ErrorBanner error={p.error} /> : <Loading />;
  const a = p.data;
  return (
    <Panel title={<span className="font-mono">{a.agent_id}</span>} icon={Bot}>
      <div className="flex items-start justify-between">
        <div>
          <div className="text-body text-text-primary">{a.name} {a.version}</div>
          <div className="text-caption text-text-muted">
            First seen {formatDateTime(a.first_seen)} · {a.sessions} session{a.sessions === 1 ? "" : "s"} · users {a.users.join(", ") || "—"}
          </div>
        </div>
        <div className="text-right">
          <div className="text-display" style={{ color: riskColor(a.risk_score) }}>{a.risk_score}</div>
          <div className="text-caption text-text-muted">risk score</div>
        </div>
      </div>
      <p className="mt-1 text-caption text-text-muted">{a.risk_definition}{a.top_category ? ` Top open category: ${CATEGORY_LABEL[a.top_category] ?? a.top_category}.` : ""}</p>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">Risk, last 7 days (highest alert raised per day)</p>
      <div className="h-[90px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={a.risk_trend}>
            <XAxis dataKey="date" tickFormatter={(d: string) => d.slice(5)} tick={{ fill: "#626C72", fontSize: 10 }} axisLine={false} tickLine={false} />
            <YAxis domain={[0, 100]} hide />
            <Tooltip contentStyle={TOOLTIP} cursor={{ fill: "#1A1E21" }} />
            <Bar isAnimationActive={false} dataKey="risk" fill="#E5484D" radius={[2, 2, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">Activity by event type (all time)</p>
      <ul className="flex flex-col gap-1">
        {a.activity.map((x) => {
          const max = a.activity[0]?.count || 1;
          return (
            <li key={x.event_type} className="grid grid-cols-[100px_1fr_32px] items-center gap-2 text-caption">
              <span className="text-text-secondary">{EVENT_TYPE_LABEL[x.event_type] ?? x.event_type}</span>
              <span className="h-1.5 overflow-hidden rounded-pill bg-border-subtle"><span className="block h-full rounded-pill bg-accent-teal" style={{ width: `${(x.count / max) * 100}%` }} /></span>
              <span className="text-right text-text-primary">{x.count}</span>
            </li>
          );
        })}
      </ul>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">Open alerts · {a.alerts.length}</p>
      {a.alerts.length ? (
        <ul className="flex flex-col gap-1">
          {a.alerts.map((al) => (
            <li key={al.alert_id}>
              <Link to={`/alerts/${al.alert_id}`} className="flex items-center gap-2 rounded-card px-1.5 py-1 hover:bg-bg-raised">
                <SeverityBadge severity={al.severity} />
                <span className="truncate text-label text-text-primary">{al.title}</span>
                <span className="ml-auto"><StatusPill status={al.status} /></span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="flex items-center gap-1.5 text-caption text-text-muted"><TriangleAlert className="h-3.5 w-3.5" /> No open alerts</p>
      )}

      <div className="mt-4 flex gap-2">
        <Link to={`/hunting?hq=${encodeURIComponent(`agent:${a.agent_id}`)}`}
          className="inline-flex h-9 items-center gap-1.5 rounded-card border border-border-strong px-3 text-label text-text-primary hover:bg-bg-raised">
          <Crosshair className="h-4 w-4" /> Hunt this agent
        </Link>
        {a.status === "suspended" ? (
          <Button icon={Play} onClick={() => setDialog(true)}>Resume agent</Button>
        ) : (
          <Button icon={Ban} variant="danger" onClick={() => setDialog(true)}>Suspend agent</Button>
        )}
      </div>
      {a.status === "suspended" && (
        <p className="mt-2 text-caption text-severity-critical">Suspended in AgentSentinel. Simulated in v0.1: the agent itself is not stopped.</p>
      )}
      <SuspendDialog agentId={a.agent_id} suspend={a.status !== "suspended"} open={dialog} onClose={() => setDialog(false)}
        onDone={() => { setDialog(false); p.reload(); onChange(); }} />
    </Panel>
  );
}

function SuspendDialog({ agentId, suspend, open, onClose, onDone }: { agentId: string; suspend: boolean; open: boolean; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (open) {
      setReason("");
      setError(null);
    }
  }, [open]);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.updateAgent(agentId, { status: suspend ? "suspended" : "active", reason: reason.trim(), actor: getActor() });
      onDone();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={`${suspend ? "Suspend" : "Resume"} ${agentId}`} open={open} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant={suspend ? "danger" : "primary"} busy={busy} disabled={reason.trim().length < 3} onClick={submit}>{suspend ? "Suspend" : "Resume"}</Button></>}>
      <p className="text-caption text-text-secondary">
        {suspend
          ? "Marks the agent as suspended in the console and audit trail. v0.1 has no control channel to real agents, so this is simulated: the agent keeps running and its telemetry is still analysed."
          : "Marks the agent as active again."}
      </p>
      <FieldLabel>Reason (recorded in the audit trail)</FieldLabel>
      <TextArea label="Reason" value={reason} onChange={setReason} placeholder={suspend ? "Why suspend this agent?" : "Why is it safe to resume?"} />
      <ErrorBanner error={error} />
    </Dialog>
  );
}
