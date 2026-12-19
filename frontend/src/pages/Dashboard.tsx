import { useState } from "react";
import { Link } from "react-router-dom";
import { Area, AreaChart, Line, LineChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import {
  Activity,
  Bot,
  Filter,
  Grid2x2,
  PieChart as PieIcon,
  RefreshCw,
  ShieldCheck,
  Timer,
  TrendingUp,
  TriangleAlert,
} from "lucide-react";

import { Card } from "@/components/ui/Card";
import { Donut } from "@/components/ui/Donut";
import { EmptyState } from "@/components/ui/EmptyState";
import { SEVERITY_COLOR, STATUS_COLOR, SeverityBadge, StatusPill } from "@/components/ui/SeverityBadge";
import { usePeriod } from "@/hooks/usePeriod";
import { usePolling } from "@/hooks/usePolling";
import { RiskBar } from "@/components/ui/controls";
import { CATEGORY_LABEL, formatCount, formatDuration, formatPct, timeAgo } from "@/lib/format";
import { api } from "@/services/api";
import type { AlertStatus, DashboardSummary } from "@/types/api";

/**
 * Dashboard — Figma frame 4:2. Grid: 4 × 320 px columns, 12 px gutters; top band 532 px, bottom row 252 px.
 * Every value comes from the API, and every count links to the filtered list behind it.
 */
export default function Dashboard() {
  const period = usePeriod();
  const current = usePolling((s) => api.summary(period.resolve(), s), [period.key]);
  const previous = usePolling(
    (s) => {
      const { start, end } = period.resolve();
      const span = end.getTime() - start.getTime();
      return api.summary(
        { from: new Date(start.getTime() - span).toISOString(), to: start.toISOString() },
        s,
      );
    },
    [period.key],
    30000,
  );
  const d = current.data;

  if (current.error && !d) {
    return (
      <div className="flex h-full items-center justify-center">
        <EmptyState
          message="Cannot reach the AgentSentinel API"
          hint={`${current.error.message}. Check that the backend is running on port 8000.`}
        />
      </div>
    );
  }

  return (
    <div className="flex min-w-[1000px] flex-col gap-3">
      <div className="grid h-[532px] grid-cols-4 gap-3">
        <div className="flex flex-col gap-3">
          <AlertDistribution d={d} className="h-[220px]" />
          <AgentRisk />
        </div>

        <div className="col-span-2 flex flex-col gap-3">
          <SecurityOverview d={d} prev={previous.data} periodLabel={period.key} />
          <div className="grid flex-1 grid-cols-2 gap-3">
            <DetectionPipeline d={d} />
            <MitreCoverage />
          </div>
        </div>

        <div className="flex flex-col gap-3">
          <LatestThreats />
          <MonitoredAgents d={d} className="flex-1" />
        </div>
      </div>

      <div className="grid h-[252px] grid-cols-4 gap-3">
        <SlaStatus />
        <RemediationStatus d={d} />
        <MttrTrend d={d} />
        <AlertTrend />
      </div>
    </div>
  );
}

/* --------------------------------------------------------------------------- panels */

type Props = { d: DashboardSummary | null; className?: string };

function AlertDistribution({ d, className }: Props) {
  const categories = Object.entries(d?.by_category ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <Card title="Alert Distribution" icon={PieIcon} className={className}>
      <div className="flex flex-1 items-center gap-4">
        <Donut
          label="Alerts"
          size={136}
          segments={(["critical", "high", "medium", "low"] as const).map((k) => ({
            key: k,
            value: d?.alerts[k] ?? 0,
            color: SEVERITY_COLOR[k],
          }))}
        />
        <div className="flex min-w-0 flex-1 flex-col self-stretch">
          <p className="mb-1 text-caption uppercase tracking-wide text-text-muted">By threat category</p>
          {categories.length ? (
            <ul className="flex flex-col gap-1">
              {categories.slice(0, 6).map(([k, v]) => (
                <li key={k}>
                  <Link to={`/alerts?category=${k}&status=all`} className="flex justify-between text-caption text-text-secondary hover:text-accent-teal">
                    <span className="truncate">{CATEGORY_LABEL[k] ?? k}</span>
                    <span className="text-text-primary">{v}</span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-caption text-text-muted">No data in this period</p>
          )}
        </div>
      </div>
    </Card>
  );
}

function SecurityOverview({
  d,
  prev,
  periodLabel,
}: {
  d: DashboardSummary | null;
  prev: DashboardSummary | null;
  periodLabel: string;
}) {
  const kpis = [
    { key: "critical", label: "Critical alerts", bar: "bg-severity-critical" },
    { key: "high", label: "High alerts", bar: "bg-severity-high" },
    { key: "medium", label: "Medium alerts", bar: "bg-severity-medium" },
    { key: "total", label: "Total alerts", bar: "bg-accent-teal" },
  ] as const;
  return (
    <Card title="Security Overview" icon={ShieldCheck} className="h-[136px]">
      <div className="grid flex-1 grid-cols-4">
        {kpis.map((k, i) => {
          const value = d?.alerts[k.key] ?? 0;
          let caption: string;
          if (k.key === "total") {
            caption = d ? `${d.rules.triggered} of ${d.rules.enabled} rules triggered` : "—";
          } else if (prev) {
            const delta = value - prev.alerts[k.key];
            caption = `${delta > 0 ? "▲" : delta < 0 ? "▼" : "•"} ${Math.abs(delta)} vs prev. ${periodLabel}`;
          } else {
            caption = "—";
          }
          return (
            <div key={k.key} className={`flex gap-3 ${i ? "border-l border-border-subtle pl-4" : ""}`}>
              <span className={`w-[3px] rounded-pill ${k.bar}`} aria-hidden />
              <div>
                <Link
                  to={k.key === "total" ? "/alerts?status=all" : `/alerts?severity=${k.key}&status=all`}
                  className="text-metric text-text-primary hover:text-accent-teal"
                >
                  {formatCount(value)}
                </Link>
                <div className="text-label text-text-secondary">{k.label}</div>
                <div className="text-caption text-text-muted">{caption}</div>
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

function DetectionPipeline({ d }: Props) {
  const stages = [
    { label: "Events ingested", value: d?.events_ingested ?? 0 },
    { label: "Findings", value: d?.findings ?? 0 },
    { label: "Alerts raised", value: d?.alerts.total ?? 0 },
    { label: "Contained / resolved", value: (d?.by_status.contained ?? 0) + (d?.by_status.resolved ?? 0) },
  ];
  return (
    <Card title="Detection Pipeline" icon={Filter}>
      <div
        className="relative mx-auto flex w-[86%] flex-1 flex-col bg-accent-teal-soft"
        style={{ clipPath: "polygon(0 0, 100% 0, 72% 100%, 28% 100%)" }}
      >
        {stages.map((s, i) => (
          <div
            key={s.label}
            className={`flex flex-1 flex-col items-center justify-center ${i ? "border-t border-accent-teal/30" : ""}`}
          >
            <span className="text-title text-text-primary">{formatCount(s.value)}</span>
            <span className="text-caption text-text-secondary">{s.label}</span>
          </div>
        ))}
      </div>
      <p className="mt-2 text-caption text-text-muted">
        <span className="font-mono text-accent-teal">MTTD {formatDuration(d?.mttd_seconds)}</span>
        {"  "}Synchronous detection · {d?.rules.enabled ?? 0} rules active
      </p>
    </Card>
  );
}

function MonitoredAgents({ d, className }: Props) {
  const stats = [
    { label: "Agents", value: d?.agents.monitored ?? 0, color: "text-text-primary" },
    { label: "Repositories", value: d?.repositories ?? 0, color: "text-text-primary" },
    { label: "High risk", value: d?.agents.high_risk ?? 0, color: d?.agents.high_risk ? "text-severity-critical" : "text-text-primary" },
  ];
  return (
    <Card title="Monitored Agents" icon={Bot} className={className}>
      <div className="flex gap-6">
        {stats.map((s) => (
          <div key={s.label}>
            <div className={`text-metric ${s.color}`}>{s.value}</div>
            <div className="text-caption text-text-muted">{s.label}</div>
          </div>
        ))}
      </div>
      <AgentsByName />
    </Card>
  );
}

function RemediationStatus({ d }: Props) {
  const order: AlertStatus[] = ["open", "investigating", "contained", "resolved"];
  return (
    <Card title="Remediation Status" icon={RefreshCw}>
      <div className="flex flex-1 items-center gap-5">
        <Donut
          label="Alerts"
          size={140}
          segments={order.map((k) => ({ key: k, value: d?.by_status[k] ?? 0, color: STATUS_COLOR[k] }))}
        />
        <ul className="flex flex-1 flex-col gap-3">
          {order.map((k) => (
            <li key={k}>
              <Link to={`/alerts?status=${k}`} className="flex items-center gap-2 text-label hover:text-accent-teal">
                <span className="h-0.5 w-3 rounded-pill" style={{ background: STATUS_COLOR[k] }} aria-hidden />
                <span className="flex-1 capitalize text-text-secondary">{k}</span>
                <span className="text-text-primary">{d?.by_status[k] ?? 0}</span>
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function LatestThreats() {
  const period = usePeriod();
  const { data } = usePolling((sig) => api.alerts({ period: period.resolve(), limit: 4, sort: "-created_at" }, sig), [
    period.key,
  ]);
  const items = data?.items ?? [];
  return (
    <Card
      title="Latest Threats"
      icon={TriangleAlert}
      className="h-[300px]"
      footer={
        items.length ? (
          <Link to="/alerts?status=all&sort=-created_at" className="text-label text-accent-teal hover:underline">
            View all {data?.total} alert{data?.total === 1 ? "" : "s"} in period →
          </Link>
        ) : undefined
      }
    >
      {items.length ? (
        <ul className="flex flex-col divide-y divide-border-subtle">
          {items.map((a) => (
            <li key={a.alert_id} className="py-2 first:pt-0">
              <Link to={`/alerts/${a.alert_id}`} className="flex flex-col gap-1 rounded-badge hover:bg-bg-raised">
              <div className="flex items-center gap-2">
                <SeverityBadge severity={a.severity} />
                <span className="truncate text-body text-text-primary" title={a.title}>
                  {a.title}
                </span>
              </div>
              <div className="flex items-center justify-between text-caption text-text-muted">
                <span className="truncate">
                  <span className="font-mono">{a.alert_id}</span> · {a.agent_id} · {a.repository} · {timeAgo(a.created_at)}
                </span>
                <StatusPill status={a.status} />
              </div>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState hint="New alerts appear here as soon as detections fire." />
      )}
    </Card>
  );
}

type Framework = "all" | "attack" | "atlas";

function MitreCoverage() {
  const period = usePeriod();
  const [framework, setFramework] = useState<Framework>("all");
  const { data } = usePolling((sig) => api.mitre(period.resolve(), sig), [period.key]);
  const rows = (data?.techniques ?? []).filter(
    (t) =>
      framework === "all" ||
      (framework === "attack" && t.framework === "MITRE ATT&CK") ||
      (framework === "atlas" && t.framework === "MITRE ATLAS"),
  );
  const tabs: [Framework, string][] = [
    ["all", "All"],
    ["attack", "ATT&CK"],
    ["atlas", "ATLAS"],
  ];
  return (
    <Card title="MITRE Coverage" icon={Grid2x2}>
      <div role="tablist" className="mb-2 flex w-fit rounded-badge border border-border-strong text-caption">
        {tabs.map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={framework === key}
            onClick={() => setFramework(key)}
            className={`rounded-badge px-2 py-1 ${
              framework === key ? "bg-accent-teal-soft text-accent-teal" : "text-text-secondary hover:text-text-primary"
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      <TableHead cols={["Technique", "", "Alerts"]} />
      {rows.length ? (
        <ul className="flex flex-col">
          {rows.slice(0, 7).map((t) => (
            <li
              key={t.technique_id}
              className="grid grid-cols-[96px_1fr_auto] items-center gap-2 border-b border-border-subtle py-1.5 text-caption"
              title={`${t.framework} · ${t.verified ? `checked against ${t.verified_against}` : "mapping not yet verified"}`}
            >
              <span className="font-mono text-accent-teal">{t.technique_id}</span>
              <span className="truncate text-text-secondary">{t.name}</span>
              <span className="text-text-primary">{t.alerts}</span>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState />
      )}
    </Card>
  );
}

/* --------------------------------------------------------------------------- bits */

function TableHead({ cols }: { cols: string[] }) {
  return (
    <div className="grid grid-cols-[1fr_1fr_auto] border-b border-border-subtle pb-1.5 text-caption text-text-muted">
      {cols.map((c, i) => (
        <span key={i} className={i === cols.length - 1 ? "text-right" : ""}>
          {c}
        </span>
      ))}
    </div>
  );
}

function Legend({ color, label }: { color: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className={`h-0.5 w-3 rounded-pill ${color}`} aria-hidden />
      {label}
    </span>
  );
}

/* --------------------------------------------------------------------------- milestone 4 panels */

const TOOLTIP = { background: "#1A1E21", border: "1px solid #2E353A", fontSize: 11 };
const dayLabel = (iso: string) => iso.slice(5, 10);

function AgentRisk() {
  const { data } = usePolling((s) => api.agents(s), []);
  const top = (data?.items ?? []).slice(0, 5);
  return (
    <Card title="Agent Risk Summary" icon={Bot} className="flex-1">
      <TableHead cols={["Agent", "Top category", "Risk"]} />
      {top.length ? (
        <ul className="flex flex-col">
          {top.map((a) => (
            <li key={a.agent_id}>
              <Link to={`/agents?agent=${a.agent_id}`} className="grid grid-cols-[1fr_1fr_auto] items-center gap-2 border-b border-border-subtle py-1.5 text-caption hover:bg-bg-raised">
                <span className="truncate font-mono text-text-primary">{a.agent_id}</span>
                <span className="truncate text-text-secondary">{a.top_category ? CATEGORY_LABEL[a.top_category] ?? a.top_category : "—"}</span>
                <RiskBar score={a.risk_score} width={40} />
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState hint="Agents appear with their first event." />
      )}
    </Card>
  );
}

function AgentsByName() {
  const { data } = usePolling((s) => api.agents(s), []);
  const counts = new Map<string, number>();
  for (const a of data?.items ?? []) counts.set(a.name, (counts.get(a.name) ?? 0) + 1);
  const rows = [...counts.entries()].sort((x, y) => y[1] - x[1]);
  if (!rows.length) return <EmptyState message="No agents yet" />;
  const max = rows[0][1];
  return (
    <ul className="mt-3 flex flex-col gap-1.5">
      {rows.map(([name, n]) => (
        <li key={name} className="grid grid-cols-[100px_1fr_20px] items-center gap-2 text-caption">
          <span className="truncate text-text-secondary">{name}</span>
          <span className="h-1.5 overflow-hidden rounded-pill bg-border-subtle"><span className="block h-full rounded-pill bg-accent-teal" style={{ width: `${(n / max) * 100}%` }} /></span>
          <span className="text-right text-text-primary">{n}</span>
        </li>
      ))}
    </ul>
  );
}

function SlaStatus() {
  const period = usePeriod();
  const { data } = usePolling((s) => api.report(period.resolve(), {}, s), [period.key], 30000);
  const ack = data?.sla.acknowledge;
  const contain = data?.sla.contain;
  return (
    <Card title="SLA Status" icon={Timer}>
      {ack && contain ? (
        <>
          <div className="flex items-baseline gap-2">
            <span className="text-metric text-text-primary">{formatPct(ack.compliance)}</span>
            <span className="text-caption text-text-muted">acknowledged in SLA · target {formatPct(ack.target)}</span>
          </div>
          <ul className="mt-2 flex flex-col gap-1.5">
            {(["critical", "high", "medium"] as const).map((s) => {
              const a = ack.by_severity[s];
              const c = contain.by_severity[s];
              return (
                <li key={s} className="grid grid-cols-[64px_1fr_1fr] gap-2 text-caption">
                  <span className="capitalize text-text-secondary">{s}</span>
                  <span className="text-text-primary" title={`${a.met} met · ${a.breached} breached · ${a.pending} pending`}>
                    ack {formatPct(a.compliance)} <span className="text-text-muted">≤ {formatDuration(a.target_seconds)}</span>
                  </span>
                  <span className="text-text-primary" title={`${c.met} met · ${c.breached} breached · ${c.pending} pending`}>
                    contain {formatPct(c.compliance)} <span className="text-text-muted">≤ {formatDuration(c.target_seconds)}</span>
                  </span>
                </li>
              );
            })}
          </ul>
          <Link to="/reports" className="mt-auto text-caption text-accent-teal hover:underline">SLA detail in Reports →</Link>
        </>
      ) : (
        <EmptyState />
      )}
    </Card>
  );
}

function MttrTrend({ d }: Props) {
  const period = usePeriod();
  const { data } = usePolling((s) => api.trends(period.resolve(), { metric: "mttr", interval: period.key === "24h" ? "hour" : "day" }, s), [period.key], 30000);
  const points = (data?.series[0]?.points ?? []).map(([b, v]) => ({ b: dayLabel(b), v: v == null ? null : Math.round(v / 60) }));
  const hasData = points.some((p) => p.v != null);
  return (
    <Card title="MTTR Trend" icon={TrendingUp}>
      <div className="flex items-baseline gap-2">
        <span className="text-metric text-text-primary">{formatDuration(d?.mttr_seconds)}</span>
        <span className="text-caption text-text-muted">avg. time to resolve · {period.key}</span>
      </div>
      {hasData ? (
        <div className="min-h-0 flex-1">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={points}>
              <XAxis dataKey="b" tick={{ fill: "#626C72", fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={24} />
              <Tooltip contentStyle={TOOLTIP} formatter={(v) => [`${v} min`, "MTTR"]} />
              <Area isAnimationActive={false} type="monotone" dataKey="v" stroke="#1FC7A8" fill="#0E3B35" connectNulls />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <EmptyState hint="Appears once alerts are resolved." />
      )}
    </Card>
  );
}

function AlertTrend() {
  const period = usePeriod();
  const interval = period.key === "24h" ? "hour" : "day";
  const opened = usePolling((s) => api.trends(period.resolve(), { metric: "alerts", interval }, s), [period.key], 30000);
  const resolved = usePolling((s) => api.trends(period.resolve(), { metric: "resolved", interval }, s), [period.key], 30000);
  const o = opened.data?.series[0]?.points ?? [];
  const r = resolved.data?.series[0]?.points ?? [];
  const points = o.map(([b, v], i) => ({ b: interval === "hour" ? b.slice(11, 16) : dayLabel(b), opened: v ?? 0, resolved: r[i]?.[1] ?? 0 }));
  return (
    <Card title="Alert Trend" icon={Activity}>
      <div className="flex gap-4 text-caption text-text-secondary">
        <Legend color="bg-accent-teal" label="Alerts opened" />
        <Legend color="bg-accent-green" label="Alerts resolved" />
      </div>
      {points.some((p) => p.opened || p.resolved) ? (
        <div className="min-h-0 flex-1">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={points}>
              <XAxis dataKey="b" tick={{ fill: "#626C72", fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={24} />
              <Tooltip contentStyle={TOOLTIP} />
              <Line isAnimationActive={false} type="monotone" dataKey="opened" stroke="#1FC7A8" dot={false} strokeWidth={2} />
              <Line isAnimationActive={false} type="monotone" dataKey="resolved" stroke="#3DC95C" dot={false} strokeWidth={2} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <EmptyState />
      )}
    </Card>
  );
}
