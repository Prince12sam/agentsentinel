import { BarChart3, Download, FileText, Gauge, Grid2x2, ShieldAlert, Tags, Timer } from "lucide-react";
import { useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

import { EmptyState } from "@/components/ui/EmptyState";
import { Button, ErrorBanner, Kpi, Loading, Panel, Select } from "@/components/ui/controls";
import { SEVERITY_COLOR } from "@/components/ui/SeverityBadge";
import { usePeriod } from "@/hooks/usePeriod";
import { useResource } from "@/hooks/useResource";
import { downloadCsv } from "@/lib/csv";
import { CATEGORY_LABEL, formatDuration, formatPct } from "@/lib/format";
import { api } from "@/services/api";
import type { ReportMetrics } from "@/types/api";

const TOOLTIP = { background: "#1A1E21", border: "1px solid #2E353A", fontSize: 11 };
const SEVS = ["critical", "high", "medium", "low"] as const;

export default function Reports() {
  const period = usePeriod();
  const [repository, setRepository] = useState("all");
  const [agent, setAgent] = useState("all");
  const interval = period.key === "30d" ? "week" : "day";
  const report = useResource(
    (s) => api.report(period.resolve(), { repository: repository === "all" ? undefined : repository, agent_id: agent === "all" ? undefined : agent, interval }, s),
    [period.key, repository, agent],
    30000,
  );
  const agents = useResource((s) => api.agents(s), []);
  const repos = [...new Set((agents.data?.items ?? []).flatMap((a) => a.repositories))].sort();
  const r = report.data;

  return (
    <div className="flex min-w-[1100px] flex-col gap-3 print:min-w-0">
      <div className="flex items-center gap-2 print:hidden">
        <span className="text-label text-text-secondary">Period: {period.key} (header)</span>
        <Select label="Repository" value={repository} onChange={setRepository} options={[{ value: "all", label: "All" }, ...repos.map((x) => ({ value: x, label: x }))]} />
        <Select label="Agent" value={agent} onChange={setAgent} options={[{ value: "all", label: "All" }, ...(agents.data?.items ?? []).map((a) => ({ value: a.agent_id, label: a.agent_id }))]} />
        <div className="ml-auto flex gap-2">
          <Button icon={Download} disabled={!r} onClick={() => r && exportCsv(r, period.key)}>Export CSV</Button>
          <Button icon={FileText} disabled={!r} onClick={() => window.print()} title="Opens the print dialog; choose “Save as PDF”">Export PDF report</Button>
        </div>
      </div>
      <ErrorBanner error={report.error} />
      {!r ? <Loading /> : <Body r={r} />}
    </div>
  );
}

function Body({ r }: { r: ReportMetrics }) {
  const k = r.kpis;
  const sev = r.alerts_over_time.series;
  const timeData = r.alerts_over_time.buckets.map((b, i) => ({
    bucket: b.slice(5, 10),
    ...Object.fromEntries(sev.map((s) => [s.key, s.points[i]?.[1] ?? 0])),
  }));
  const categories = Object.entries(r.by_category);
  const catMax = Math.max(1, ...categories.map(([, n]) => n));
  return (
    <>
      <div className="grid grid-cols-6 gap-3">
        <Kpi label="MTTD" value={formatDuration(k.mttd_seconds)} caption="ingest → alert" />
        <Kpi label="MTTA (critical)" value={formatDuration(k.mtta_critical_seconds)} caption={`all: ${formatDuration(k.mtta_seconds)} · target 15 min`} />
        <Kpi label="MTTR" value={formatDuration(k.mttr_seconds)} caption={`${k.resolved} resolved`} />
        <Kpi label="SLA compliance" value={formatPct(k.sla_compliance)} caption={`acknowledge · target ${formatPct(r.sla.acknowledge.target)}`}
          tone={k.sla_compliance != null && k.sla_compliance < r.sla.acknowledge.target ? "text-severity-high" : undefined} />
        <Kpi label="Automated containment" value={formatPct(k.automated_containment_rate)} caption="critical contained by system (M5)" />
        <Kpi label="False-positive rate" value={formatPct(k.false_positive_rate)} caption={`review above ${formatPct(r.fp_review_threshold)}`} />
      </div>

      <div className="grid grid-cols-3 gap-3">
        <Panel title={`Alerts by severity, per ${r.alerts_over_time.interval}`} icon={BarChart3} className="col-span-2">
          <div className="h-[200px]">
            {r.alerts ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={timeData}>
                  <XAxis dataKey="bucket" tick={{ fill: "#626C72", fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} tick={{ fill: "#626C72", fontSize: 10 }} axisLine={false} tickLine={false} width={24} />
                  <Tooltip contentStyle={TOOLTIP} cursor={{ fill: "#1A1E21" }} />
                  {SEVS.map((s) => <Bar isAnimationActive={false} key={s} dataKey={s} stackId="a" fill={SEVERITY_COLOR[s]} />)}
                </BarChart>
              </ResponsiveContainer>
            ) : <EmptyState />}
          </div>
          <p className="text-caption text-text-muted">{r.alerts} alerts · {SEVS.map((s) => `${r.by_severity[s] ?? 0} ${s}`).join(" · ")}</p>
        </Panel>
        <Panel title="Alerts by category" icon={Tags}>
          {categories.length ? (
            <ul className="flex flex-col gap-2">
              {categories.map(([c, n]) => (
                <li key={c} className="grid grid-cols-[130px_1fr_24px] items-center gap-2 text-caption">
                  <span className="truncate text-text-secondary">{CATEGORY_LABEL[c] ?? c}</span>
                  <span className="h-1.5 overflow-hidden rounded-pill bg-border-subtle"><span className="block h-full rounded-pill bg-accent-teal" style={{ width: `${(n / catMax) * 100}%` }} /></span>
                  <span className="text-right text-text-primary">{n}</span>
                </li>
              ))}
            </ul>
          ) : <EmptyState />}
        </Panel>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <Panel title="False-positive rate by rule" icon={Gauge}>
          <ul className="flex flex-col gap-2">
            {r.false_positive_by_rule.map((x) => (
              <li key={x.rule_id} className="grid grid-cols-[60px_1fr_64px] items-center gap-2 text-caption">
                <span className="font-mono text-accent-teal">{x.rule_id}</span>
                <span className="relative h-1.5 rounded-pill bg-border-subtle">
                  <span className="absolute inset-y-0 left-0 rounded-pill" style={{ width: `${(x.rate ?? 0) * 100}%`, background: (x.rate ?? 0) > r.fp_review_threshold ? "#F2B23A" : "#1FC7A8" }} />
                  <span className="absolute -inset-y-1 w-px bg-severity-medium" style={{ left: `${r.fp_review_threshold * 100}%` }} title="Review threshold" />
                </span>
                <span className="text-right text-text-primary">{x.rate == null ? `— (${x.alerts})` : `${formatPct(x.rate)} of ${x.resolved}`}</span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-caption text-text-muted">Amber line: {formatPct(r.fp_review_threshold)} weekly review threshold. Only resolved alerts count.</p>
        </Panel>

        <Panel title="SLA compliance" icon={Timer}>
          <table className="w-full text-left text-caption">
            <thead className="text-text-muted"><tr><th className="font-normal">Severity</th><th className="font-normal">Acknowledge</th><th className="font-normal">Contain</th></tr></thead>
            <tbody className="[&>tr]:border-t [&>tr]:border-border-subtle [&_td]:py-1.5">
              {SEVS.map((s) => {
                const a = r.sla.acknowledge.by_severity[s];
                const c = r.sla.contain.by_severity[s];
                const cell = (x: typeof a) => x.target_seconds == null ? <span className="text-text-muted">no target</span> : (
                  <span title={`${x.met} met · ${x.breached} breached · ${x.pending} pending · target ${formatDuration(x.target_seconds)}`}>
                    <span className={x.compliance != null && x.compliance < r.sla.acknowledge.target ? "text-severity-high" : "text-text-primary"}>{formatPct(x.compliance)}</span>
                    <span className="text-text-muted"> · {formatDuration(x.target_seconds)}{x.pending ? ` · ${x.pending} pending` : ""}</span>
                  </span>
                );
                return <tr key={s}><td className="capitalize text-text-secondary">{s}</td><td>{cell(a)}</td><td>{cell(c)}</td></tr>;
              })}
            </tbody>
          </table>
          <p className="mt-2 text-caption text-text-muted">Acknowledged = first analyst action (status change or assignment; automation does not count); contained = first move to Contained or Resolved, automatic or by hand. Target {formatPct(r.sla.acknowledge.target)}.</p>
        </Panel>

        <Panel title="Response actions" icon={ShieldAlert}>
          {r.response_actions.length ? (
            <ul className="flex flex-col gap-1 text-caption">
              {r.response_actions.map((x) => (
                <li key={`${x.action}-${x.status}`} className="flex justify-between"><span className="font-mono text-text-primary">{x.action}</span><span className="text-text-secondary">{x.status} · {x.count}</span></li>
              ))}
            </ul>
          ) : <EmptyState message="No response actions in this period" hint="Automated response ships in milestone 5." />}
        </Panel>
      </div>

      <Panel title="Coverage by tactic" icon={Grid2x2}>
        <table className="w-full table-fixed text-left text-caption">
          <thead className="text-text-muted"><tr className="[&>th]:py-1.5 [&>th]:font-normal"><th className="w-[180px]">Tactic</th><th className="w-[200px]">Rules</th><th>Techniques (ATT&amp;CK v20 · ATLAS 5.6.0)</th><th className="w-[80px] text-right">Alerts</th></tr></thead>
          <tbody className="[&>tr]:border-t [&>tr]:border-border-subtle [&_td]:py-1.5">
            {r.coverage_by_tactic.map((t) => (
              <tr key={t.tactic}>
                <td className="text-text-primary">{t.tactic}</td>
                <td className="font-mono text-accent-teal">{t.rules.join(" ")}</td>
                <td className="truncate font-mono text-text-secondary" title={t.techniques.join(", ")}>{t.techniques.join("  ")}</td>
                <td className="text-right text-text-primary">{t.alerts}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );
}

function exportCsv(r: ReportMetrics, period: string) {
  const k = r.kpis;
  const rows: (string | number | null)[][] = [
    ["kpi", "mttd_seconds", k.mttd_seconds], ["kpi", "mtta_seconds", k.mtta_seconds], ["kpi", "mtta_critical_seconds", k.mtta_critical_seconds],
    ["kpi", "mttr_seconds", k.mttr_seconds], ["kpi", "sla_compliance", k.sla_compliance], ["kpi", "automated_containment_rate", k.automated_containment_rate],
    ["kpi", "false_positive_rate", k.false_positive_rate],
    ...Object.entries(r.by_severity).map(([s, n]) => ["alerts_by_severity", s, n]),
    ...Object.entries(r.by_category).map(([c, n]) => ["alerts_by_category", c, n]),
    ...r.false_positive_by_rule.map((x) => ["fp_rate_by_rule", x.rule_id, x.rate]),
    ...SEVS.flatMap((s) => [["sla_acknowledge", s, r.sla.acknowledge.by_severity[s].compliance], ["sla_contain", s, r.sla.contain.by_severity[s].compliance]]),
    ...r.coverage_by_tactic.map((t) => ["coverage_by_tactic", t.tactic, t.alerts]),
  ];
  downloadCsv(`agentsentinel-report-${period}-${new Date().toISOString().slice(0, 10)}.csv`, ["section", "key", "value"], rows);
}
