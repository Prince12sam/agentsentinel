import { History, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/ui/EmptyState";
import { Button, Dialog, ErrorBanner, FieldLabel, Kpi, Loading, Panel, TextArea, Toggle } from "@/components/ui/controls";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { getActor } from "@/hooks/useActor";
import { useResource } from "@/hooks/useResource";
import { CATEGORY_LABEL, formatDuration, formatPct, formatTime, timeAgo } from "@/lib/format";
import { api } from "@/services/api";
import type { Rule } from "@/types/api";

const FP_TUNE = 0.15;
const BANDS = [
  ["≥ 70", "Rule's default severity"],
  ["50–69", "One level lower"],
  ["30–49", "Two levels lower (minimum Low)"],
  ["< 30", "Finding only, no alert"],
];

export default function Rules() {
  const [params, setParams] = useSearchParams();
  const rules = useResource((s) => api.rules(s), [], 15000);
  const changes = useResource((s) => api.audit({ target_type: "rule", limit: 20 }, s), [rules.data]);
  const [toggling, setToggling] = useState<Rule | null>(null);
  const list = rules.data ?? [];
  const selectedId = params.get("rule") ?? list[0]?.rule_id;
  const selected = list.find((r) => r.rule_id === selectedId) ?? null;

  const enabled = list.filter((r) => r.enabled).length;
  const resolved = list.reduce((n, r) => n + r.resolved_alerts, 0);
  const fps = list.reduce((n, r) => n + r.false_positives, 0);
  const techniques = new Set(list.flatMap((r) => r.mitre_mapping.map((m) => m.technique_id))).size;

  return (
    <div className="flex min-w-[1100px] flex-col gap-3">
      <div className="grid grid-cols-5 gap-3">
        <Kpi label="Rules enabled" value={`${enabled} / ${list.length}`} caption="AS-001 … AS-006" />
        <Kpi label="Alerts raised" value={list.reduce((n, r) => n + r.alerts, 0)} caption={`${list.reduce((n, r) => n + r.open_alerts, 0)} not resolved`} />
        <Kpi label="False-positive rate" value={formatPct(resolved ? fps / resolved : null)} caption={resolved ? `${fps} of ${resolved} resolved` : "no resolved alerts yet"} />
        <Kpi label="Techniques covered" value={techniques} caption="ATT&CK v20 + ATLAS 5.6.0" />
        <Kpi label="Signals catalogued" value={list.reduce((n, r) => n + r.signals.length, 0)} caption={`${list.reduce((n, r) => n + r.signals.filter((s) => s.mitigation).length, 0)} are mitigations`} />
      </div>
      <ErrorBanner error={rules.error} />

      <div className="grid grid-cols-[minmax(0,1fr)_440px] items-start gap-3">
        <div className="flex min-w-0 flex-col gap-3">
          <section className="overflow-hidden rounded-card border border-border-subtle bg-bg-surface">
            <table className="w-full table-fixed text-left">
              <thead className="border-b border-border-subtle text-caption uppercase tracking-wide text-text-muted">
                <tr className="[&>th]:px-3 [&>th]:py-2.5 [&>th]:font-normal">
                  <th className="w-16">On</th><th>Rule</th><th className="w-[104px]">Default</th><th className="w-[80px]">Alerts</th>
                  <th className="w-[150px]">False positives</th><th className="w-[60px]">Ver.</th><th className="w-[100px]">Last hit</th>
                </tr>
              </thead>
              <tbody>
                {list.map((r) => (
                  <tr key={r.rule_id} onClick={() => setParams({ rule: r.rule_id }, { replace: true })}
                    className={`h-[60px] cursor-pointer border-b border-border-subtle last:border-0 hover:bg-bg-raised [&>td]:px-3 ${r.rule_id === selectedId ? "bg-accent-teal-soft/50" : ""}`}>
                    <td><Toggle on={r.enabled} label={`${r.enabled ? "Disable" : "Enable"} ${r.rule_id}`} onChange={() => setToggling(r)} /></td>
                    <td className="min-w-0">
                      <div className="truncate text-body text-text-primary"><span className="font-mono text-accent-teal">{r.rule_id}</span> {r.name}</div>
                      <div className="truncate text-caption text-text-muted" title={r.description}>{r.description}</div>
                    </td>
                    <td><SeverityBadge severity={r.default_severity} /></td>
                    <td>
                      <Link to={`/alerts?rule=${r.rule_id}&status=all`} onClick={(e) => e.stopPropagation()} className="text-body text-text-primary hover:text-accent-teal">{r.alerts}</Link>
                    </td>
                    <td><FpBar rate={r.false_positive_rate} n={r.resolved_alerts} /></td>
                    <td className="font-mono text-caption text-text-secondary">v{r.version}</td>
                    <td className="text-caption text-text-muted">{r.last_hit ? timeAgo(r.last_hit) : "never"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rules.loading && !rules.data && <Loading />}
          </section>

          <Panel title="Recent rule changes" icon={History}>
            {changes.data?.items.length ? (
              <ul className="flex flex-col divide-y divide-border-subtle">
                {changes.data.items.map((c) => (
                  <li key={c.audit_id} className="grid grid-cols-[90px_80px_130px_1fr] gap-3 py-2 text-caption">
                    <span className="font-mono text-text-muted">{formatTime(c.timestamp)}</span>
                    <span className="font-mono text-accent-teal">{c.target_id}</span>
                    <span className="text-text-primary">{c.details.enabled ? "Enabled" : "Disabled"} by {c.actor.replace("analyst:", "")}</span>
                    <span className="truncate text-text-secondary" title={String(c.details.reason ?? "")}>“{String(c.details.reason ?? "")}”</span>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState message="No rule changes recorded" hint="Every enable / disable is audited with the analyst and reason." />
            )}
          </Panel>
        </div>

        {selected ? <RuleDetail rule={selected} onToggle={() => setToggling(selected)} /> : <Loading />}
      </div>

      <ToggleDialog rule={toggling} onClose={() => setToggling(null)} onDone={() => { setToggling(null); rules.reload(); }} />
    </div>
  );
}

function FpBar({ rate, n }: { rate: number | null; n: number }) {
  if (rate == null) return <span className="text-caption text-text-muted">— no resolutions</span>;
  return (
    <span className="flex items-center gap-2" title={`${n} resolved alerts`}>
      <span className="h-1 w-16 overflow-hidden rounded-pill bg-border-subtle">
        <span className="block h-full rounded-pill" style={{ width: `${Math.max(2, rate * 100)}%`, background: rate > FP_TUNE ? "#F2B23A" : "#1FC7A8" }} />
      </span>
      <span className={`text-label ${rate > FP_TUNE ? "text-severity-medium" : "text-text-primary"}`}>{formatPct(rate)}</span>
    </span>
  );
}

function RuleDetail({ rule, onToggle }: { rule: Rule; onToggle: () => void }) {
  const max = Math.max(...rule.signals.map((s) => Math.abs(s.weight)), 10);
  return (
    <Panel title={<><span className="font-mono text-accent-teal">{rule.rule_id}</span> {rule.name}</>} icon={ShieldCheck}
      actions={<span className="flex items-center gap-2 text-caption text-text-secondary">{rule.enabled ? "Enabled" : "Disabled"}<Toggle on={rule.enabled} onChange={onToggle} label="Toggle rule" /></span>}>
      <p className="text-body text-text-secondary">{rule.description}</p>
      <dl className="mt-3 grid grid-cols-2 gap-2 text-caption">
        <div><dt className="text-text-muted">Default severity</dt><dd className="mt-0.5"><SeverityBadge severity={rule.default_severity} /></dd></div>
        <div><dt className="text-text-muted">Category</dt><dd className="text-text-primary">{CATEGORY_LABEL[rule.category] ?? rule.category}</dd></div>
        <div><dt className="text-text-muted">Event types</dt><dd className="font-mono text-text-primary">{rule.event_types.join(", ")}</dd></div>
        <div><dt className="text-text-muted">Correlation window</dt><dd className="text-text-primary">{formatDuration(rule.correlation_window_seconds)}</dd></div>
        <div><dt className="text-text-muted">Findings / alerts</dt><dd className="text-text-primary">{rule.findings} / {rule.alerts}</dd></div>
        <div><dt className="text-text-muted">Version</dt><dd className="text-text-primary">v{rule.version}</dd></div>
      </dl>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">Signals and weights (base 10)</p>
      <ul className="flex flex-col">
        {rule.signals.map((s) => (
          <li key={s.name} className="grid grid-cols-[1fr_auto] items-center gap-2 border-b border-border-subtle py-1.5">
            <div className="min-w-0">
              <div className={`truncate font-mono text-mono ${s.mitigation ? "text-accent-green" : "text-text-primary"}`}>{s.name}</div>
              <div className="truncate text-caption text-text-muted" title={s.description}>{s.description}</div>
            </div>
            <span className="flex items-center gap-2">
              <span className="h-1 w-12 overflow-hidden rounded-pill bg-border-subtle">
                <span className="block h-full" style={{ width: `${(Math.abs(s.weight) / max) * 100}%`, background: s.mitigation ? "#3DC95C" : "#1FC7A8" }} />
              </span>
              <span className={`w-8 text-right text-label ${s.mitigation ? "text-accent-green" : "text-text-primary"}`}>{s.weight > 0 ? `+${s.weight}` : s.weight}</span>
            </span>
          </li>
        ))}
      </ul>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">Severity bands (by confidence)</p>
      <ul className="grid grid-cols-2 gap-x-3 gap-y-1 text-caption">
        {BANDS.map(([k, v]) => <li key={k} className="contents"><span className="font-mono text-text-primary">{k}</span><span className="text-text-secondary">{v}</span></li>)}
      </ul>

      <p className="mb-1 mt-4 text-caption uppercase tracking-wide text-text-muted">MITRE techniques</p>
      <ul className="flex flex-col gap-1">
        {rule.mitre_mapping.map((m) => (
          <li key={m.technique_id} className="flex gap-2 text-caption">
            <span className="w-[100px] shrink-0 font-mono text-accent-teal">{m.technique_id}</span>
            <span className="truncate text-text-secondary">{m.name}</span>
          </li>
        ))}
      </ul>
      <p className="mt-3 flex items-center gap-1.5 text-caption text-text-muted">
        <SlidersHorizontal className="h-3.5 w-3.5" /> Tunable policy lives in <span className="font-mono">backend/app/detection/policy/*.yaml</span>; MITRE mappings checked against ATT&CK v20 and ATLAS 5.6.0.
      </p>
    </Panel>
  );
}

function ToggleDialog({ rule, onClose, onDone }: { rule: Rule | null; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    setReason("");
    setError(null);
  }, [rule?.rule_id]);
  if (!rule) return null;
  const enable = !rule.enabled;
  const submit = async () => {
    setBusy(true);
    try {
      await api.updateRule(rule.rule_id, { enabled: enable, reason, actor: getActor() });
      onDone();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title={`${enable ? "Enable" : "Disable"} ${rule.rule_id}`} open onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant={enable ? "primary" : "danger"} busy={busy} disabled={!reason.trim()} onClick={submit}>{enable ? "Enable" : "Disable"}</Button></>}>
      {!enable && <p className="text-body text-severity-medium">While disabled, {rule.name.toLowerCase()} is not detected. Existing alerts are kept.</p>}
      <FieldLabel>Reason (recorded in the audit trail)</FieldLabel>
      <TextArea label="Reason" value={reason} onChange={setReason} placeholder="e.g. Tuning false positives in infra-tools" />
      <ErrorBanner error={error} />
    </Dialog>
  );
}
