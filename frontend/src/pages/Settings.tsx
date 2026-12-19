import {
  Bell,
  CircleAlert,
  CircleCheck,
  Gauge,
  Link2,
  ListChecks,
  Plus,
  RotateCcw,
  ShieldCheck,
  Timer,
  Trash2,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { ACTION_LABEL } from "@/components/alerts/ResponseDialog";
import { EmptyState } from "@/components/ui/EmptyState";
import { Button, Checkbox, ErrorBanner, Loading, Panel, TextInput, Toggle } from "@/components/ui/controls";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { getActor } from "@/hooks/useActor";
import { useResource } from "@/hooks/useResource";
import { formatDateTime } from "@/lib/format";
import { api } from "@/services/api";
import type { ManualAction, PolicySeverity, ResponseActionName, SettingsPayload, SettingsSections } from "@/types/api";

type Section = keyof SettingsSections | "audit";
const NAV: { key: Section; label: string; icon: LucideIcon }[] = [
  { key: "detection", label: "Detection & scoring", icon: Gauge },
  { key: "sla", label: "SLA targets", icon: Timer },
  { key: "allowlists", label: "Allowlists", icon: ListChecks },
  { key: "response", label: "Response policy", icon: ShieldCheck },
  { key: "integrations", label: "Integrations", icon: Link2 },
  { key: "audit", label: "Audit log", icon: Bell },
];
const SEVERITIES: PolicySeverity[] = ["critical", "high", "medium", "low"];
const ACTIONS: ResponseActionName[] = ["quarantine_flag", "soc_webhook", "audit_log", "analyst_queue"];
const SECTIONS: (keyof SettingsSections)[] = ["detection", "sla", "allowlists", "response", "integrations"];

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export default function Settings() {
  const [params, setParams] = useSearchParams();
  const section = (params.get("section") as Section) ?? "detection";
  const res = useResource((s) => api.settings(s), []);
  const [draft, setDraft] = useState<SettingsSections | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  useEffect(() => {
    if (res.data && !draft) setDraft(structuredClone(res.data.sections));
  }, [res.data, draft]);

  const dirty = useMemo(
    () => (draft && res.data ? SECTIONS.filter((k) => !same(draft[k], res.data!.sections[k])) : []),
    [draft, res.data],
  );

  if (!res.data || !draft) return res.error ? <ErrorBanner error={res.error} /> : <Loading label="Loading settings" />;
  const data: SettingsPayload = res.data;
  const set = <K extends keyof SettingsSections>(k: K, v: SettingsSections[K]) => {
    setSaved(null);
    setDraft({ ...draft, [k]: v });
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      let latest: SettingsPayload | null = null;
      for (const k of dirty) latest = await api.saveSettings(k, draft[k] as never, getActor());
      if (latest) setDraft(structuredClone(latest.sections));
      setSaved(`Saved ${dirty.length} section${dirty.length === 1 ? "" : "s"}; recorded in the audit log`);
      res.reload();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-[1240px] min-w-[1000px] flex-col gap-3 pb-20">
      <div className="grid grid-cols-[220px_minmax(0,1fr)] items-start gap-3">
        <nav aria-label="Settings sections" className="flex flex-col gap-0.5 rounded-card border border-border-subtle bg-bg-surface p-2">
          {NAV.map(({ key, label, icon: Icon }) => (
            <button key={key} type="button" onClick={() => setParams({ section: key }, { replace: true })}
              className={`flex h-9 items-center gap-2 rounded-card px-2.5 text-left text-label ${section === key ? "bg-accent-teal-soft text-accent-teal" : "text-text-secondary hover:bg-bg-raised hover:text-text-primary"}`}>
              <Icon className="h-4 w-4" aria-hidden />
              <span className="flex-1">{label}</span>
              {dirty.includes(key as keyof SettingsSections) && <span className="h-1.5 w-1.5 rounded-pill bg-severity-medium" aria-label="unsaved changes" />}
            </button>
          ))}
        </nav>

        <div className="flex min-w-0 flex-col gap-3">
          <ErrorBanner error={error} />
          {section === "detection" && <Detection v={draft.detection} d={data.defaults.detection} set={(v) => set("detection", v)} />}
          {section === "sla" && <Sla v={draft.sla} d={data.defaults.sla} set={(v) => set("sla", v)} />}
          {section === "allowlists" && <Allowlists v={draft.allowlists} d={data.defaults.allowlists} set={(v) => set("allowlists", v)} />}
          {section === "response" && <ResponsePolicy v={draft.response} d={data.defaults.response} set={(v) => set("response", v)} root={data.environment.quarantine_root} />}
          {section === "integrations" && <Integrations v={draft.integrations} set={(v) => set("integrations", v)} env={data.environment} />}
          {section === "audit" && <AuditSection />}
        </div>
      </div>

      {(dirty.length > 0 || saved) && (
        <div className="fixed inset-x-0 bottom-0 z-20 border-t border-border-strong bg-bg-surface/95 px-6 py-3 backdrop-blur print:hidden">
          <div className="mx-auto flex max-w-[1240px] items-center gap-3">
            {dirty.length ? (
              <>
                <CircleAlert className="h-4 w-4 text-severity-medium" aria-hidden />
                <span className="flex-1 text-label text-text-primary">
                  {dirty.length} unsaved section{dirty.length === 1 ? "" : "s"}: {dirty.map((k) => NAV.find((n) => n.key === k)!.label).join(", ")}
                  <span className="text-text-muted"> · saved as analyst:{getActor()} with before/after values in the audit log</span>
                </span>
                <Button onClick={() => setDraft(structuredClone(data.sections))} disabled={busy}>Discard</Button>
                <Button variant="primary" busy={busy} onClick={save}>Save changes</Button>
              </>
            ) : (
              <>
                <CircleCheck className="h-4 w-4 text-accent-green" aria-hidden />
                <span className="flex-1 text-label text-text-primary">{saved}</span>
                <Link to="/settings?section=audit" onClick={() => setSaved(null)} className="text-label text-accent-teal hover:underline">View audit log</Link>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/* --------------------------------------------------------------------------- shared */

function Row({ label, hint, children }: { label: string; hint?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_320px] items-center gap-6 border-b border-border-subtle py-3 last:border-0">
      <div>
        <div className="text-label text-text-primary">{label}</div>
        {hint && <div className="text-caption text-text-muted">{hint}</div>}
      </div>
      <div className="flex items-center justify-end gap-2">{children}</div>
    </div>
  );
}

function NumberInput({ value, onChange, min, max, step = 1, label, suffix, width = 96 }: { value: number; onChange: (n: number) => void; min: number; max: number; step?: number; label: string; suffix?: string; width?: number }) {
  return (
    <span className="flex items-center gap-1.5">
      <input type="number" aria-label={label} value={value} min={min} max={max} step={step} style={{ width }}
        onChange={(e) => onChange(e.target.value === "" ? min : Number(e.target.value))}
        className={`h-9 rounded-card border bg-bg-raised px-2.5 text-right text-body text-text-primary focus:border-accent-teal focus:outline-none ${value < min || value > max ? "border-severity-critical" : "border-border-strong"}`} />
      {suffix && <span className="text-caption text-text-muted">{suffix}</span>}
    </span>
  );
}

function ResetLink({ onClick, show }: { onClick: () => void; show: boolean }) {
  if (!show) return null;
  return (
    <Button size="sm" icon={RotateCcw} onClick={onClick}>Reset to defaults</Button>
  );
}

/* --------------------------------------------------------------------------- detection */

function Detection({ v, d, set }: { v: SettingsSections["detection"]; d: SettingsSections["detection"]; set: (v: SettingsSections["detection"]) => void }) {
  return (
    <Panel title="Detection & scoring" icon={Gauge} actions={<ResetLink show={!same(v, d)} onClick={() => set(d)} />}>
      <Row label="Alert minimum confidence" hint="Findings below this confidence are kept as findings and do not raise an alert. Applies to new events.">
        <NumberInput label="Alert minimum confidence" value={v.alert_min_confidence} min={0} max={100} onChange={(n) => set({ ...v, alert_min_confidence: n })} suffix="/ 100" />
      </Row>
      <Row label="Correlation window" hint="How far back a rule looks in the same session for related events (e.g. secret read → outbound request).">
        <NumberInput label="Correlation window in minutes" value={Math.round(v.correlation_window_seconds / 60)} min={1} max={1440}
          onChange={(n) => set({ ...v, correlation_window_seconds: n * 60 })} suffix="min" />
      </Row>
      <Row label="Severity bands" hint="Confidence ≥ 70 keeps the rule's severity; 50–69 drops one level; 30–49 drops two; below 30 is a finding only.">
        <span className="text-caption text-text-muted">Fixed in v0.1 (docs/detection-logic.md)</span>
      </Row>
      <Row label="Repository criticality" hint="Risk multiplier per repository tier, from detection/policy/repositories.yaml.">
        <span className="text-caption text-text-muted">Edited in the policy file in v0.1</span>
      </Row>
    </Panel>
  );
}

/* --------------------------------------------------------------------------- SLA */

function DurationInput({ seconds, onChange, label }: { seconds: number | null; onChange: (s: number | null) => void; label: string }) {
  const unit = seconds == null ? "none" : seconds % 3600 === 0 ? "h" : "min";
  const amount = seconds == null ? 0 : unit === "h" ? seconds / 3600 : seconds / 60;
  return (
    <span className="flex items-center gap-1.5">
      {seconds != null && <NumberInput label={`${label} amount`} value={amount} min={1} max={unit === "h" ? 720 : 43200} width={72}
        onChange={(n) => onChange(Math.max(1, n) * (unit === "h" ? 3600 : 60))} />}
      <select aria-label={`${label} unit`} value={unit}
        onChange={(e) => {
          const u = e.target.value;
          onChange(u === "none" ? null : u === "h" ? Math.max(1, Math.round((seconds ?? 3600) / 3600)) * 3600 : Math.max(1, Math.round((seconds ?? 900) / 60)) * 60);
        }}
        className="h-9 w-[112px] cursor-pointer rounded-card border border-border-strong bg-bg-raised px-2 text-body text-text-primary focus:border-accent-teal focus:outline-none [&>option]:bg-bg-raised">
        <option value="min">minutes</option>
        <option value="h">hours</option>
        <option value="none">no target</option>
      </select>
    </span>
  );
}

function Sla({ v, d, set }: { v: SettingsSections["sla"]; d: SettingsSections["sla"]; set: (v: SettingsSections["sla"]) => void }) {
  return (
    <Panel title="SLA targets" icon={Timer} actions={<ResetLink show={!same(v, d)} onClick={() => set(d)} />}>
      <p className="mb-2 text-caption text-text-muted">Used by Reports and the dashboard SLA panel. Acknowledge = first analyst action (status change or assignment); contain = reaching Contained (automatic or by hand).</p>
      <table className="w-full text-left">
        <thead className="text-caption uppercase tracking-wide text-text-muted">
          <tr className="[&>th]:py-2 [&>th]:font-normal"><th>Severity</th><th>Acknowledge within</th><th>Contain within</th></tr>
        </thead>
        <tbody>
          {SEVERITIES.map((s) => (
            <tr key={s} className="border-t border-border-subtle [&>td]:py-2.5">
              <td><SeverityBadge severity={s} /></td>
              <td><DurationInput label={`${s} acknowledge`} seconds={v.acknowledge[s]} onChange={(x) => set({ ...v, acknowledge: { ...v.acknowledge, [s]: x } })} /></td>
              <td><DurationInput label={`${s} contain`} seconds={v.contain[s]} onChange={(x) => set({ ...v, contain: { ...v.contain, [s]: x } })} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <Row label="Compliance target" hint="Share of alerts that must meet their target. Reports flag the SLA when compliance falls below it.">
        <NumberInput label="Compliance target percent" value={Math.round(v.target * 100)} min={50} max={100} onChange={(n) => set({ ...v, target: n / 100 })} suffix="%" />
      </Row>
    </Panel>
  );
}

/* --------------------------------------------------------------------------- allowlists */

const HOST = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9*]([a-z0-9-]*[a-z0-9])?)*$/;

function Allowlists({ v, d, set }: { v: SettingsSections["allowlists"]; d: SettingsSections["allowlists"]; set: (v: SettingsSections["allowlists"]) => void }) {
  const [entry, setEntry] = useState("");
  const candidate = entry.trim().toLowerCase();
  const valid = candidate && candidate !== "*" && HOST.test(candidate) && !v.egress_hosts.includes(candidate);
  const add = () => {
    if (!valid) return;
    set({ egress_hosts: [...v.egress_hosts, candidate] });
    setEntry("");
  };
  return (
    <Panel title="Egress allowlist" icon={ListChecks} actions={<ResetLink show={!same(v, d)} onClick={() => set(d)} />}>
      <p className="mb-3 text-caption text-text-muted">
        Outbound destinations an agent is expected to reach (package registries, the LLM API, source control). Requests to these hosts lower the exfiltration score (AS-005);
        anything else counts as an unknown destination. Exact host or <span className="font-mono">*.domain</span>. Applies to new events.
      </p>
      <form className="mb-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <TextInput label="Host to allow" value={entry} onChange={setEntry} placeholder="api.example.com or *.example.com" className="flex-1" />
        <Button type="submit" icon={Plus} disabled={!valid}>Add host</Button>
      </form>
      {entry && !valid && <p className="-mt-2 mb-2 text-caption text-severity-critical">{v.egress_hosts.includes(candidate) ? "Already in the list" : "Not a host name or *.domain pattern"}</p>}
      <ul className="flex flex-col">
        {v.egress_hosts.map((h) => (
          <li key={h} className="flex h-10 items-center gap-2 border-b border-border-subtle last:border-0">
            <span className="flex-1 font-mono text-mono text-text-primary">{h}</span>
            {!d.egress_hosts.includes(h) && <span className="text-caption text-accent-teal">added</span>}
            <Button size="sm" icon={Trash2} aria-label={`Remove ${h}`} onClick={() => set({ egress_hosts: v.egress_hosts.filter((x) => x !== h) })} />
          </li>
        ))}
      </ul>
      {!v.egress_hosts.length && <EmptyState message="No allowed hosts" hint="Every outbound destination will count as unknown." />}
    </Panel>
  );
}

/* --------------------------------------------------------------------------- response policy */

function ResponsePolicy({ v, d, set, root }: { v: SettingsSections["response"]; d: SettingsSections["response"]; set: (v: SettingsSections["response"]) => void; root: string }) {
  const toggle = (sev: PolicySeverity, action: ResponseActionName, on: boolean) => {
    const cur = v.severities[sev];
    const actions = on ? ACTIONS.filter((a) => a === action || cur.actions.includes(a)) : cur.actions.filter((a) => a !== action);
    const set_status = actions.includes("quarantine_flag") ? cur.set_status : null;
    set({ ...v, severities: { ...v.severities, [sev]: { actions, set_status } } });
  };
  const setContain = (sev: PolicySeverity, on: boolean) =>
    set({ ...v, severities: { ...v.severities, [sev]: { ...v.severities[sev], set_status: on ? "contained" : null } } });
  const manual = (a: ManualAction, on: boolean) =>
    set({ ...v, manual_allowed: on ? [...new Set([...v.manual_allowed, a])] : v.manual_allowed.filter((x) => x !== a) });

  return (
    <>
      <Panel title="Severity × action matrix" icon={ShieldCheck} actions={<ResetLink show={!same(v, d)} onClick={() => set(d)} />}>
        <p className="mb-2 text-caption text-text-muted">Runs when an alert is created or escalates. Each action runs at most once per alert and severity. The audit entry cannot be switched off.</p>
        <table className="w-full text-left">
          <thead className="text-caption uppercase tracking-wide text-text-muted">
            <tr className="[&>th]:py-2 [&>th]:font-normal">
              <th>Severity</th>
              {ACTIONS.map((a) => <th key={a} className="text-center">{ACTION_LABEL[a]}</th>)}
              <th className="text-center">Set status Contained</th>
            </tr>
          </thead>
          <tbody>
            {SEVERITIES.map((s) => {
              const p = v.severities[s];
              return (
                <tr key={s} className="h-11 border-t border-border-subtle">
                  <td><SeverityBadge severity={s} /></td>
                  {ACTIONS.map((a) => (
                    <td key={a} className="text-center">
                      <span className="inline-flex">
                        {a === "audit_log" ? (
                          <span title="Always on: every alert is recorded" className="pointer-events-none opacity-50"><Checkbox checked onChange={() => undefined} label={`${s} ${a} (always on)`} /></span>
                        ) : (
                          <Checkbox checked={p.actions.includes(a)} onChange={(on) => toggle(s, a, on)} label={`${s}: ${ACTION_LABEL[a]}`} />
                        )}
                      </span>
                    </td>
                  ))}
                  <td className="text-center">
                    <span className="inline-flex" title={p.actions.includes("quarantine_flag") ? "Applied only when the quarantine flag succeeds" : "Needs the quarantine flag"}>
                      <Toggle on={p.set_status === "contained"} disabled={!p.actions.includes("quarantine_flag")} onChange={(on) => setContain(s, on)} label={`${s}: set status contained`} />
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {v.overrides.length > 0 && (
          <div className="mt-3 rounded-card border border-border-subtle bg-bg-raised px-3 py-2 text-caption text-text-secondary">
            <span className="text-text-muted">Overrides: </span>
            {v.overrides.map((o) => (
              <span key={o.rule_id + o.when_result}>
                <span className="font-mono text-text-primary">{o.rule_id}</span>
                {o.when_result ? ` when the command was ${o.when_result}` : ""} → {o.actions.map((a) => ACTION_LABEL[a]).join(", ")} (the agent's own guard already stopped it)
              </span>
            ))}
          </div>
        )}
      </Panel>

      <Panel title="Enforcement" icon={ShieldCheck}>
        <Row label="Analyst approval for quarantine" hint="Quarantine is proposed (pending approval) instead of executed; alerts stay open until an analyst approves it.">
          <Toggle on={v.require_approval_for_quarantine} onChange={(on) => set({ ...v, require_approval_for_quarantine: on })} label="Require analyst approval for quarantine" />
        </Row>
        <Row label="Quarantine sandbox only" hint={<>Quarantine copies files inside <span className="font-mono">{root}</span> only and never deletes or modifies them. Not configurable in v0.1.</>}>
          <Toggle on disabled onChange={() => undefined} label="Quarantine sandbox only (always on)" />
        </Row>
        <Row label="Manual actions" hint="Actions an analyst may run by hand from the alert view (Run response, Retry, Approve).">
          {(["quarantine_flag", "soc_webhook"] as ManualAction[]).map((a) => (
            <label key={a} className="flex cursor-pointer items-center gap-1.5 text-label text-text-primary">
              <Checkbox checked={v.manual_allowed.includes(a)} onChange={(on) => manual(a, on)} label={ACTION_LABEL[a]} />
              {ACTION_LABEL[a]}
            </label>
          ))}
        </Row>
      </Panel>
    </>
  );
}

/* --------------------------------------------------------------------------- integrations */

function Integrations({ v, set, env }: { v: SettingsSections["integrations"]; set: (v: SettingsSections["integrations"]) => void; env: SettingsPayload["environment"] }) {
  const receipts = useResource((s) => api.webhookReceipts(s), [], 10000);
  return (
    <>
      <Panel title="SOC webhook" icon={Link2}>
        <Row label="Endpoint" hint={env.webhook_is_mock ? "Built-in mock receiver; nothing leaves the machine. Set WEBHOOK_URL to change it." : "Set through WEBHOOK_URL."}>
          <span className="truncate font-mono text-mono text-text-primary" title={env.webhook_url}>{env.webhook_url}</span>
        </Row>
        <Row label="Signing" hint="Each request carries X-AgentSentinel-Signature: sha256=HMAC of the body. The key comes from WEBHOOK_SECRET and is never shown.">
          <span className="text-label text-accent-green">HMAC-SHA256</span>
        </Row>
        <Row label="Delivery" hint="Failures are recorded on the alert with a Retry button; they never block quarantine or the audit entry.">
          <span className="text-label text-text-primary">{env.webhook_attempts} attempts · {env.webhook_timeout_seconds} s timeout · exponential back-off</span>
        </Row>
        <Row label="Simulate mock outage" hint="The mock answers 503, so new webhook actions fail after all attempts. Use it to demo failure handling.">
          <Toggle on={v.simulate_webhook_failure} disabled={!env.webhook_is_mock} onChange={(on) => set({ simulate_webhook_failure: on })} label="Simulate webhook outage" />
        </Row>
      </Panel>

      <Panel title="Mock receiver: last deliveries" icon={Bell} actions={<Button size="sm" icon={RotateCcw} onClick={receipts.reload}>Refresh</Button>}>
        {receipts.data?.items.length ? (
          <table className="w-full table-fixed text-left">
            <thead className="text-caption uppercase tracking-wide text-text-muted">
              <tr className="[&>th]:py-2 [&>th]:font-normal"><th className="w-[170px]">Received</th><th className="w-[110px]">Type</th><th className="w-[100px]">Alert</th><th>Title</th><th className="w-[90px]">Signature</th></tr>
            </thead>
            <tbody>
              {receipts.data.items.slice(0, 12).map((r, i) => (
                <tr key={i} className="h-10 border-t border-border-subtle text-label">
                  <td className="text-text-secondary">{formatDateTime(r.received_at)}</td>
                  <td className="font-mono text-caption text-text-secondary">{String(r.payload.type ?? "")}</td>
                  <td>{r.payload.alert_id ? <Link className="font-mono text-accent-teal hover:underline" to={`/alerts/${r.payload.alert_id}`}>{r.payload.alert_id}</Link> : "—"}</td>
                  <td className="truncate text-text-primary">{r.payload.severity && <SeverityBadge severity={r.payload.severity} />} {String(r.payload.title ?? "")}</td>
                  <td className="text-accent-green">{r.signature_valid ? "valid" : "invalid"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : receipts.error ? (
          <ErrorBanner error={receipts.error} />
        ) : (
          <EmptyState message="Nothing received yet" hint="Kept in memory since the backend started. Replay the demo to send notifications." />
        )}
      </Panel>

      <Panel title="Environment (read-only)" icon={Link2}>
        <Row label="Telemetry" hint="v0.1 replays simulated agent telemetry; no live agent integration is built.">
          <span className="text-label text-text-primary">{env.telemetry}</span>
        </Row>
        <Row label="API key" hint="Write endpoints need X-API-Key. The console's proxy adds it server-side; it is never sent to the browser.">
          <span className="text-label text-text-primary">AGENTSENTINEL_API_KEY</span>
        </Row>
        <Row label="Quarantine root"><span className="font-mono text-mono text-text-primary">{env.quarantine_root}</span></Row>
        <Row label="Environment"><span className="font-mono text-mono text-text-primary">{env.env}</span></Row>
      </Panel>
    </>
  );
}

/* --------------------------------------------------------------------------- audit */

function AuditSection() {
  const audit = useResource((s) => api.audit({ limit: 50 }, s), [], 15000);
  if (!audit.data) return audit.error ? <ErrorBanner error={audit.error} /> : <Loading />;
  const { items, chain_valid, first_invalid } = audit.data;
  return (
    <Panel title="Audit log" icon={Bell}
      actions={chain_valid
        ? <span className="flex items-center gap-1.5 text-caption text-accent-green"><CircleCheck className="h-3.5 w-3.5" /> Hash chain verified</span>
        : <span className="flex items-center gap-1.5 text-caption text-severity-critical"><CircleAlert className="h-3.5 w-3.5" /> Chain broken at {first_invalid}</span>}>
      <p className="mb-2 text-caption text-text-muted">Append-only; each entry stores sha256(previous hash ‖ entry), so editing or deleting any row breaks every later hash. Latest 50 entries.</p>
      <table className="w-full table-fixed text-left">
        <thead className="text-caption uppercase tracking-wide text-text-muted">
          <tr className="[&>th]:py-2 [&>th]:font-normal"><th className="w-[160px]">Time</th><th className="w-[130px]">Actor</th><th className="w-[170px]">Action</th><th className="w-[110px]">Target</th><th>Details</th></tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.audit_id} className="h-10 border-t border-border-subtle align-middle text-label">
              <td className="text-text-secondary">{formatDateTime(e.timestamp)}</td>
              <td className="truncate font-mono text-caption text-text-secondary">{e.actor}</td>
              <td className="font-mono text-caption text-text-primary">{e.action}</td>
              <td className="truncate font-mono text-caption">
                {e.target_type === "alert" && e.target_id ? <Link to={`/alerts/${e.target_id}`} className="text-accent-teal hover:underline">{e.target_id}</Link> : <span className="text-text-secondary">{e.target_id ?? "—"}</span>}
              </td>
              <td className="truncate text-caption text-text-muted" title={JSON.stringify(e.details)}>{summarize(e.action, e.details)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  );
}

function summarize(action: string, d: Record<string, unknown>): string {
  if (action === "settings.changed") {
    const before = d.before as Record<string, unknown> | undefined;
    const after = d.after as Record<string, unknown> | undefined;
    const keys = after ? Object.keys(after).filter((k) => !same(before?.[k], after[k])) : [];
    return `changed ${keys.join(", ") || "values"}`;
  }
  if (typeof d.outcome === "string") return d.outcome;
  if (typeof d.reason === "string" && d.reason) return `${d.from ? `${d.from} → ${d.to} · ` : ""}${d.reason}`;
  if (d.severity) return `severity ${d.severity}${d.confidence ? `, confidence ${d.confidence}` : ""}`;
  return Object.entries(d).slice(0, 3).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ");
}

