import { Briefcase, Crosshair, MessageSquare, Plus, Send, SquareCheck } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/ui/EmptyState";
import { Button, Checkbox, Dialog, ErrorBanner, FieldLabel, Kpi, Loading, Panel, Segmented, Select, TextArea, TextInput } from "@/components/ui/controls";
import { SeverityBadge, StatusPill } from "@/components/ui/SeverityBadge";
import { getActor } from "@/hooks/useActor";
import { useResource } from "@/hooks/useResource";
import { formatDateTime, formatDuration, STATUS_LABEL, timeAgo } from "@/lib/format";
import { api } from "@/services/api";
import type { CaseDetail, CaseStatus } from "@/types/api";

const CASE_STATUS: CaseStatus[] = ["open", "investigating", "contained", "closed"];
const CASE_PILL: Record<CaseStatus, string> = {
  open: "border-accent-teal text-accent-teal",
  investigating: "border-severity-medium text-severity-medium",
  contained: "border-severity-info text-severity-info",
  closed: "border-accent-green text-accent-green",
};

function CasePill({ status }: { status: CaseStatus }) {
  return <span className={`inline-flex rounded-pill border px-2 py-px text-caption capitalize ${CASE_PILL[status]}`}>{status}</span>;
}

export default function Investigations() {
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<"active" | "all" | "closed">("active");
  const [creating, setCreating] = useState(false);
  const cases = useResource((s) => api.cases({ status: filter === "active" ? ["open", "investigating", "contained"] : filter === "closed" ? ["closed"] : undefined }, s), [filter], 15000);
  const items = cases.data?.items ?? [];
  const k = cases.data?.kpis;
  const selectedId = params.get("case") ?? items[0]?.case_id;

  return (
    <div className="flex min-w-[1100px] flex-col gap-3">
      <div className="grid grid-cols-5 gap-3">
        <Kpi label="Open cases" value={k?.open ?? "–"} />
        <Kpi label="Investigating" value={k?.investigating ?? "–"} caption={`${k?.contained ?? 0} contained`} />
        <Kpi label="Avg. time to contain" value={formatDuration(k?.avg_time_to_contain_seconds)} caption="case opened → contained" />
        <Kpi label="Closed (30 d)" value={k?.closed_30d ?? "–"} />
        <Kpi label="Alerts linked" value={k?.alerts_linked ?? "–"} caption="across all cases" />
      </div>
      <ErrorBanner error={cases.error} />

      <div className="grid grid-cols-[minmax(0,1fr)_480px] items-start gap-3">
        <section className="overflow-hidden rounded-card border border-border-subtle bg-bg-surface">
          <div className="flex items-center justify-between border-b border-border-subtle px-3 py-2">
            <Segmented label="Case filter" value={filter} onChange={setFilter} options={[["active", "Active"], ["closed", "Closed"], ["all", "All"]]} />
            <Button icon={Plus} variant="primary" onClick={() => setCreating(true)}>New case</Button>
          </div>
          <table className="w-full table-fixed text-left">
            <thead className="border-b border-border-subtle text-caption uppercase tracking-wide text-text-muted">
              <tr className="[&>th]:px-3 [&>th]:py-2.5 [&>th]:font-normal">
                <th className="w-[96px]">Case</th><th>Title and scope</th><th className="w-[100px]">Severity</th><th className="w-[70px]">Alerts</th>
                <th className="w-[100px]">Owner</th><th className="w-[110px]">Status</th><th className="w-[96px]">Updated</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.case_id} onClick={() => setParams({ case: c.case_id }, { replace: true })}
                  className={`h-[56px] cursor-pointer border-b border-border-subtle last:border-0 hover:bg-bg-raised [&>td]:px-3 ${c.case_id === selectedId ? "bg-accent-teal-soft/50" : ""}`}>
                  <td className="font-mono text-caption text-text-secondary">{c.case_id}</td>
                  <td className="min-w-0">
                    <div className="truncate text-body text-text-primary">{c.title}</div>
                    <div className="truncate text-caption text-text-muted">
                      {[...(c.scope.agents ?? []), ...(c.scope.sessions ?? []), ...(c.scope.repositories ?? [])].join(" · ")}
                    </div>
                  </td>
                  <td><SeverityBadge severity={c.severity} /></td>
                  <td className="text-body text-text-primary">{c.alert_count}</td>
                  <td className="truncate text-caption text-text-secondary">{c.owner ?? "—"}</td>
                  <td><CasePill status={c.status} /></td>
                  <td className="text-caption text-text-muted">{timeAgo(c.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {cases.loading && !cases.data && <Loading />}
          {cases.data && !items.length && (
            <div className="py-10">
              <EmptyState message="No cases here" hint="Open a case from an alert (Open case) or select alerts in the feed and use Bulk actions → Open a case." />
            </div>
          )}
        </section>

        {selectedId ? <CasePanel caseId={selectedId} onChanged={cases.reload} /> : <Panel title="Case" icon={Briefcase}><EmptyState message="Select a case" /></Panel>}
      </div>

      <NewCaseDialog open={creating} onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); cases.reload(); setParams({ case: id }); }} />
    </div>
  );
}

function CasePanel({ caseId, onChanged }: { caseId: string; onChanged: () => void }) {
  const c = useResource((s) => api.case(caseId, s), [caseId], 15000);
  const [note, setNote] = useState("");
  const [task, setTask] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [tab, setTab] = useState<"notes" | "history">("notes");

  const patch = async (body: Record<string, unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await api.updateCase(caseId, { ...body, actor: getActor() });
      c.reload();
      onChanged();
      return true;
    } catch (e) {
      setError(e as Error);
      return false;
    } finally {
      setBusy(false);
    }
  };

  if (!c.data) return c.error ? <ErrorBanner error={c.error} /> : <Loading />;
  const d: CaseDetail = c.data;
  const scope: [string, string, string[]][] = [
    ["Agent", "agent", d.scope.agents ?? []],
    ["Session", "session", d.scope.sessions ?? []],
    ["Repository", "repo", d.scope.repositories ?? []],
    ["Fingerprint", "fingerprint", d.scope.fingerprints ?? []],
  ];
  const statusOptions = d.status === "closed" ? ["closed", "open"] : CASE_STATUS;

  return (
    <Panel title={<><span className="font-mono text-text-secondary">{d.case_id}</span> {d.title}</>} icon={Briefcase}>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={d.severity} />
        <Select label="Status" value={d.status} onChange={(v) => patch({ status: v })}
          options={statusOptions.map((s) => ({ value: s, label: s === "open" && d.status === "closed" ? "Reopen" : STATUS_LABEL[s] }))} />
        <Button size="md" onClick={() => patch({ owner: getActor() })} disabled={busy || d.owner === getActor()}>
          {d.owner ? `Owner: ${d.owner}` : "Take ownership"}
        </Button>
      </div>
      <p className="mt-1 text-caption text-text-muted">Opened {formatDateTime(d.created_at)} · tasks {d.tasks_done}/{d.tasks_total}</p>
      <ErrorBanner error={error} />

      <p className="mb-1 mt-3 text-caption uppercase tracking-wide text-text-muted">Scope · click to hunt</p>
      <div className="flex flex-wrap gap-1.5">
        {scope.flatMap(([label, field, values]) => values.map((v) => (
          <Link key={`${field}:${v}`} to={`/hunting?hq=${encodeURIComponent(`${field}:${v}`)}`}
            className="inline-flex items-center gap-1 rounded-pill border border-border-strong px-2 py-0.5 text-caption text-text-secondary hover:border-accent-teal hover:text-accent-teal">
            <Crosshair className="h-3 w-3" /> {label}: <span className="font-mono">{v}</span>
          </Link>
        )))}
      </div>

      <p className="mb-1 mt-3 text-caption uppercase tracking-wide text-text-muted">Linked alerts · {d.alerts.length}</p>
      <ul className="flex flex-col gap-1">
        {d.alerts.map((a) => (
          <li key={a.alert_id} className="flex items-center gap-2 rounded-card px-1.5 py-1 hover:bg-bg-raised">
            <SeverityBadge severity={a.severity} />
            <Link to={`/alerts/${a.alert_id}`} className="min-w-0 flex-1 truncate text-label text-text-primary hover:text-accent-teal">{a.title}</Link>
            <span className="font-mono text-caption text-text-muted">{a.alert_id}</span>
            <StatusPill status={a.status} />
          </li>
        ))}
      </ul>

      <p className="mb-1 mt-3 flex items-center gap-1.5 text-caption uppercase tracking-wide text-text-muted"><SquareCheck className="h-3.5 w-3.5" /> Tasks</p>
      <ul className="flex flex-col gap-1">
        {d.tasks.map((t) => (
          <li key={t.id} className="flex items-start gap-2 text-body">
            <span className="pt-0.5"><Checkbox label={t.text} checked={t.done} onChange={() => patch({ toggle_task: t.id })} /></span>
            <span className={t.done ? "text-text-muted line-through" : "text-text-primary"}>{t.text}</span>
            {t.rule_id && <span className="ml-auto shrink-0 font-mono text-caption text-text-muted">{t.rule_id}</span>}
          </li>
        ))}
      </ul>
      <form className="mt-2 flex gap-2" onSubmit={async (e) => { e.preventDefault(); if (task.trim() && (await patch({ add_task: task }))) setTask(""); }}>
        <TextInput label="New task" value={task} onChange={setTask} placeholder="Add a task" className="flex-1" />
        <Button type="submit" icon={Plus} disabled={!task.trim() || busy}>Add</Button>
      </form>

      <div className="mt-4 flex items-center justify-between">
        <Segmented label="Case log" value={tab} onChange={setTab} options={[["notes", `Notes · ${d.notes.length}`], ["history", `History · ${d.history.length}`]]} />
      </div>
      {tab === "notes" ? (
        <>
          <ul className="mt-2 flex flex-col gap-2">
            {d.notes.map((n) => (
              <li key={n.id} className="rounded-card border border-border-subtle bg-bg-raised p-2">
                <div className="flex justify-between text-caption text-text-muted"><span className="font-mono text-accent-teal">{n.author}</span><span>{timeAgo(n.at)}</span></div>
                <p className="whitespace-pre-wrap text-body text-text-primary">{n.text}</p>
              </li>
            ))}
            {!d.notes.length && <li className="flex items-center gap-1.5 text-caption text-text-muted"><MessageSquare className="h-3.5 w-3.5" /> No notes yet</li>}
          </ul>
          <div className="mt-2 flex flex-col gap-2">
            <TextArea label="New note" value={note} onChange={setNote} placeholder="What did you find? Notes are visible to everyone with access." />
            <div className="flex justify-end">
              <Button icon={Send} variant="primary" busy={busy} disabled={!note.trim()} onClick={async () => { if (await patch({ note })) setNote(""); }}>Add note</Button>
            </div>
          </div>
        </>
      ) : (
        <ul className="mt-2 flex flex-col divide-y divide-border-subtle">
          {d.history.map((h, i) => (
            <li key={i} className="grid grid-cols-[100px_120px_1fr] gap-2 py-1.5 text-caption">
              <span className="text-text-muted">{timeAgo(h.timestamp)}</span>
              <span className="truncate font-mono text-accent-teal">{h.actor}</span>
              <span className="truncate text-text-secondary" title={JSON.stringify(h.details)}>{h.action}</span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function NewCaseDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const [title, setTitle] = useState("");
  const [ids, setIds] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const actor = getActor();
      const alertIds = ids.split(/[\s,]+/).map((x) => x.trim().toUpperCase()).filter(Boolean);
      const c = await api.createCase({ title: title.trim() || undefined, alert_ids: alertIds, owner: actor, actor });
      setTitle("");
      setIds("");
      onCreated(c.case_id);
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog title="New case" open={open} onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" busy={busy} disabled={!title.trim() && !ids.trim()} onClick={submit}>Create</Button></>}>
      <FieldLabel>Title</FieldLabel>
      <TextInput label="Title" value={title} onChange={setTitle} placeholder="Optional when alerts are given" />
      <FieldLabel>Alert IDs</FieldLabel>
      <TextInput label="Alert IDs" value={ids} onChange={setIds} placeholder="ALT-0001, ALT-0002" />
      <p className="text-caption text-text-muted">Severity and scope come from the linked alerts; tasks come from each rule's playbook.</p>
      <ErrorBanner error={error} />
    </Dialog>
  );
}
