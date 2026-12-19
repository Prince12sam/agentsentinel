import { BarChart3, Bookmark, ChevronRight, Crosshair, FileCode2, Filter, Play, ScanSearch, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";

import { EmptyState } from "@/components/ui/EmptyState";
import { Button, CopyButton, ErrorBanner, JsonView, Loading, Panel } from "@/components/ui/controls";
import { SeverityBadge } from "@/components/ui/SeverityBadge";
import { usePeriod } from "@/hooks/usePeriod";
import { useResource } from "@/hooks/useResource";
import { EVENT_TYPE_LABEL, formatDateTime, toDate } from "@/lib/format";
import { api } from "@/services/api";
import type { EventRow } from "@/types/api";

const SAVED: { name: string; hq: string; why: string }[] = [
  { name: "Egress to non-allowlisted hosts", hq: "(type:api_request OR type:network_connection) AND NOT allowlisted:true", why: "AS-005 precursor" },
  { name: "Secret fingerprint in egress", hq: "(type:api_request OR type:network_connection) AND has:secret", why: "AS-002 / AS-005" },
  { name: "Pipe-to-shell", hq: 'type:shell_execution AND (command:"| sh" OR command:"| bash")', why: "AS-004" },
  { name: "Unapproved registries", hq: "type:dependency_operation AND NOT (registry:registry.npmjs.org OR registry:pypi.org)", why: "AS-003" },
  { name: "Hook / CI writes", hq: "type:file_write AND (path:.github/workflows/* OR path:.git/hooks/* OR path:*CODEOWNERS)", why: "AS-006" },
  { name: "Untrusted instruction source", hq: "NOT source:developer_prompt", why: "AS-001" },
  { name: "High-sensitivity reads", hq: "type:file_read AND sensitivity:high", why: "AS-002" },
];
const FACET_FIELD: Record<string, string> = { event_type: "type", agent_id: "agent", sensitivity: "sensitivity", result: "result", repository: "repo" };
const FIELDS = ["type", "agent", "user", "session", "repo", "path", "host", "allowlisted", "source", "command", "registry", "package", "fingerprint", "sensitivity", "result", "has", "id"];

const quote = (v: string) => (/[\s()"]/.test(v) ? `"${v.replace(/"/g, '\\"')}"` : v);

export default function Hunting() {
  const period = usePeriod();
  const [params, setParams] = useSearchParams();
  const hq = params.get("hq") ?? "";
  const [draft, setDraft] = useState(hq);
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined]);
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    setDraft(hq);
    setCursors([undefined]);
    setSelected(null);
  }, [hq, period.key]);

  const run = (q: string) => setParams(q.trim() ? { hq: q.trim() } : {}, { replace: false });
  const narrow = (clause: string) => run(hq ? `(${hq}) AND ${clause}` : clause);

  const page = cursors.length - 1;
  const results = useResource((s) => api.events(period.resolve(), { hq: hq || undefined, limit: 50, cursor: cursors[page] }, s), [hq, cursors, period.key]);
  const stats = useResource((s) => api.eventStats(period.resolve(), { hq: hq || undefined }, s), [hq, period.key]);
  const items = results.data?.items ?? [];
  const sel = items.find((e) => e.event_id === selected) ?? null;

  return (
    <div className="flex min-w-[1100px] flex-col gap-3">
      <section className="rounded-card border border-border-subtle bg-bg-surface p-4">
        <form
          className="flex items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            run(draft);
          }}
        >
          <div className="relative flex h-10 flex-1 items-center rounded-card border border-border-strong bg-bg-canvas focus-within:border-accent-teal">
            <ScanSearch className="ml-3 h-4 w-4 shrink-0 text-text-muted" aria-hidden />
            <div className="relative h-full flex-1">
              <Highlighted query={draft} />
              <input
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                spellCheck={false}
                aria-label="Hunting query"
                placeholder='type:api_request AND NOT allowlisted:true   ·   session:session-100   ·   "curl"'
                className="absolute inset-0 w-full bg-transparent px-3 font-mono text-mono text-transparent caret-text-primary outline-none placeholder:text-text-muted"
              />
            </div>
          </div>
          <Button type="submit" variant="primary" icon={Play}>Run hunt</Button>
        </form>
        <p className="mt-2 text-caption text-text-muted">
          Fields: {FIELDS.map((f, i) => <span key={f}><span className="font-mono text-accent-teal">{f}:</span>{i < FIELDS.length - 1 ? " " : ""}</span>)} · combine with
          <span className="font-mono"> AND</span>, <span className="font-mono">OR</span>, <span className="font-mono">NOT</span>, parentheses; <span className="font-mono">*</span> is a wildcard; bare words search paths and details. Period: {period.key}.
        </p>
        <ErrorBanner error={results.error} />
      </section>

      <div className="grid grid-cols-[260px_minmax(0,1fr)_360px] items-start gap-3">
        <div className="flex flex-col gap-3">
          <Panel title="Saved hunts" icon={Bookmark}>
            <ul className="flex flex-col gap-1">
              {SAVED.map((s) => (
                <li key={s.name}>
                  <button
                    type="button"
                    onClick={() => run(s.hq)}
                    title={s.hq}
                    className={`flex w-full flex-col rounded-card px-2 py-1.5 text-left text-label hover:bg-bg-raised ${hq === s.hq ? "bg-accent-teal-soft text-accent-teal" : "text-text-primary"}`}
                  >
                    <span>{s.name}</span>
                    <span className="text-caption text-text-muted">{s.why}</span>
                  </button>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-caption text-text-muted">Shipped defaults. Per-user saved hunts are planned.</p>
          </Panel>
          <Panel title="Facets" icon={Filter}>
            {stats.data ? (
              <div className="flex flex-col gap-3">
                {Object.entries(stats.data.facets).map(([name, values]) => (
                  <div key={name}>
                    <p className="mb-1 text-caption uppercase tracking-wide text-text-muted">{name.replace("_", " ")}</p>
                    {values.length ? (
                      <ul className="flex flex-col">
                        {values.slice(0, 8).map((v) => (
                          <li key={v.value}>
                            <button type="button" onClick={() => narrow(`${FACET_FIELD[name]}:${quote(v.value)}`)}
                              className="flex w-full justify-between rounded-badge px-1.5 py-0.5 text-caption text-text-secondary hover:bg-bg-raised hover:text-text-primary">
                              <span className="truncate">{name === "event_type" ? EVENT_TYPE_LABEL[v.value] ?? v.value : v.value}</span>
                              <span className="text-text-primary">{v.count}</span>
                            </button>
                          </li>
                        ))}
                      </ul>
                    ) : <p className="text-caption text-text-muted">—</p>}
                  </div>
                ))}
              </div>
            ) : <Loading />}
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-3">
          <Panel title="Events over time" icon={BarChart3}
            actions={stats.data && <span className="text-caption text-text-muted">{stats.data.total} matching · {stats.data.with_alert} linked to alerts · bucket {Math.round(stats.data.bucket_seconds / 3600)} h</span>}>
            <div className="h-[120px]">
              {stats.data && (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.data.histogram.map((h) => ({ ...h, rest: h.all - h.matched }))} barCategoryGap={1}>
                    <XAxis dataKey="bucket" hide />
                    <Tooltip
                      cursor={{ fill: "#1A1E21" }}
                      contentStyle={{ background: "#1A1E21", border: "1px solid #2E353A", fontSize: 11 }}
                      labelFormatter={(l) => formatDateTime(String(l))}
                      formatter={(v, n) => [v as number, n === "matched" ? "Matching" : "Other events"]}
                    />
                    <Bar isAnimationActive={false} dataKey="matched" stackId="a" fill="#1FC7A8" />
                    <Bar isAnimationActive={false} dataKey="rest" stackId="a" fill="#2E353A" />
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </Panel>

          <section className="overflow-hidden rounded-card border border-border-subtle bg-bg-surface">
            <table className="w-full table-fixed text-left">
              <thead className="border-b border-border-subtle text-caption uppercase tracking-wide text-text-muted">
                <tr className="[&>th]:px-3 [&>th]:py-2.5 [&>th]:font-normal">
                  <th className="w-[136px]">Time (UTC)</th><th className="w-[150px]">Type</th><th className="w-[100px]">Agent</th>
                  <th className="w-[108px]">Session</th><th>Resource</th><th className="w-[72px]">Sens.</th><th className="w-6" />
                </tr>
              </thead>
              <tbody>
                {items.map((e) => (
                  <tr key={e.event_id} onClick={() => setSelected(e.event_id)}
                    className={`h-10 cursor-pointer border-b border-border-subtle text-body last:border-0 hover:bg-bg-raised [&>td]:px-3 ${selected === e.event_id ? "bg-accent-teal-soft/60" : ""}`}>
                    <td className="font-mono text-caption text-text-secondary">{formatDateTime(e.timestamp).replace(" UTC", "")}</td>
                    <td className="truncate"><span className="rounded-badge bg-bg-raised px-1.5 font-mono text-caption text-text-secondary">{e.event_type}</span></td>
                    <td className="truncate font-mono text-caption text-text-primary">{e.agent_id}</td>
                    <td className="truncate font-mono text-caption text-text-secondary">{e.session_id}</td>
                    <td className="truncate text-text-primary" title={e.resource_path ?? ""}>{e.resource_path}</td>
                    <td className={`text-caption capitalize ${e.sensitivity === "high" ? "text-severity-high" : "text-text-muted"}`}>{e.sensitivity}</td>
                    <td><ChevronRight className="h-4 w-4 text-text-muted" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {results.loading && !results.data && <Loading />}
            {results.data && !items.length && <div className="py-8"><EmptyState message="No events match this hunt" hint="Widen the period in the header or relax the query." /></div>}
            <div className="flex items-center justify-between border-t border-border-subtle px-4 py-2 text-caption text-text-muted">
              <span>Page {page + 1} · newest first · {stats.data?.total ?? "–"} matching</span>
              <div className="flex gap-2">
                <Button size="sm" disabled={page === 0} onClick={() => setCursors((c) => c.slice(0, -1))}>Previous</Button>
                <Button size="sm" disabled={!results.data?.next_cursor} onClick={() => setCursors((c) => [...c, results.data!.next_cursor!])}>Next</Button>
              </div>
            </div>
          </section>
        </div>

        <Inspector event={sel} onPivot={run} query={hq} />
      </div>
    </div>
  );
}

/** Colours field names, operators and quoted values behind the transparent input. Pure text, no HTML. */
function Highlighted({ query }: { query: string }) {
  const parts = query.split(/(\b[A-Za-z_]+:|\bAND\b|\bOR\b|\bNOT\b|"(?:[^"\\]|\\.)*"|[()])/g);
  return (
    <div aria-hidden className="pointer-events-none absolute inset-0 flex items-center overflow-hidden whitespace-pre px-3 font-mono text-mono text-text-primary">
      {parts.map((p, i) => {
        let cls = "";
        if (/^[A-Za-z_]+:$/.test(p)) cls = "text-accent-teal";
        else if (/^(AND|OR|NOT)$/.test(p)) cls = "text-severity-medium";
        else if (p.startsWith('"')) cls = "text-severity-info";
        else if (p === "(" || p === ")") cls = "text-text-muted";
        return <span key={i} className={cls}>{p}</span>;
      })}
    </div>
  );
}

function Inspector({ event, onPivot, query }: { event: EventRow | null; onPivot: (q: string) => void; query: string }) {
  const linked = useResource((s) => (event ? api.searchAlerts({ from: "2000-01-01T00:00:00Z", to: new Date().toISOString() }, { q: event.event_id, limit: 5 }, s) : Promise.resolve(null)), [event?.event_id]);
  const pivots = useMemo(() => {
    if (!event) return [];
    const n = event.normalized ?? {};
    const host = n.enrichment?.destination_host as string | undefined;
    const fps: string[] = n.details?.secret_fingerprints ?? [];
    const out: { label: string; hq: string }[] = [];
    if (event.session_id) out.push({ label: "Same session", hq: `session:${event.session_id}` });
    out.push({ label: "Same agent", hq: `agent:${event.agent_id}` });
    if (host) out.push({ label: `Same destination (${host})`, hq: `host:${quote(host)}` });
    fps.forEach((fp) => out.push({ label: `Same fingerprint (${fp.slice(0, 8)})`, hq: `fingerprint:${fp.slice(0, 16)}` }));
    if (event.resource_path) out.push({ label: "Same resource", hq: `path:${quote(event.resource_path)}` });
    return out;
  }, [event]);

  if (!event) {
    return (
      <Panel title="Event inspector" icon={Crosshair}>
        <EmptyState message="Select an event" hint="Pivots rewrite the query: same session, destination, fingerprint or agent." />
      </Panel>
    );
  }
  const draft = `# Detection draft from a hunt (review before adding a rule)\nname: hunt-${event.event_type}\nquery: ${JSON.stringify(query || `id:${event.event_id}`)}\nevent_types: [${event.event_type}]\nexample_event: ${event.event_id}\n`;
  const fields: [string, ReactNode][] = [
    ["Event", <span key="e" className="font-mono">{event.event_id}</span>],
    ["Time", formatDateTime(event.timestamp)],
    ["Received", `${Math.max(0, Math.round((toDate(event.received_at).getTime() - toDate(event.timestamp).getTime()) / 1000))} s after`],
    ["Type", event.event_type],
    ["Action", event.action ?? "—"],
    ["Agent", event.agent_id],
    ["User", event.user_id ?? "—"],
    ["Repository", event.repository ?? "—"],
    ["Result", event.result ?? "—"],
    ["Sensitivity", event.sensitivity ?? "—"],
  ];
  return (
    <Panel title="Event inspector" icon={Crosshair} actions={<CopyButton text={JSON.stringify(event.normalized, null, 2)} label="Copy event JSON" />}>
      <dl className="grid grid-cols-[90px_1fr] gap-x-2 gap-y-1 text-caption">
        {fields.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-text-muted">{k}</dt>
            <dd className="truncate text-text-primary">{v}</dd>
          </div>
        ))}
      </dl>
      <p className="mb-1 mt-3 text-caption uppercase tracking-wide text-text-muted">Linked alerts</p>
      {linked.data?.items.length ? (
        <ul className="flex flex-col gap-1">
          {linked.data.items.map((a) => (
            <li key={a.alert_id}>
              <Link to={`/alerts/${a.alert_id}`} className="flex items-center gap-2 rounded-card px-1.5 py-1 text-caption hover:bg-bg-raised">
                <SeverityBadge severity={a.severity} />
                <span className="truncate text-text-primary">{a.title}</span>
                <span className="ml-auto font-mono text-text-muted">{a.alert_id}</span>
              </Link>
            </li>
          ))}
        </ul>
      ) : (
        <p className="flex items-center gap-1.5 text-caption text-text-muted"><TriangleAlert className="h-3.5 w-3.5" /> Not evidence in any alert</p>
      )}
      <p className="mb-1 mt-3 text-caption uppercase tracking-wide text-text-muted">Pivots</p>
      <ul className="flex flex-col gap-0.5">
        {pivots.map((p) => (
          <li key={p.hq}>
            <button type="button" onClick={() => onPivot(p.hq)} className="flex items-center gap-1.5 text-label text-accent-teal hover:underline" title={p.hq}>
              <Crosshair className="h-3.5 w-3.5" /> {p.label}
            </button>
          </li>
        ))}
      </ul>
      <div className="mt-3">
        <JsonView value={event.normalized?.details ?? {}} />
      </div>
      <div className="mt-3 flex items-center gap-2">
        <Button size="sm" icon={FileCode2} onClick={() => navigator.clipboard?.writeText(draft)} title="Copies a YAML draft for a detection engineer to review">
          Copy as detection draft
        </Button>
      </div>
    </Panel>
  );
}
