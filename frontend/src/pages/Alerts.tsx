import { ChevronLeft, ChevronRight, Download, ListChecks, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { BulkDialog } from "@/components/alerts/TriageDialogs";
import { EmptyState } from "@/components/ui/EmptyState";
import { Button, Checkbox, Chip, ErrorBanner, Loading, RiskBar, Select } from "@/components/ui/controls";
import { SEVERITY_COLOR, SeverityBadge, StatusPill } from "@/components/ui/SeverityBadge";
import { usePeriod } from "@/hooks/usePeriod";
import { useResource } from "@/hooks/useResource";
import { downloadCsv } from "@/lib/csv";
import { CATEGORY_LABEL, STATUS_LABEL, timeAgo } from "@/lib/format";
import { api, type AlertFilters } from "@/services/api";
import type { AlertFull, Severity } from "@/types/api";

const PAGE = 25;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const UNRESOLVED = ["open", "investigating", "contained"];
const STATUS_OPTIONS = [
  { value: "unresolved", label: "Not resolved" },
  { value: "all", label: "All" },
  ...["open", "investigating", "contained", "resolved"].map((s) => ({ value: s, label: STATUS_LABEL[s] })),
];
const SORTS = [
  { value: "-risk_score,-created_at", label: "Risk ↓" },
  { value: "-created_at", label: "Newest" },
  { value: "created_at", label: "Oldest" },
  { value: "-severity,-risk_score", label: "Severity ↓" },
  { value: "-confidence,-risk_score", label: "Confidence ↓" },
];

/** URL search params are the single source of filter state, so links and back/forward work. */
function useFilters() {
  const [params, setParams] = useSearchParams();
  const get = (k: string, d = "") => params.get(k) ?? d;
  const filters = {
    severity: get("severity", "all"),
    status: get("status", "unresolved"),
    category: get("category", "all"),
    agent: get("agent", "all"),
    repository: get("repository", "all"),
    rule: get("rule", "all"),
    session: get("session"),
    q: get("q"),
    sort: get("sort", SORTS[0].value),
  };
  const set = (patch: Partial<typeof filters>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      const defaults: Record<string, string> = { severity: "all", status: "unresolved", category: "all", agent: "all", repository: "all", rule: "all", sort: SORTS[0].value };
      if (!v || v === defaults[k]) next.delete(k);
      else next.set(k, v);
    }
    setParams(next, { replace: true });
  };
  return { filters, set, params };
}

export function toApiFilters(f: ReturnType<typeof useFilters>["filters"], withSeverity = true): AlertFilters {
  return {
    severity: withSeverity && f.severity !== "all" ? [f.severity] : undefined,
    status: f.status === "all" ? undefined : f.status === "unresolved" ? UNRESOLVED : [f.status],
    category: f.category !== "all" ? [f.category] : undefined,
    rule_id: f.rule !== "all" ? [f.rule] : undefined,
    agent_id: f.agent !== "all" ? f.agent : undefined,
    repository: f.repository !== "all" ? f.repository : undefined,
    session_id: f.session || undefined,
    q: f.q || undefined,
    sort: f.sort,
  };
}

export default function Alerts() {
  const navigate = useNavigate();
  const period = usePeriod();
  const { filters, set, params } = useFilters();
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkOpen, setBulkOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [search, setSearch] = useState(filters.q);
  const searchRef = useRef<HTMLInputElement>(null);
  const page = cursors.length - 1;
  const apiFilters = useMemo(() => toApiFilters(filters), [params.toString()]); // eslint-disable-line react-hooks/exhaustive-deps

  // A filter change starts again from page 1 and clears the selection.
  useEffect(() => {
    setCursors([undefined]);
    setSelected(new Set());
  }, [params.toString(), period.key]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const t = window.setTimeout(() => search !== filters.q && set({ q: search }), 300);
    return () => window.clearTimeout(t);
  }, [search]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement).tagName;
      if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const list = useResource(
    (s) => api.searchAlerts(period.resolve(), { ...apiFilters, limit: PAGE, cursor: cursors[page] }, s),
    [apiFilters, cursors, period.key],
    15000,
  );
  // Tab counts honour every filter except severity itself.
  const counts = useResource(
    async (s) => {
      const base = toApiFilters(filters, false);
      const res = await Promise.all([undefined, ...SEVERITIES].map((sev) =>
        api.searchAlerts(period.resolve(), { ...base, severity: sev ? [sev] : undefined, limit: 1 }, s)));
      return Object.fromEntries(["all", ...SEVERITIES].map((k, i) => [k, res[i].total]));
    },
    [params.toString(), period.key],
    15000,
  );
  const agents = useResource((s) => api.agents(s), []);
  const rules = useResource((s) => api.rules(s), []);

  const items = list.data?.items ?? [];
  const total = list.data?.total ?? 0;
  const allChecked = items.length > 0 && items.every((a) => selected.has(a.alert_id));
  const repos = [...new Set((agents.data?.items ?? []).flatMap((a) => a.repositories))].sort();

  const open = (a: AlertFull) =>
    navigate(`/alerts/${a.alert_id}`, { state: { ids: items.map((x) => x.alert_id), from: `/alerts?${params}` } });

  const exportCsv = async () => {
    setExporting(true);
    try {
      const rows: AlertFull[] = [];
      let cursor: string | undefined;
      do {
        const p = await api.searchAlerts(period.resolve(), { ...apiFilters, limit: 200, cursor });
        rows.push(...p.items);
        cursor = p.next_cursor ?? undefined;
      } while (cursor && rows.length < 5000);
      downloadCsv(
        `agentsentinel-alerts-${new Date().toISOString().slice(0, 10)}.csv`,
        ["alert_id", "rule_id", "severity", "status", "disposition", "title", "category", "agent_id", "repository", "session_id", "risk_score", "confidence", "assignee", "mitre", "evidence_snippet", "recommended_action", "created_at"],
        rows.map((a) => [a.alert_id, a.rule_id, a.severity, a.status, a.disposition, a.title, a.threat_category, a.agent_id, a.repository, a.session_id, a.risk_score, a.confidence, a.assignee, a.mitre_mapping.map((m) => m.technique_id).join(" "), a.evidence_snippet?.text ?? "", a.recommended_action, a.created_at]),
      );
    } finally {
      setExporting(false);
    }
  };

  const chips: { label: string; clear: () => void }[] = [];
  if (filters.status !== "unresolved") chips.push({ label: `Status: ${STATUS_OPTIONS.find((o) => o.value === filters.status)?.label}`, clear: () => set({ status: "unresolved" }) });
  if (filters.category !== "all") chips.push({ label: `Category: ${CATEGORY_LABEL[filters.category] ?? filters.category}`, clear: () => set({ category: "all" }) });
  if (filters.agent !== "all") chips.push({ label: `Agent: ${filters.agent}`, clear: () => set({ agent: "all" }) });
  if (filters.repository !== "all") chips.push({ label: `Repository: ${filters.repository}`, clear: () => set({ repository: "all" }) });
  if (filters.rule !== "all") chips.push({ label: `Rule: ${filters.rule}`, clear: () => set({ rule: "all" }) });
  if (filters.session) chips.push({ label: `Session: ${filters.session}`, clear: () => set({ session: "" }) });
  if (filters.q) chips.push({ label: `Search: “${filters.q}”`, clear: () => { setSearch(""); set({ q: "" }); } });

  return (
    <div className="flex min-w-[1000px] flex-col gap-3">
      <div className="flex items-center justify-between">
        <div role="tablist" aria-label="Severity" className="flex rounded-card border border-border-strong p-0.5 text-label">
          {(["all", ...SEVERITIES] as const).map((k) => (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={filters.severity === k}
              onClick={() => set({ severity: k })}
              className={`flex items-center gap-1.5 rounded-card px-3 py-1.5 capitalize ${filters.severity === k ? "bg-accent-teal-soft text-text-primary" : "text-text-secondary hover:text-text-primary"}`}
            >
              {k !== "all" && <span className="h-1.5 w-1.5 rounded-pill" style={{ background: SEVERITY_COLOR[k] }} aria-hidden />}
              {k}
              <span className="text-text-muted">{counts.data?.[k] ?? "–"}</span>
            </button>
          ))}
        </div>
        <div className="flex gap-2">
          <Button icon={ListChecks} disabled={!selected.size} onClick={() => setBulkOpen(true)}>
            Bulk actions{selected.size ? ` (${selected.size})` : ""}
          </Button>
          <Button icon={Download} busy={exporting} disabled={!total} onClick={exportCsv}>
            Export CSV
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <label className="flex h-9 min-w-[280px] flex-1 items-center gap-2 rounded-card border border-border-strong bg-bg-surface px-3 focus-within:border-accent-teal">
          <Search className="h-4 w-4 text-text-muted" aria-hidden />
          <input
            ref={searchRef}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search title, alert ID, evidence, event ID…"
            aria-label="Search alerts"
            className="flex-1 bg-transparent text-body text-text-primary outline-none placeholder:text-text-muted"
          />
          <kbd className="rounded-badge border border-border-strong px-1.5 text-caption text-text-muted">/</kbd>
        </label>
        <Select label="Status" value={filters.status} onChange={(v) => set({ status: v })} options={STATUS_OPTIONS} />
        <Select label="Category" value={filters.category} onChange={(v) => set({ category: v })}
          options={[{ value: "all", label: "All" }, ...Object.entries(CATEGORY_LABEL).map(([value, label]) => ({ value, label }))]} />
        <Select label="Rule" value={filters.rule} onChange={(v) => set({ rule: v })}
          options={[{ value: "all", label: "All" }, ...(rules.data ?? []).map((r) => ({ value: r.rule_id, label: r.rule_id }))]} />
        <Select label="Agent" value={filters.agent} onChange={(v) => set({ agent: v })}
          options={[{ value: "all", label: "All" }, ...(agents.data?.items ?? []).map((a) => ({ value: a.agent_id, label: a.agent_id }))]} />
        <Select label="Repository" value={filters.repository} onChange={(v) => set({ repository: v })}
          options={[{ value: "all", label: "All" }, ...repos.map((r) => ({ value: r, label: r }))]} />
        <Select label="Sort" value={filters.sort} onChange={(v) => set({ sort: v })} options={SORTS} />
      </div>

      <div className="flex min-h-6 items-center gap-2 text-caption text-text-muted">
        <span>Filters</span>
        {chips.length ? chips.map((c) => <Chip key={c.label} onRemove={c.clear}>{c.label}</Chip>) : <span className="text-text-secondary">Not resolved · {period.key}</span>}
        {chips.length > 0 && (
          <button type="button" className="text-text-secondary hover:text-text-primary" onClick={() => { setSearch(""); set({ status: "unresolved", category: "all", agent: "all", repository: "all", rule: "all", session: "", q: "" }); }}>
            Clear all
          </button>
        )}
        <span className="ml-auto">{total} result{total === 1 ? "" : "s"} · sorted by {SORTS.find((s) => s.value === filters.sort)?.label ?? "risk"}</span>
      </div>

      <ErrorBanner error={list.error} />

      <div className="overflow-hidden rounded-card border border-border-subtle bg-bg-surface">
        <table className="w-full table-fixed text-left">
          <thead className="border-b border-border-subtle text-caption uppercase tracking-wide text-text-muted">
            <tr className="[&>th]:px-3 [&>th]:py-2.5 [&>th]:font-normal">
              <th className="w-10">
                <Checkbox label="Select all on this page" checked={allChecked} indeterminate={!allChecked && items.some((a) => selected.has(a.alert_id))}
                  onChange={(v) => setSelected(v ? new Set(items.map((a) => a.alert_id)) : new Set())} />
              </th>
              <th className="w-[104px]">Severity</th>
              <th>Alert</th>
              <th className="w-[130px]">Agent</th>
              <th className="w-[130px]">Repository</th>
              <th className="w-[110px]">Risk</th>
              <th className="w-[90px]">Confidence</th>
              <th className="w-[116px]">Status</th>
              <th className="w-[120px]">MITRE</th>
              <th className="w-[96px]">Created</th>
              <th className="w-8" />
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr
                key={a.alert_id}
                onClick={() => open(a)}
                className={`h-[52px] cursor-pointer border-b border-border-subtle text-body last:border-0 hover:bg-bg-raised [&>td]:px-3 ${selected.has(a.alert_id) ? "bg-accent-teal-soft/50" : ""}`}
              >
                <td>
                  <Checkbox label={`Select ${a.alert_id}`} checked={selected.has(a.alert_id)}
                    onChange={(v) => setSelected((s) => { const n = new Set(s); if (v) n.add(a.alert_id); else n.delete(a.alert_id); return n; })} />
                </td>
                <td><SeverityBadge severity={a.severity} /></td>
                <td className="truncate">
                  <div className="truncate text-text-primary" title={a.title}>{a.title}</div>
                  <div className="truncate text-caption text-text-muted">
                    <span className="font-mono">{a.alert_id}</span> · {a.rule_id} · {CATEGORY_LABEL[a.threat_category] ?? a.threat_category}
                    {a.occurrences > 1 && ` · ×${a.occurrences}`}
                  </div>
                </td>
                <td className="truncate font-mono text-mono text-text-primary">{a.agent_id}</td>
                <td className="truncate text-text-secondary">{a.repository}</td>
                <td><RiskBar score={a.risk_score} /></td>
                <td className="text-text-secondary">{a.confidence}%</td>
                <td><StatusPill status={a.status} /></td>
                <td className="truncate font-mono text-mono text-accent-teal" title={a.mitre_mapping.map((m) => `${m.technique_id} ${m.name}`).join("\n")}>
                  {a.mitre_mapping[0]?.technique_id ?? "—"}
                </td>
                <td className="text-caption text-text-muted">{timeAgo(a.created_at)}</td>
                <td><ChevronRight className="h-4 w-4 text-text-muted" aria-hidden /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.loading && !list.data && <Loading />}
        {list.data && !items.length && (
          <div className="py-10">
            <EmptyState message="No alerts match these filters" hint="Widen the period or clear filters. Benign activity produces no alerts by design." />
          </div>
        )}
        <div className="flex items-center justify-between border-t border-border-subtle px-4 py-2.5 text-caption text-text-muted">
          <span>{total ? `Showing ${page * PAGE + 1}–${page * PAGE + items.length} of ${total} alerts` : "No alerts"}</span>
          <div className="flex items-center gap-2">
            <span>Page {page + 1} of {Math.max(1, Math.ceil(total / PAGE))}</span>
            <Button size="sm" icon={ChevronLeft} disabled={page === 0} onClick={() => setCursors((c) => c.slice(0, -1))} aria-label="Previous page" />
            <Button size="sm" icon={ChevronRight} disabled={!list.data?.next_cursor} onClick={() => setCursors((c) => [...c, list.data!.next_cursor!])} aria-label="Next page" />
          </div>
        </div>
      </div>

      <BulkDialog
        open={bulkOpen}
        alerts={items.filter((a) => selected.has(a.alert_id))}
        onClose={() => setBulkOpen(false)}
        onDone={(caseId) => {
          setBulkOpen(false);
          setSelected(new Set());
          list.reload();
          counts.reload();
          if (caseId) navigate(`/investigations?case=${caseId}`);
        }}
      />
    </div>
  );
}
