import { Bell, CalendarDays, Check, ChevronDown, CircleHelp, Loader2, Play } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { setActor, useActor } from "@/hooks/useActor";

import { PERIOD_OPTIONS, usePeriod } from "@/hooks/usePeriod";
import { usePolling } from "@/hooks/usePolling";
import { api } from "@/services/api";

const fmt = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric" });

export function Header({ title, subtitle }: { title: string; subtitle: string }) {
  const period = usePeriod();
  const { start, end } = period.resolve();
  const current = PERIOD_OPTIONS.find((o) => o.key === period.key)!;
  const health = usePolling((s) => api.health(s), [], 10000);
  const summary = usePolling((s) => api.summary(period.resolve(), s), [period.key]);
  const critical = summary.data?.alerts.critical ?? 0;

  return (
    <>
      {health.data?.public_demo && (
        <p role="note" className="shrink-0 border-b border-border-subtle bg-accent-teal-soft px-6 py-1.5 text-caption text-text-primary print:hidden">
          Shared public demo with simulated telemetry. Anyone with the link can change this data, and it goes back
          to the sample data when the server restarts.
        </p>
      )}
      <header className="flex h-header shrink-0 items-center justify-between border-b border-border-subtle px-6">
        <div>
          <h1 className="text-title text-text-primary">{title}</h1>
          <p className="text-caption text-text-muted">{subtitle}</p>
        </div>

        <div className="flex items-center gap-3">
          <ApiStatus ok={health.data?.status === "ok"} unknown={health.loading && !health.data} />

          <PeriodSelect
            short={current.short}
            range={`${fmt.format(start)} – ${fmt.format(end)}`}
            onSelect={period.setKey}
            selected={period.key}
          />

          {health.data?.demo_mode && <ReplayButton />}

          <a
            href={import.meta.env.VITE_API_DOCS_URL ?? "http://localhost:8000/docs"}
            target="_blank"
            rel="noreferrer"
            title="API reference (OpenAPI)"
            className="flex h-9 w-9 items-center justify-center rounded-pill border border-accent-teal text-accent-teal"
          >
            <CircleHelp className="h-[18px] w-[18px]" aria-hidden />
            <span className="sr-only">Help</span>
          </a>

          <Link
            to="/alerts?severity=critical"
            title="Critical alerts in the selected period"
            className="flex h-9 items-center gap-1.5 rounded-pill border border-accent-teal px-3 text-label text-text-primary hover:bg-accent-teal-soft"
          >
            <Bell className="h-4 w-4 text-accent-teal" aria-hidden />
            {critical}
            <span className="sr-only">critical alerts</span>
          </Link>

          <AnalystMenu />
        </div>
      </header>
    </>
  );
}

function ApiStatus({ ok, unknown }: { ok: boolean; unknown: boolean }) {
  const color = unknown ? "bg-text-muted" : ok ? "bg-accent-green" : "bg-severity-critical";
  const label = unknown ? "Checking API" : ok ? "API healthy" : "API unavailable";
  return (
    <span className="flex items-center gap-1.5 text-caption text-text-muted" role="status">
      <span className={`h-2 w-2 rounded-pill ${color}`} aria-hidden />
      {label}
    </span>
  );
}

function PeriodSelect(props: {
  short: string;
  range: string;
  selected: string;
  onSelect: (k: "24h" | "7d" | "30d") => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        className="flex h-9 items-center gap-2 rounded-card border border-accent-teal bg-accent-teal-soft px-3 text-label text-accent-teal"
      >
        <CalendarDays className="h-4 w-4" aria-hidden />
        <span className="rounded-badge border border-accent-teal px-1 text-caption">{props.short}</span>
        {props.range}
        <ChevronDown className="h-4 w-4" aria-hidden />
      </button>
      {open && (
        <ul
          role="listbox"
          className="absolute right-0 z-10 mt-1 w-full overflow-hidden rounded-card border border-border-strong bg-bg-raised py-1"
        >
          {PERIOD_OPTIONS.map((o) => (
            <li key={o.key}>
              <button
                type="button"
                role="option"
                aria-selected={o.key === props.selected}
                onClick={() => {
                  props.onSelect(o.key);
                  setOpen(false);
                }}
                className={`w-full px-3 py-2 text-left text-label hover:bg-bg-surface ${
                  o.key === props.selected ? "text-accent-teal" : "text-text-primary"
                }`}
              >
                {o.label}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ReplayButton() {
  const [state, setState] = useState<"idle" | "running" | "done" | "error">("idle");
  const [message, setMessage] = useState("Replay the simulated sample datasets");

  const run = async () => {
    setState("running");
    try {
      const r = await api.replayDemo();
      setMessage(
        `${r.accepted} events ingested, ${r.duplicates} already present${r.rejected ? `, ${r.rejected} rejected` : ""} (simulated data)`,
      );
      setState("done");
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Replay failed");
      setState("error");
    }
    window.setTimeout(() => setState("idle"), 6000);
  };

  return (
    <button
      type="button"
      onClick={run}
      disabled={state === "running"}
      title={message}
      aria-live="polite"
      className={`flex h-9 items-center gap-2 rounded-card border px-3 text-label disabled:cursor-wait disabled:opacity-60 ${
        state === "error" ? "border-severity-critical text-severity-critical" : "border-border-strong text-text-primary hover:bg-bg-raised"
      }`}
    >
      {state === "running" ? (
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
      ) : state === "done" ? (
        <Check className="h-4 w-4 text-accent-green" aria-hidden />
      ) : (
        <Play className="h-4 w-4" aria-hidden />
      )}
      {state === "done" ? message.split(",")[0] : state === "error" ? "Replay failed" : "Replay demo"}
    </button>
  );
}

/** v0.1 has no accounts: the analyst name is a self-declared label recorded in the audit trail. */
function AnalystMenu() {
  const actor = useActor();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState(actor);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => setName(actor), [actor]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const initials = actor === "console" ? "SA" : actor.slice(0, 2).toUpperCase();
  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-label={`Analyst: ${actor}`}
        title={`Analyst: ${actor}`}
        className="flex h-9 w-9 items-center justify-center rounded-pill bg-accent-teal text-label text-bg-canvas"
      >
        {initials}
      </button>
      {open && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setActor(name);
            setOpen(false);
          }}
          className="absolute right-0 z-20 mt-1 flex w-64 flex-col gap-2 rounded-card border border-border-strong bg-bg-raised p-3"
        >
          <label className="text-caption text-text-muted" htmlFor="analyst-name">Analyst name (recorded in the audit trail)</label>
          <input
            id="analyst-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={40}
            className="h-8 rounded-card border border-border-strong bg-bg-canvas px-2 text-body text-text-primary outline-none focus:border-accent-teal"
          />
          <p className="text-caption text-text-muted">A label, not a login: v0.1 has no user accounts.</p>
          <button type="submit" className="h-8 rounded-card bg-accent-teal text-label text-bg-canvas">Save</button>
        </form>
      )}
    </div>
  );
}
