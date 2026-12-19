import { Check, Copy, Loader2, X, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";

import { SEVERITY_COLOR } from "@/components/ui/SeverityBadge";

/* ------------------------------------------------------------------ buttons */

type Variant = "default" | "primary" | "danger" | "ghost";

const VARIANT: Record<Variant, string> = {
  default: "border border-border-strong text-text-primary hover:bg-bg-raised",
  primary: "bg-accent-teal text-bg-canvas hover:brightness-110",
  danger: "border border-severity-critical-line bg-severity-critical-soft text-severity-critical hover:brightness-125",
  ghost: "text-text-secondary hover:bg-bg-raised hover:text-text-primary",
};

export function Button({
  icon: Icon,
  variant = "default",
  busy = false,
  size = "md",
  children,
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { icon?: LucideIcon; variant?: Variant; busy?: boolean; size?: "sm" | "md" }) {
  return (
    <button
      type="button"
      {...rest}
      disabled={rest.disabled || busy}
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-card text-label transition disabled:cursor-not-allowed disabled:opacity-50 ${
        size === "sm" ? "h-7 px-2" : "h-9 px-3"
      } ${VARIANT[variant]} ${className}`}
    >
      {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : Icon && <Icon className="h-4 w-4" aria-hidden />}
      {children}
    </button>
  );
}

/* ------------------------------------------------------------------ inputs */

export function Select({
  label,
  value,
  onChange,
  options,
  className = "",
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
  className?: string;
}) {
  return (
    <label
      className={`flex h-9 items-center gap-1.5 rounded-card border border-border-strong bg-bg-surface pl-3 text-label text-text-secondary focus-within:border-accent-teal ${className}`}
    >
      {label}
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-full cursor-pointer appearance-none bg-transparent pr-3 text-text-primary outline-none [&>option]:bg-bg-raised"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Checkbox({ checked, onChange, label, indeterminate = false }: { checked: boolean; onChange: (v: boolean) => void; label: string; indeterminate?: boolean }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      checked={checked}
      onChange={(e) => onChange(e.target.checked)}
      onClick={(e) => e.stopPropagation()}
      className="h-4 w-4 cursor-pointer appearance-none rounded-badge border border-border-strong bg-bg-canvas checked:border-accent-teal checked:bg-accent-teal indeterminate:border-accent-teal indeterminate:bg-accent-teal-soft"
    />
  );
}

export function Toggle({ on, onChange, label, disabled }: { on: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        onChange(!on);
      }}
      className={`relative h-5 w-9 shrink-0 rounded-pill transition disabled:opacity-50 ${on ? "bg-accent-teal" : "bg-border-strong"}`}
    >
      <span className={`absolute top-0.5 h-4 w-4 rounded-pill bg-text-primary transition-all ${on ? "left-[18px]" : "left-0.5"}`} />
    </button>
  );
}

export function TextArea(props: { value: string; onChange: (v: string) => void; placeholder?: string; rows?: number; label: string }) {
  return (
    <textarea
      aria-label={props.label}
      value={props.value}
      rows={props.rows ?? 3}
      placeholder={props.placeholder}
      onChange={(e) => props.onChange(e.target.value)}
      className="w-full resize-none rounded-card border border-border-strong bg-bg-canvas p-2 text-body text-text-primary outline-none placeholder:text-text-muted focus:border-accent-teal"
    />
  );
}

export function TextInput(props: { value: string; onChange: (v: string) => void; placeholder?: string; label: string; className?: string }) {
  return (
    <input
      aria-label={props.label}
      value={props.value}
      placeholder={props.placeholder}
      onChange={(e) => props.onChange(e.target.value)}
      className={`h-9 rounded-card border border-border-strong bg-bg-canvas px-3 text-body text-text-primary outline-none placeholder:text-text-muted focus:border-accent-teal ${props.className ?? ""}`}
    />
  );
}

/* ------------------------------------------------------------------ display */

export function Chip({ children, onRemove }: { children: ReactNode; onRemove?: () => void }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-pill border border-accent-teal bg-accent-teal-soft px-2 py-0.5 text-caption text-accent-teal">
      {children}
      {onRemove && (
        <button type="button" onClick={onRemove} aria-label="Remove filter" className="hover:text-text-primary">
          <X className="h-3 w-3" />
        </button>
      )}
    </span>
  );
}

export function riskColor(score: number): string {
  if (score >= 85) return SEVERITY_COLOR.critical;
  if (score >= 60) return SEVERITY_COLOR.high;
  if (score >= 35) return SEVERITY_COLOR.medium;
  return SEVERITY_COLOR.low;
}

export function RiskBar({ score, width = 56 }: { score: number; width?: number }) {
  return (
    <span className="inline-flex items-center gap-2" title={`Risk ${score} / 100`}>
      <span className="h-1 overflow-hidden rounded-pill bg-border-subtle" style={{ width }}>
        <span className="block h-full rounded-pill" style={{ width: `${Math.max(2, score)}%`, background: riskColor(score) }} />
      </span>
      <span className="w-7 text-right text-label text-text-primary">{score}</span>
    </span>
  );
}

export function Segmented<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: [T, ReactNode][]; label: string }) {
  return (
    <div role="tablist" aria-label={label} className="flex w-fit rounded-card border border-border-strong text-caption">
      {options.map(([key, text]) => (
        <button
          key={key}
          type="button"
          role="tab"
          aria-selected={value === key}
          onClick={() => onChange(key)}
          className={`flex items-center gap-1.5 rounded-card px-2.5 py-1.5 ${
            value === key ? "bg-accent-teal-soft text-accent-teal" : "text-text-secondary hover:text-text-primary"
          }`}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

export function Kpi({ label, value, caption, tone }: { label: string; value: ReactNode; caption?: ReactNode; tone?: string }) {
  return (
    <div className="flex flex-col gap-0.5 rounded-card border border-border-subtle bg-bg-surface px-4 py-3">
      <span className="text-caption uppercase tracking-wide text-text-muted">{label}</span>
      <span className={`text-metric ${tone ?? "text-text-primary"}`}>{value}</span>
      {caption && <span className="text-caption text-text-muted">{caption}</span>}
    </div>
  );
}

export function Panel({ title, icon: Icon, actions, children, className = "" }: { title: ReactNode; icon?: LucideIcon; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`flex min-w-0 flex-col rounded-card border border-border-subtle bg-bg-surface ${className}`}>
      <header className="flex items-center gap-2 border-b border-border-subtle px-4 py-3">
        {Icon && <Icon className="h-4 w-4 text-accent-teal" aria-hidden />}
        <h2 className="flex-1 text-card-title text-text-primary">{title}</h2>
        {actions}
      </header>
      <div className="flex min-h-0 flex-1 flex-col p-4">{children}</div>
    </section>
  );
}

export function ErrorBanner({ error }: { error: Error | null | undefined }) {
  if (!error) return null;
  return (
    <div role="alert" className="rounded-card border border-severity-critical-line bg-severity-critical-soft px-3 py-2 text-label text-severity-critical">
      {error.message}
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex flex-1 items-center justify-center gap-2 py-8 text-label text-text-muted">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> {label}
    </div>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title={label}
      onClick={(e) => {
        e.stopPropagation();
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          window.setTimeout(() => setDone(false), 1500);
        });
      }}
      className="relative inline-flex items-center gap-1 text-caption text-text-muted hover:text-accent-teal"
    >
      {done ? <Check className="h-3.5 w-3.5 text-accent-green" /> : <Copy className="h-3.5 w-3.5" />}
      <span className="sr-only">{label}</span>
    </button>
  );
}

/** JSON with teal keys and redaction markers in red. Text only: never rendered as HTML. */
export function JsonView({ value }: { value: unknown }) {
  const text = JSON.stringify(value, null, 2);
  const parts = text.split(/("(?:[^"\\]|\\.)*"(?=\s*:)|\[REDACTED:[^\]]*\])/g);
  return (
    <pre className="max-h-[420px] overflow-auto rounded-card border border-border-subtle bg-bg-canvas p-3 font-mono text-mono text-text-secondary">
      {parts.map((p, i) =>
        p.startsWith("[REDACTED") ? (
          <span key={i} className="text-severity-critical">{p}</span>
        ) : /^".*"$/.test(p) && i % 2 === 1 ? (
          <span key={i} className="text-accent-teal">{p}</span>
        ) : (
          <span key={i}>{p}</span>
        ),
      )}
    </pre>
  );
}

/* ------------------------------------------------------------------ dialog */

export function Dialog({ title, open, onClose, children, footer }: { title: string; open: boolean; onClose: () => void; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", onKey);
    ref.current?.querySelector<HTMLElement>("select, textarea, input, button")?.focus();
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-bg-canvas/80" onMouseDown={onClose}>
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onMouseDown={(e) => e.stopPropagation()}
        className="flex w-[440px] flex-col gap-3 rounded-card border border-border-strong bg-bg-raised p-5"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-card-title text-text-primary">{title}</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="text-text-muted hover:text-text-primary">
            <X className="h-4 w-4" />
          </button>
        </div>
        {children}
        {footer && <div className="flex justify-end gap-2 pt-1">{footer}</div>}
      </div>
    </div>
  );
}

export function FieldLabel({ children }: { children: ReactNode }) {
  return <span className="text-caption uppercase tracking-wide text-text-muted">{children}</span>;
}
