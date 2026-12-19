import { Inbox } from "lucide-react";

/** Shown instead of placeholder numbers. Principle 4: real data only. */
export function EmptyState({ message = "No data in this period", hint }: { message?: string; hint?: string }) {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-1.5 py-4 text-center">
      <Inbox className="h-5 w-5 text-text-muted" strokeWidth={1.5} aria-hidden />
      <p className="text-label text-text-secondary">{message}</p>
      {hint && <p className="max-w-[240px] text-caption text-text-muted">{hint}</p>}
    </div>
  );
}
