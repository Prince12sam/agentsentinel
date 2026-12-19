import { createContext, useContext, useMemo, useState, type ReactNode } from "react";

import type { Period } from "@/services/api";

export type PeriodKey = "24h" | "7d" | "30d";

export const PERIOD_OPTIONS: { key: PeriodKey; label: string; short: string; ms: number }[] = [
  { key: "24h", label: "Last 24 hours", short: "24 H", ms: 24 * 3600 * 1000 },
  { key: "7d", label: "Last 7 days", short: "7 D", ms: 7 * 24 * 3600 * 1000 },
  { key: "30d", label: "Last 30 days", short: "30 D", ms: 30 * 24 * 3600 * 1000 },
];

interface PeriodContextValue {
  key: PeriodKey;
  setKey: (k: PeriodKey) => void;
  /** Resolves the window against "now" at call time, so polling always moves forward. */
  resolve: () => Period & { start: Date; end: Date };
}

const PeriodContext = createContext<PeriodContextValue | null>(null);

export function PeriodProvider({ children }: { children: ReactNode }) {
  const [key, setKey] = useState<PeriodKey>("30d");
  const value = useMemo<PeriodContextValue>(
    () => ({
      key,
      setKey,
      resolve: () => {
        const end = new Date();
        const start = new Date(end.getTime() - PERIOD_OPTIONS.find((o) => o.key === key)!.ms);
        return { start, end, from: start.toISOString(), to: end.toISOString() };
      },
    }),
    [key],
  );
  return <PeriodContext.Provider value={value}>{children}</PeriodContext.Provider>;
}

export function usePeriod(): PeriodContextValue {
  const ctx = useContext(PeriodContext);
  if (!ctx) throw new Error("usePeriod must be used inside PeriodProvider");
  return ctx;
}
