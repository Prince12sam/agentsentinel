import { useEffect, useRef, useState } from "react";

export interface PollState<T> {
  data: T | null;
  error: Error | null;
  loading: boolean;
}

/**
 * Calls `fetcher` immediately and then every `intervalMs`, while the tab is visible.
 * Re-subscribes when any value in `deps` changes. Keeps the last good data on error.
 */
export function usePolling<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  deps: unknown[],
  intervalMs = 5000,
): PollState<T> {
  const [state, setState] = useState<PollState<T>>({ data: null, error: null, loading: true });
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  useEffect(() => {
    let controller = new AbortController();
    let cancelled = false;

    const run = async () => {
      if (document.visibilityState === "hidden") return;
      controller.abort();
      controller = new AbortController();
      try {
        const data = await fetcherRef.current(controller.signal);
        if (!cancelled) setState({ data, error: null, loading: false });
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === "AbortError")) return;
        setState((s) => ({ data: s.data, error: err as Error, loading: false }));
      }
    };

    setState((s) => ({ ...s, loading: true }));
    run();
    const id = window.setInterval(run, intervalMs);
    document.addEventListener("visibilitychange", run);
    return () => {
      cancelled = true;
      controller.abort();
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", run);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, intervalMs]);

  return state;
}
