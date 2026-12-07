import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { onPending, type PendingKind } from "./pending.ts";

// usePageVisible reports whether the document is visible; timers pause while
// the tab is in the background.
function subscribeVisibility(notify: () => void) {
  document.addEventListener("visibilitychange", notify);
  return () => document.removeEventListener("visibilitychange", notify);
}
export function usePageVisible(): boolean {
  return useSyncExternalStore(subscribeVisibility, () => !document.hidden);
}

// useInterval runs f every period while active and the page is visible.
// There is no global ticker: each view drives only the timers it shows.
export function useInterval(f: () => void, period: number, active = true) {
  const latest = useRef(f);
  latest.current = f;
  const visible = usePageVisible();
  useEffect(() => {
    if (!active || !visible) return;
    const id = window.setInterval(() => latest.current(), period);
    return () => window.clearInterval(id);
  }, [period, active, visible]);
}

// useNow is the current time, refreshed every period while active.
export function useNow(period = 1000, active = true): number {
  const [now, setNow] = useState(() => Date.now());
  useInterval(() => setNow(Date.now()), period, active);
  return now;
}

// useBusy wraps an async action so a second click while it runs is ignored
// (the submit lock) and exposes whether it is running.
export function useBusy(): [boolean, <T>(f: () => Promise<T>) => Promise<T | undefined>] {
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const run = useCallback(async <T,>(f: () => Promise<T>) => {
    if (running.current) return undefined;
    running.current = true;
    setBusy(true);
    try {
      return await f();
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);
  return [busy, run];
}

// useLatest runs loads where only the newest counts: starting one aborts
// the one before it (its requests and its result), so a slow answer for an
// old filter or row can never overwrite a newer one. Unlike useBusy it
// never ignores a call: reads are not submissions. It reports whether the
// newest load is still running; unmounting aborts it.
export function useLatest(): [boolean, <T>(f: (signal: AbortSignal) => Promise<T>) => Promise<T | undefined>] {
  const [loading, setLoading] = useState(false);
  const current = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      current.current?.abort();
      current.current = null;
    },
    [],
  );
  const run = useCallback(async <T,>(f: (signal: AbortSignal) => Promise<T>) => {
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    setLoading(true);
    try {
      const result = await f(controller.signal);
      return controller.signal.aborted ? undefined : result;
    } catch (err) {
      if (controller.signal.aborted) return undefined;
      throw err;
    } finally {
      if (current.current === controller) setLoading(false);
    }
  }, []);
  return [loading, run];
}

// usePending refetches through f whenever the event stream reports a change
// to kind's list.
export function usePending(kind: PendingKind, f: () => void) {
  const latest = useRef(f);
  latest.current = f;
  useEffect(() => onPending(kind, () => latest.current()), [kind]);
}
