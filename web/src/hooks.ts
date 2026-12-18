// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useState } from "react";

export interface Async<T> {
  data?: T;
  error?: Error;
  reload: () => void;
}

/** Runs an API call when deps change and tracks its result. Stale responses are dropped; the previous result stays
 * visible until the new one arrives. */
export function useAsync<T>(fn: () => Promise<T>, deps: readonly unknown[]): Async<T> {
  const [state, setState] = useState<{ data?: T; error?: Error }>({});
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let live = true;
    fn().then(
      (data) => live && setState({ data }),
      (error: Error) => live && setState({ error }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { ...state, reload };
}

/** Wraps an action (a form submit, a button) with busy and error state. */
export function useAction<A extends unknown[]>(fn: (...args: A) => Promise<unknown>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const run = useCallback(
    async (...args: A) => {
      setBusy(true);
      setError(undefined);
      try {
        await fn(...args);
        return true;
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
        return false;
      } finally {
        setBusy(false);
      }
    },
    [fn],
  );
  // call is fn itself, for a Form's onSubmit: the Form shows its errors and busy state.
  return { run, busy, error, setError, call: fn };
}

/** Sets the document title for a page. */
export function useTitle(title: string) {
  useEffect(() => {
    document.title = title ? `${title} · Stashyard` : "Stashyard";
  }, [title]);
}
