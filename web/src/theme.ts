// SPDX-License-Identifier: Apache-2.0
// Light and dark themes: follow the system by default, or the choice saved in this browser. public/theme-init.js
// applies a saved choice before the first paint; this module keeps it in step afterwards, across tabs too.

import { useCallback, useSyncExternalStore } from "react";

export type Theme = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const key = "stashyard.theme";
/** The colour of the browser chrome per theme (the top bar surface); public/theme-init.js uses the same. */
export const themeColor: Record<ResolvedTheme, string> = { light: "#ffffff", dark: "#11161d" };

function read(): Theme {
  try {
    const v = localStorage.getItem(key);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    return "system"; // storage blocked, e.g. in some private modes
  }
}

function write(t: Theme) {
  try {
    if (t === "system") localStorage.removeItem(key);
    else localStorage.setItem(key, t);
  } catch {
    // The choice then lasts for this page only.
  }
}

export function savedTheme(): Theme {
  return read();
}

function darkQuery(): MediaQueryList | undefined {
  return typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-color-scheme: dark)")
    : undefined;
}

/** Sets data-theme on <html> and the theme-color metas, without letting colours animate. */
function apply(t: Theme) {
  const root = document.documentElement;
  root.classList.add("theme-switching");
  if (t === "system") delete root.dataset.theme;
  else root.dataset.theme = t;
  document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]').forEach((m) => {
    const media = m.getAttribute("media") ?? "";
    const own: ResolvedTheme = media.includes("dark") ? "dark" : "light";
    m.content = themeColor[t === "system" ? own : t];
  });
  // Transitions stay off for one frame, so the switch does not fade every colour.
  const done = () => root.classList.remove("theme-switching");
  if (typeof requestAnimationFrame === "function") requestAnimationFrame(() => requestAnimationFrame(done));
  else done();
}

const listeners = new Set<() => void>();
let current: Theme = read();

function notify() {
  listeners.forEach((l) => l());
}

/** Saves and applies a theme choice; other tabs follow through the storage event. */
export function applyTheme(t: Theme) {
  current = t;
  write(t);
  apply(t);
  notify();
}

/** Follows a choice made in another tab, whether or not anything has subscribed (the sign-in page has not). */
function onStorage(e: StorageEvent) {
  if (e.key !== key && e.key !== null) return;
  const next = read();
  if (next === current) return;
  current = next;
  apply(current);
  notify();
}
window.addEventListener("storage", onStorage);

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  const query = darkQuery();
  query?.addEventListener("change", listener);
  return () => {
    listeners.delete(listener);
    query?.removeEventListener("change", listener);
  };
}

const choice = () => current;
const systemDark = () => darkQuery()?.matches ?? false;

/** The theme choice, the theme in effect (useful for icons) and a setter. */
export function useTheme(): { theme: Theme; resolved: ResolvedTheme; setTheme: (t: Theme) => void } {
  const theme = useSyncExternalStore(subscribe, choice, choice);
  const dark = useSyncExternalStore(subscribe, systemDark, () => false);
  const setTheme = useCallback((t: Theme) => applyTheme(t), []);
  const resolved: ResolvedTheme = theme === "system" ? (dark ? "dark" : "light") : theme;
  return { theme, resolved, setTheme };
}
