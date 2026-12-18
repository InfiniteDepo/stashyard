// SPDX-License-Identifier: Apache-2.0
// A small History API router: the portal lives under /ui/ and the server serves index.html for every path there.

import { useEffect, useState, type AnchorHTMLAttributes, type MouseEvent } from "react";

export const base = "/ui";

function current(): string {
  const p = window.location.pathname;
  return (p.startsWith(base) ? p.slice(base.length) : p) || "/";
}

const listeners = new Set<() => void>();
window.addEventListener("popstate", () => listeners.forEach((l) => l()));

/** Goes to a portal path such as "/repositories/libs?tab=browse". */
export function navigate(to: string, opts: { replace?: boolean } = {}) {
  const url = base + (to.startsWith("/") ? to : "/" + to);
  if (opts.replace) window.history.replaceState(null, "", url);
  else window.history.pushState(null, "", url);
  listeners.forEach((l) => l());
  if (!opts.replace) window.scrollTo(0, 0);
}

/**
 * The portal path a "next" parameter names, for going back where a person was after signing in; "/" when it names
 * none safely. Only a path on this origin counts, given as a portal path ("/repositories/libs?tab=browse") or with
 * the base ("/ui/repositories/libs"): never another site ("https://evil.example", "//evil.example",
 * "/\evil.example", which browsers read as "//"), another scheme ("javascript:..."), or the sign-in page itself.
 */
export function safeNext(next: string | null | undefined, origin = window.location.origin): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/";
  // Control characters (a tab or newline inside "//") are dropped by URL parsers: refuse rather than reason.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(next)) return "/";
  let url: URL;
  try {
    url = new URL(next, origin);
  } catch {
    return "/";
  }
  if (url.origin !== origin) return "/";
  let path = url.pathname;
  if (path === base || path.startsWith(base + "/")) path = path.slice(base.length) || "/";
  if (path === "/login") return "/";
  return path + url.search + url.hash;
}

export interface Location {
  path: string;
  query: URLSearchParams;
}

export function useLocation(): Location {
  const [, setTick] = useState(0);
  useEffect(() => {
    const l = () => setTick((t) => t + 1);
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  }, []);
  return { path: current(), query: new URLSearchParams(window.location.search) };
}

/** Matches "/repositories/:name" against a path; returns the parameters, or null. */
export function match(pattern: string, path: string): Record<string, string> | null {
  const ps = pattern.split("/").filter(Boolean);
  const xs = path.split("/").filter(Boolean);
  if (ps.length !== xs.length) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < ps.length; i++) {
    const p = ps[i] as string;
    const x = xs[i] as string;
    if (p.startsWith(":")) {
      try {
        out[p.slice(1)] = decodeURIComponent(x);
      } catch {
        return null; // malformed escape such as %E0: no route matches, so the page shows "not found"
      }
    } else if (p !== x) return null;
  }
  return out;
}

type LinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & { to: string };

/** An in-portal link: a real href (so it opens in a new tab and works without script), routed in place on click. */
export function Link({ to, onClick, children, ...rest }: LinkProps) {
  const handle = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={base + to} onClick={handle} {...rest}>
      {children}
    </a>
  );
}
