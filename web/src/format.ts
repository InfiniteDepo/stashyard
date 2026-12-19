// SPDX-License-Identifier: Apache-2.0
// Display helpers.

const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

export function bytes(n: number | undefined | null): string {
  if (n === undefined || n === null || !Number.isFinite(n)) return "–";
  let v = n;
  let i = 0;
  while (Math.abs(v) >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function date(s: string | undefined | null): string {
  if (!s) return "–";
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const steps: [number, Intl.RelativeTimeFormatUnit][] = [
  [60, "second"],
  [3600, "minute"],
  [86400, "hour"],
  [86400 * 30, "day"],
  [86400 * 365, "month"],
  [Infinity, "year"],
];

// One formatter for every call: building one is far slower than using it, and a folder listing formats a
// thousand dates at once.
let rtf: Intl.RelativeTimeFormat | undefined;

/** "3 days ago", "in 2 hours". */
export function relative(s: string | undefined | null, now = Date.now()): string {
  if (!s) return "never";
  const t = new Date(s).getTime();
  if (Number.isNaN(t)) return "–";
  const diff = (t - now) / 1000;
  const abs = Math.abs(diff);
  rtf ??= new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  let unit: Intl.RelativeTimeFormatUnit = "second";
  let div = 1;
  for (const [limit, u] of steps) {
    unit = u;
    if (abs < limit) break;
    div = limit;
  }
  return rtf.format(Math.round(diff / div), unit);
}

/** Splits a comma or newline separated list, dropping empty items. */
export function list(s: string): string[] {
  return s
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/**
 * Splits a package URL into the package (without version, qualifiers or subpath) and that package at its version
 * (without qualifiers): the two SBOM scopes of an artifact.
 */
export function purlScopes(purl: string): { pkg: string; version: string | null } {
  const bare = purl.split(/[?#]/)[0] ?? purl;
  const at = bare.indexOf("@", bare.lastIndexOf("/") + 1);
  return at < 0 ? { pkg: bare, version: null } : { pkg: bare.slice(0, at), version: bare };
}

const severityOrder = ["unknown", "low", "medium", "high", "critical"];

/** A vulnerability severity as a number for sorting (critical highest); undefined when there is none. */
export function severityRank(s: string | null | undefined): number | undefined {
  if (!s) return undefined;
  return Math.max(0, severityOrder.indexOf(s.toLowerCase()));
}
