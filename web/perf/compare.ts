// SPDX-License-Identifier: Apache-2.0
// The portal budget's comparison with the target branch (docs/performance.md, "Portal"). A runner's speed varies by
// 20-40% from one job to the next, so a fixed time bound alone fails on a slow runner and passes a regression on a
// fast one. On a pull request (and a push to main) both builds are measured on the same runner, page loads
// interleaved, and the change's p95 times are compared with main's; the time bounds are enforced nightly.

export type Metric = "visible" | "lcp" | "tbt" | "js" | "css";
export const metrics: Metric[] = ["visible", "lcp", "tbt", "js", "css"];
/** Times, in ms: compared with main's, within the noise margin. */
export const timings: Metric[] = ["visible", "lcp", "tbt"];
/** Bytes transferred: the same on every run, so checked against their bound alone. */
export const sizes: Metric[] = ["js", "css"];

export type Sample = Record<Metric, number>;
export type Bounds = Partial<Record<Metric, number>>;

/** How much slower than main a p95 may be before it counts as slower: a share of main's, plus a little time, so a
 * page that takes 5 ms does not fail on 2 ms of noise. */
export interface Margin {
  ratio: number;
  slackMs: number;
}
export const margin: Margin = { ratio: 0.15, slackMs: 10 };
/** Total Blocking Time's margin: the same share, plus 50 ms. TBT counts only the part of each long task beyond 50 ms,
 * so it jumps between 0 and tens of ms with one task more or less (a page measured 27 ms against main's 8 on a change
 * that did not touch the portal), which 10 ms cannot hold. 50 ms is one long task's worth, the threshold TBT itself
 * uses. The nightly bound (budget.json, 50 ms on desktop) still applies to it. */
export const tbtMargin: Margin = { ratio: 0.15, slackMs: 50 };

export type Verdict =
  | "ok"
  | "over its time bound (enforced nightly)" // reported only
  | "new, no baseline" // reported only: the page is not in main
  | "slower than main"
  | "over budget"
  | "not measured";

export interface Finding {
  page: string;
  metric: Metric;
  base: number;
  pr: number;
  bound?: number;
  verdict: Verdict;
}

const reported: Verdict[] = ["ok", "over its time bound (enforced nightly)", "new, no baseline"];
export const failed = (f: Finding) => !reported.includes(f.verdict);

/** The most a p95 of main's value may become within the margin, to a microsecond (so 100 ms allows 125, not
 * 124.99999999999999). */
export const allowed = (value: number, m: Margin = margin) =>
  Math.round((value * (1 + m.ratio) + m.slackMs) * 1000) / 1000;

/** Compares one page's p95 values in the change (pr) with the target branch's (base), measured on the same runner:
 * the gate of pull requests and of pushes to main.
 *
 * - A time fails only when it is slower than main's beyond the margin. Its bound in budget.json is reported, not
 *   enforced here: on a slow runner main itself goes over it. The nightly run enforces it (check).
 * - Bytes fail over their bound: they depend on the build, not on the runner.
 * - A value that is not a finite number fails: nothing was measured, and it would pass every comparison. */
export function compare(
  page: string,
  base: Sample,
  pr: Sample,
  bounds: Bounds,
  m: Margin = margin,
  tbt: Margin = tbtMargin,
): Finding[] {
  return metrics.map((metric) => {
    const b = base[metric];
    const p = pr[metric];
    const bound = bounds[metric];
    const f = (verdict: Verdict): Finding => ({ page, metric, base: b, pr: p, bound, verdict });
    if (!Number.isFinite(b) || !Number.isFinite(p)) return f("not measured");
    if (sizes.includes(metric)) return bound !== undefined && p > bound ? f("over budget") : f("ok");
    if (p > allowed(b, metric === "tbt" ? tbt : m)) return f("slower than main");
    return bound !== undefined && p > bound ? f("over its time bound (enforced nightly)") : f("ok");
  });
}

/** A page of the change that main does not have: no baseline for its times, which are reported; its bytes are
 * checked against their bound. */
export function compareNew(page: string, pr: Sample, bounds: Bounds): Finding[] {
  return metrics.map((metric) => {
    const p = pr[metric];
    const bound = bounds[metric];
    const f = (verdict: Verdict): Finding => ({ page, metric, base: NaN, pr: p, bound, verdict });
    if (!Number.isFinite(p)) return f("not measured");
    if (sizes.includes(metric)) return bound !== undefined && p > bound ? f("over budget") : f("ok");
    return f("new, no baseline");
  });
}

/** Checks one build's p95 values against the bounds alone, times included: the nightly run, which catches slow
 * drift over many changes that each stay within the margin. */
export function check(page: string, pr: Sample, bounds: Bounds): Finding[] {
  return metrics.map((metric) => {
    const p = pr[metric];
    const bound = bounds[metric];
    const f = (verdict: Verdict): Finding => ({ page, metric, base: NaN, pr: p, bound, verdict });
    if (!Number.isFinite(p)) return f("not measured");
    return bound !== undefined && p > bound ? f("over budget") : f("ok");
  });
}

/** The median of several runs' p95 values, per metric: the nightly run measures every page PORTAL_PERF_REPEAT
 * times and checks the bounds on this, so one run on a slow stretch of the runner does not fail it. With an even
 * count, the mean of the two middle values. A metric any run did not measure (not a finite number) has no median
 * (NaN), so check fails it as not measured. */
export function medianOf(runs: Sample[]): Sample {
  return Object.fromEntries(
    metrics.map((m) => {
      const values = runs.map((r) => r[m]);
      if (values.length === 0 || !values.every(Number.isFinite)) return [m, NaN];
      const sorted = [...values].sort((x, y) => x - y);
      const mid = Math.floor(sorted.length / 2);
      const upper = sorted[mid] ?? NaN;
      return [m, sorted.length % 2 ? upper : ((sorted[mid - 1] ?? NaN) + upper) / 2];
    }),
  ) as Sample;
}

/** What a repeated measurement's runs are checked on: the median of their p95 times (medianOf), so one noisy run
 * does not decide, but the largest of their bytes, so bytes are held to every run as a single run was. */
export function combineRuns(runs: Sample[]): Sample {
  const combined = medianOf(runs);
  for (const m of sizes) {
    const values = runs.map((r) => r[m]);
    combined[m] = values.length > 0 && values.every(Number.isFinite) ? Math.max(...values) : NaN;
  }
  return combined;
}

/** Compares repeated runs of the same-runner comparison (PORTAL_PERF_REPEAT with a target branch): the median of the
 * change's p95 times over every run against the median of main's, per page and metric, with compare's margins, and
 * the largest bytes of any run against their bounds (combineRuns). One run on a noisy stretch of the runner no longer decides the result; a real slowdown shows in every run
 * and so in the median. */
export function compareRuns(page: string, base: Sample[], pr: Sample[], bounds: Bounds): Finding[] {
  return compare(page, combineRuns(base), combineRuns(pr), bounds);
}

/** Which pages to measure on each side, by name: in both (compared), only in the change (new), only in main
 * (removed, reported). */
export function plan<P extends { name: string }>(
  pr: P[],
  main: P[],
): { both: { pr: P; main: P }[]; added: P[]; removed: P[] } {
  const inMain = new Map(main.map((p) => [p.name, p]));
  const inPr = new Set(pr.map((p) => p.name));
  const both: { pr: P; main: P }[] = [];
  const added: P[] = [];
  for (const p of pr) {
    const m = inMain.get(p.name);
    if (m) both.push({ pr: p, main: m });
    else added.push(p);
  }
  return { both, added, removed: main.filter((p) => !inPr.has(p.name)) };
}

const unit = (metric: Metric) => (sizes.includes(metric) ? " B" : " ms");
const num = (v: number, u: string) => (Number.isFinite(v) ? `${Math.round(v)}${u}` : "—");

/** A Markdown table of the findings, for the job summary. */
export function table(
  findings: Finding[],
  m: Margin = margin,
  removed: string[] = [],
  tbt: Margin = tbtMargin,
): string {
  const compared =
    findings.some((f) => Number.isFinite(f.base)) || findings.some((f) => f.verdict === "new, no baseline");
  const head = compared
    ? `| Page | Metric | main p95 | PR p95 | Change | Bound | Result |\n|---|---|---|---|---|---|---|\n`
    : `| Page | Metric | p95 | Bound | Result |\n|---|---|---|---|---|\n`;
  const rows = findings.map((f) => {
    const u = unit(f.metric);
    const bound = f.bound === undefined ? "—" : `${f.bound}${u}`;
    const result = failed(f) ? `**${f.verdict}**` : f.verdict;
    if (!compared) return `| ${f.page} | ${f.metric} | ${num(f.pr, u)} | ${bound} | ${result} |`;
    const change =
      Number.isFinite(f.base) && Number.isFinite(f.pr) && f.base > 0
        ? `${f.pr >= f.base ? "+" : ""}${Math.round((100 * (f.pr - f.base)) / f.base)}%`
        : "—";
    return `| ${f.page} | ${f.metric} | ${num(f.base, u)} | ${num(f.pr, u)} | ${change} | ${bound} | ${result} |`;
  });
  const gone = removed.length ? `\nRemoved (in main, not in this change): ${removed.join(", ")}.\n` : "";
  const note = compared
    ? `\nA time fails when this change's p95 is more than ${Math.round(100 * m.ratio)}% + ${m.slackMs} ms slower ` +
      `(blocking time: ${Math.round(100 * tbt.ratio)}% + ${tbt.slackMs} ms, one long task's worth) ` +
      `than main's, measured on the same runner with page loads interleaved; its bound in web/perf/budget.json is ` +
      `shown for information, and enforced by the nightly run. Bytes fail over their bound.\n`
    : "";
  return head + rows.join("\n") + "\n" + gone + note;
}

/** The most the nightly time bounds may be scaled for a slow runner (calibrate): a runner that needs more fails. */
export const maxCpuFactor = 1.5;

/** The runner's speed against the reference runner's, from the CPU benchmark at the start of the nightly run
 * (portal.perf.ts, cpuScore; higher is faster). */
export interface Calibration {
  score: number;
  reference?: number;
  /** What the time bounds are multiplied by: reference / score, never below 1 and never above maxCpuFactor. */
  factor: number;
  /** The runner needs more than maxCpuFactor, or the benchmark measured nothing: the run must fail. */
  tooSlow: boolean;
}

/** The nightly bounds' scale for this runner: reference / score, to two decimals, at least 1 (a faster runner keeps
 * the bounds). Over maxCpuFactor, or a score that is not a positive number, is too slow: the bounds are never
 * loosened further. Without a reference, the bounds are not scaled. */
export function calibrate(score: number, reference?: number, cap: number = maxCpuFactor): Calibration {
  if (reference === undefined) return { score, factor: 1, tooSlow: false };
  const raw = Number.isFinite(score) && score > 0 ? reference / score : NaN;
  if (!Number.isFinite(raw) || raw > cap) return { score, reference, factor: cap, tooSlow: true };
  return { score, reference, factor: Math.max(1, Math.round(raw * 100) / 100), tooSlow: false };
}

/** The bounds with their times multiplied by factor, rounded up to a whole ms; bytes unchanged. */
export function scaleBounds(bounds: Bounds, factor: number): Bounds {
  const scaled: Bounds = { ...bounds };
  for (const m of timings) {
    const b = bounds[m];
    if (b !== undefined) scaled[m] = Math.ceil(Math.round(b * factor * 1000) / 1000);
  }
  return scaled;
}
