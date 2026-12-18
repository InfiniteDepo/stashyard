// SPDX-License-Identifier: Apache-2.0
// The portal budget's comparison with the target branch (docs/performance.md, "Portal"). A runner's speed varies by
// 20-40% from one job to the next, so a fixed bound alone fails on a slow runner and passes a regression on a fast
// one. In a pull request both builds are measured on the same runner, page loads interleaved (main, the pull
// request, main, ...), and the pull request's p95 is compared with main's.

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

export type Verdict =
  | "ok"
  | "over budget, within noise" // reported only
  | "slower than main"
  | "over budget"
  | "over budget in both"
  | "not measured";

export interface Finding {
  page: string;
  metric: Metric;
  base: number;
  pr: number;
  bound?: number;
  verdict: Verdict;
}

export const failed = (f: Finding) => f.verdict !== "ok" && f.verdict !== "over budget, within noise";

/** The most a p95 of main's value may become within the margin, to a microsecond (so 100 ms allows 125, not
 * 124.99999999999999). */
export const allowed = (value: number, m: Margin = margin) =>
  Math.round((value * (1 + m.ratio) + m.slackMs) * 1000) / 1000;

/** Compares one page's p95 values in the pull request (pr) with main's (base).
 *
 * - A time fails when it is slower than main's beyond the margin.
 * - The bounds in budget.json stay the outer cap. A time over its bound fails when main's is over it too (the
 *   bound no longer holds, whatever made it so), or when it is over by more than the margin, which with main
 *   within the bound is also slower than main by more than the margin. Over by less, with main within, is
 *   reported only: it is the runner's noise around a bound main meets.
 * - Bytes fail when over their bound.
 * - A value that is not a number fails: nothing was measured, and it would pass every comparison. */
export function compare(
  page: string,
  base: Sample,
  pr: Sample,
  bounds: Bounds,
  m: Margin = margin,
): Finding[] {
  return metrics.map((metric) => {
    const b = base[metric];
    const p = pr[metric];
    const bound = bounds[metric];
    const f = (verdict: Verdict): Finding => ({ page, metric, base: b, pr: p, bound, verdict });
    if (!Number.isFinite(b) || !Number.isFinite(p)) return f("not measured");
    if (sizes.includes(metric)) return bound !== undefined && p > bound ? f("over budget") : f("ok");
    if (p > allowed(b, m)) return f("slower than main");
    if (bound === undefined || p <= bound) return f("ok");
    if (b > bound) return f("over budget in both");
    return f("over budget, within noise"); // beyond the margin it is slower than main, above
  });
}

/** Checks one build's p95 values against the bounds alone: the nightly run, and a run without a build to compare
 * with. */
export function check(page: string, pr: Sample, bounds: Bounds): Finding[] {
  return metrics.map((metric) => {
    const p = pr[metric];
    const bound = bounds[metric];
    const f = (verdict: Verdict): Finding => ({ page, metric, base: NaN, pr: p, bound, verdict });
    if (!Number.isFinite(p)) return f("not measured");
    return bound !== undefined && p > bound ? f("over budget") : f("ok");
  });
}

const unit = (metric: Metric) => (sizes.includes(metric) ? " B" : " ms");
const num = (v: number) => (Number.isFinite(v) ? String(Math.round(v)) : "—");

/** A Markdown table of the findings, for the job summary. */
export function table(findings: Finding[], m: Margin = margin): string {
  const compared = findings.some((f) => Number.isFinite(f.base));
  const head = compared
    ? `| Page | Metric | main p95 | PR p95 | Change | Bound | Result |\n|---|---|---|---|---|---|---|\n`
    : `| Page | Metric | p95 | Bound | Result |\n|---|---|---|---|---|\n`;
  const rows = findings.map((f) => {
    const u = unit(f.metric);
    const bound = f.bound === undefined ? "—" : `${f.bound}${u}`;
    const result = failed(f) ? `**${f.verdict}**` : f.verdict;
    if (!compared) return `| ${f.page} | ${f.metric} | ${num(f.pr)}${u} | ${bound} | ${result} |`;
    const change =
      Number.isFinite(f.base) && Number.isFinite(f.pr) && f.base > 0
        ? `${f.pr >= f.base ? "+" : ""}${Math.round((100 * (f.pr - f.base)) / f.base)}%`
        : "—";
    return `| ${f.page} | ${f.metric} | ${num(f.base)}${u} | ${num(f.pr)}${u} | ${change} | ${bound} | ${result} |`;
  });
  const note = compared
    ? `\nA time fails when the pull request's p95 is over ${Math.round(100 * m.ratio)}% + ${m.slackMs} ms slower ` +
      `than main's, measured on the same runner with loads interleaved; bytes fail over their bound. ` +
      `A bound in web/perf/budget.json fails when both builds are over it, or the pull request is over it by more ` +
      `than that margin.\n`
    : "";
  return head + rows.join("\n") + "\n" + note;
}
