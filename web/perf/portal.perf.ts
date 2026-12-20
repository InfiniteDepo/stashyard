// SPDX-License-Identifier: Apache-2.0
// The portal's performance budget (docs/performance.md, "Portal"; run by test/perf/portal.sh): each main page is
// loaded cold (a new browser context, so nothing cached) PORTAL_PERF_RUNS times after one warm-up load, and the
// p95 of each measurement is checked:
//
//   visible  ms from navigation until the page's content shows (its marker below is in the DOM): what the
//            person waits for, data included
//   lcp      Largest Contentful Paint, ms
//   tbt      Total Blocking Time until content is visible: the part over 50 ms of each long task, summed
//   js, css  bytes transferred for the page's scripts and style sheets (compressed, as served)
//
// With PORTAL_PERF_BASE_URL (pull requests and pushes to main in CI), a node of the target branch is measured too,
// on the same runner, its loads interleaved with the change's in alternating order. The change's p95 times fail
// only when slower than main's beyond the margin, its bytes over their bound; the time bounds are reported
// (perf/compare.ts). Without it (nightly), each p95, times included, is checked against its bound. Either way, when
// the run is repeated (PORTAL_PERF_REPEAT, test/perf/portal.sh), the last run checks the median of every run's p95:
// the change's median against main's, or against the bounds.
//
// A bound comes from measurements with its headroom stated (budget.json, docs/performance.md); a page without a
// bound is measured and reported only. Bounds are never loosened to pass: a page over its bound is a regression
// to fix, or a deliberate change whose new numbers are measured and explained in the change that makes it.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test, expect, type Browser, type BrowserContext } from "@playwright/test";
import {
  calibrate,
  check,
  compareNew,
  compareRuns,
  failed,
  combineRuns,
  maxCpuFactor,
  metrics,
  plan,
  scaleBounds,
  table,
  type Bounds,
  type Calibration,
  type Finding,
  type Metric,
  type Sample,
} from "./compare";

const base = process.env.STASHYARD_PERF_URL ?? "http://127.0.0.1:18090";
/** The target branch's node, to compare with; unset, the bounds alone are checked. */
const mainUrl = process.env.PORTAL_PERF_BASE_URL || undefined;
/** Delays each API response of the pull request's node by this many ms: only to show the comparison fails on a
 * slowdown (docs/performance.md, "Portal"). */
const injectDelay = Number(process.env.PORTAL_PERF_INJECT_DELAY_MS ?? "0");
const summaryOut = process.env.PORTAL_PERF_SUMMARY ?? "perf-results/portal-summary.md";
const runs = Number(process.env.PORTAL_PERF_RUNS ?? "20");
// No loads would give no p95 (NaN), which no bound catches: a run that measures nothing must fail, not pass.
if (!Number.isInteger(runs) || runs < 1)
  throw new Error(`PORTAL_PERF_RUNS must be a positive integer, not ${process.env.PORTAL_PERF_RUNS}`);
const profile = (process.env.PORTAL_PERF_PROFILE ?? "desktop") as Profile;
const out = process.env.PORTAL_PERF_OUT ?? "perf-results/portal.json";
/** The measurement is repeated PORTAL_PERF_REPEAT times (3 in CI and nightly), one Playwright run per round
 * (test/perf/portal.sh), and this is round PORTAL_PERF_ROUND. Earlier rounds measure, record and report; the last
 * checks the median of every round's p95 times and the largest of its bytes (compare.ts, combineRuns): against the bounds alone (nightly), or, with main
 * measured alongside, the change's median against main's (compareRuns). It reads the earlier rounds' results files
 * from PORTAL_PERF_PREVIOUS (colon-separated). */
const repeat = Number(process.env.PORTAL_PERF_REPEAT ?? "1");
const round = Number(process.env.PORTAL_PERF_ROUND ?? String(repeat));
if (!Number.isInteger(repeat) || repeat < 1 || !Number.isInteger(round) || round < 1 || round > repeat)
  throw new Error(
    `PORTAL_PERF_ROUND ${process.env.PORTAL_PERF_ROUND} of PORTAL_PERF_REPEAT ${process.env.PORTAL_PERF_REPEAT}`,
  );
const lastRound = round === repeat;
const previous = (process.env.PORTAL_PERF_PREVIOUS ?? "").split(":").filter(Boolean);

type Profile = "desktop" | "throttled";

/** A node to measure: the pull request's ("pr"), and main's when comparing. */
interface Target {
  name: "main" | "pr";
  url: string;
}
const targets: Target[] = mainUrl
  ? [
      { name: "main", url: mainUrl },
      { name: "pr", url: base },
    ]
  : [{ name: "pr", url: base }];

interface Budget {
  /** How the bounds were derived, for the person reading a failure. */
  note?: string;
  /** p95 bounds per page and metric; a missing one is reported, not checked. */
  pages: Record<string, Partial<Record<Metric, number>>>;
}
const budgets = JSON.parse(readFileSync(new URL("budget.json", import.meta.url), "utf8")) as Record<
  Profile,
  Budget
> & { cpu?: { note?: string; reference?: unknown } };
const budget = budgets[profile];
/** The reference runner's CPU score (budget.json, cpu.reference): null, until recorded, for no scaling. */
const cpuReference = (() => {
  const reference = budgets.cpu?.reference ?? null;
  if (reference === null) return undefined;
  if (typeof reference !== "number" || !Number.isFinite(reference) || reference <= 0)
    throw new Error(
      `web/perf/budget.json: cpu.reference must be null or a number over 0, not ${JSON.stringify(reference)}`,
    );
  return reference;
})();

/** The runner's CPU against the reference runner's (compare.ts, calibrate), measured once per test/perf/portal.sh
 * run in beforeAll. Without a target branch (nightly), the time bounds are scaled by its factor; with one, the
 * times are compared with main's on the same runner, and the score is only logged. */
let cpu: Calibration = { score: NaN, factor: 1, tooSlow: false };
/** A page's bounds as checked: the times scaled for this runner without a target branch, as they are enforced. */
const boundsOf = (name: string): Bounds => {
  const bounds = budget.pages[name] ?? {};
  return mainUrl ? bounds : scaleBounds(bounds, cpu.factor);
};

/** A page, and the marker that says its content is visible: an element matching selector whose text contains text. */
interface PageSpec {
  name: string;
  path: string;
  signedIn: boolean;
  selector: string;
  text: string;
}
const readPages = (file: string | URL) =>
  (JSON.parse(readFileSync(file, "utf8")) as { pages: PageSpec[] }).pages;

// This change's pages (perf/pages.json), and main's from main's own copy (PORTAL_PERF_BASE_PAGES, which
// test/perf/portal.sh copies from main's checkout): each build is measured with its own page list and markers, and
// pages are paired by name. A main from before pages.json has none to give, and is measured with this change's.
const pages = readPages(new URL("pages.json", import.meta.url));
const mainPagesFile = process.env.PORTAL_PERF_BASE_PAGES || undefined;
const mainPages = mainUrl
  ? mainPagesFile && existsSync(mainPagesFile)
    ? readPages(mainPagesFile)
    : pages
  : [];
const planned = plan(pages, mainPages);
const mainPageOf = new Map(planned.both.map((p) => [p.pr.name, p.main]));

/** The Lighthouse mobile profile: a mid-range phone's CPU (4x slower) on a slow 4G network. */
const throttle = { cpu: 4, latency: 150, download: (1.6 * 1024 * 1024) / 8, upload: (750 * 1024) / 8 };

// Set up before any of the page's scripts run, so no entry is missed.
const observe = () => {
  const w = window as unknown as { __perf: { lcp: number; long: [number, number][] } };
  w.__perf = { lcp: 0, long: [] };
  new PerformanceObserver((list) => {
    for (const e of list.getEntries()) w.__perf.lcp = Math.max(w.__perf.lcp, e.startTime);
  }).observe({ type: "largest-contentful-paint", buffered: true });
  new PerformanceObserver((list) => {
    for (const e of list.getEntries()) w.__perf.long.push([e.startTime, e.duration]);
  }).observe({ type: "longtask", buffered: true });
};

async function load(
  browser: Browser,
  target: Target,
  spec: PageSpec,
  state: string | undefined,
): Promise<Sample> {
  const context: BrowserContext = await browser.newContext({
    storageState: spec.signedIn ? state : undefined,
    viewport: { width: 1280, height: 800 },
  });
  try {
    const page = await context.newPage();
    await page.addInitScript(observe);
    if (injectDelay > 0 && target.name === "pr")
      await page.route("**/api/**", async (route) => {
        await new Promise((resolve) => setTimeout(resolve, injectDelay));
        await route.continue();
      });
    if (profile === "throttled") {
      const cdp = await context.newCDPSession(page);
      await cdp.send("Emulation.setCPUThrottlingRate", { rate: throttle.cpu });
      await cdp.send("Network.enable");
      await cdp.send("Network.emulateNetworkConditions", {
        offline: false,
        latency: throttle.latency,
        downloadThroughput: throttle.download,
        uploadThroughput: throttle.upload,
      });
    }
    await page.goto(target.url + spec.path, { waitUntil: "commit" });
    // Polled on each animation frame, in the page: the time is the frame the marker first showed in.
    await page.waitForFunction(
      ({ selector, text }) => {
        const w = window as unknown as { __visible?: number };
        const found = Array.from(document.querySelectorAll(selector)).some((el) =>
          (el.textContent ?? "").includes(text),
        );
        if (found) w.__visible ??= performance.now();
        return found;
      },
      { selector: spec.selector, text: spec.text },
      { polling: "raf", timeout: 30_000 },
    );
    // LCP can still change for a frame or two after the content shows; then it is final for a page without input.
    await page.waitForTimeout(300);
    return await page.evaluate(() => {
      const w = window as unknown as { __visible: number; __perf: { lcp: number; long: [number, number][] } };
      const visible = w.__visible;
      const tbt = w.__perf.long
        .filter(([start]) => start < visible)
        .reduce(
          (sum, [start, duration]) => sum + Math.max(0, Math.min(start + duration, visible) - start - 50),
          0,
        );
      let js = 0;
      let css = 0;
      for (const e of performance.getEntriesByType("resource") as PerformanceResourceTiming[]) {
        const path = new URL(e.name).pathname;
        if (path.endsWith(".js")) js += e.transferSize;
        else if (path.endsWith(".css")) css += e.transferSize;
      }
      return { visible, lcp: w.__perf.lcp, tbt, js, css };
    });
  } finally {
    await context.close();
  }
}

/** The nearest-rank p95: with 20 runs, the 19th smallest. */
function p95(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil(sorted.length * 0.95) - 1)] ?? NaN;
}

/** One page's line in the log, for each build. */
function row(name: string, target: Target["name"], p: Sample): string {
  return (
    `portal p95 ${profile} ${(mainUrl ? target : "").padEnd(mainUrl ? 5 : 0)}${name.padEnd(12)} ` +
    metrics
      .map((m) => {
        const bound = boundsOf(name)[m];
        const unit = m === "js" || m === "css" ? " B" : " ms";
        return `${m} ${Math.round(p[m])}${unit}` + (bound === undefined ? "" : ` (≤ ${bound})`);
      })
      .join("  ")
  );
}

interface Measured {
  p95: Sample;
  median: Sample;
  samples: Sample[];
}

/** Adds a page's measurements to the results file. Each page writes its own, because Playwright starts a new
 * worker (and so loses what is in memory) after a failed test, and every page is measured whatever another's
 * result. test/perf/portal.sh removes the file before a run. The pull request's values are at the top of each
 * page, main's under "main"; in the last round of a repeated run, every round's p95 ("rounds") and their median
 * ("medianOfRounds": the median times and the largest bytes), which are checked, on each side. */
function record(
  name: string,
  result: Measured & {
    main?: Measured & { rounds?: Sample[]; medianOfRounds?: Sample };
    findings: Finding[];
    rounds?: Sample[];
    medianOfRounds?: Sample;
  },
) {
  mkdirSync(dirname(out), { recursive: true });
  let file = { profile, runs, compared: !!mainUrl, budget, cpu, pages: {} as Record<string, typeof result> };
  if (existsSync(out)) file = JSON.parse(readFileSync(out, "utf8")) as typeof file;
  file.pages[name] = result;
  writeFileSync(out, JSON.stringify(file, null, 2) + "\n");
}

function summarize(samples: Sample[]): Measured {
  const p95s = Object.fromEntries(metrics.map((m) => [m, p95(samples.map((s) => s[m]))])) as Sample;
  const median = Object.fromEntries(
    metrics.map((m) => {
      const sorted = samples.map((s) => s[m]).sort((a, b) => a - b);
      return [m, sorted[Math.floor(sorted.length / 2)] ?? NaN];
    }),
  ) as Sample;
  return { p95: p95s, median, samples };
}

/** A page's p95 values in an earlier round's results file, the change's or main's; none if that round did not
 * measure the page on that side. */
function previousP95(file: string, name: string, side: Target["name"] = "pr"): Sample | undefined {
  if (!existsSync(file)) return undefined;
  const page = (
    JSON.parse(readFileSync(file, "utf8")) as {
      pages: Record<string, { p95?: Sample; main?: { p95?: Sample } }>;
    }
  ).pages[name];
  return side === "main" ? page?.main?.p95 : page?.p95;
}

const states = new Map<string, string>();

/** A fixed, deterministic CPU workload in the browser the pages load in (sorting and JSON, as a page's script
 * does): the best of seven timed runs after a warm-up, as runs per second. Higher is faster. */
async function cpuScore(browser: Browser): Promise<number> {
  const page = await browser.newPage();
  try {
    const best = await page.evaluate(() => {
      const work = () => {
        let x = 2463534242;
        const a: number[] = [];
        for (let i = 0; i < 200_000; i++) {
          x ^= x << 13;
          x ^= x >>> 17;
          x ^= x << 5;
          a.push(x >>> 0);
        }
        a.sort((p, q) => p - q);
        return (JSON.parse(JSON.stringify(a.slice(0, 50_000))) as number[]).length;
      };
      work();
      let best = Infinity;
      for (let i = 0; i < 7; i++) {
        const start = performance.now();
        work();
        best = Math.min(best, performance.now() - start);
      }
      return best;
    });
    return Math.round((1000 / best) * 100) / 100;
  } finally {
    await page.close();
  }
}

test.beforeAll(async ({ browser }) => {
  mkdirSync(dirname(out), { recursive: true });
  // Once per test/perf/portal.sh run (which removes the file first), so every round, and a worker started again
  // after a failed test, checks against the same bounds.
  // Named after the profile's results file, as test/perf/portal.sh removes it: each profile has its own.
  const cpuFile = out.replace(/-run\d+\.json$/, ".json").replace(/\.json$/, "-cpu.json");
  const score = existsSync(cpuFile)
    ? (JSON.parse(readFileSync(cpuFile, "utf8")) as { score: number }).score
    : await cpuScore(browser);
  writeFileSync(cpuFile, JSON.stringify({ score }) + "\n");
  cpu = calibrate(score, mainUrl ? undefined : cpuReference);
  const reference = cpuReference ?? "none recorded";
  console.log(
    mainUrl
      ? `portal cpu score ${score} (reference ${reference}): compared with main, bounds not scaled`
      : `portal cpu score ${score} (reference ${reference}): ${cpu.tooSlow ? "too slow" : `time bounds x${cpu.factor}`}`,
  );
  if (cpu.tooSlow) {
    const reason =
      `runner too slow: CPU score ${score} against the reference ${reference} would need the time bounds ` +
      `scaled by more than ${maxCpuFactor}x (web/perf/budget.json, cpu); not measured`;
    // The job summary too: no page is measured, so afterAll writes none.
    writeFileSync(summaryOut, `### Portal performance (${profile}): ${reason}\n`);
    throw new Error(reason);
  }
  // Signed in on each node, each in its own file: both nodes are on 127.0.0.1, and a cookie does not tell ports
  // apart.
  for (const target of targets) {
    const context = await browser.newContext();
    const res = await context.request.post(target.url + "/api/v1/auth/login", {
      data: { username: process.env.STASHYARD_PERF_USER, password: process.env.STASHYARD_PERF_PASSWORD },
    });
    expect(res.ok(), `sign-in on ${target.name}: ${res.status()} ${await res.text()}`).toBe(true);
    const state = join(dirname(out), `signed-in-${target.name}.json`);
    await context.storageState({ path: state });
    states.set(target.name, state);
    await context.close();
  }
});

// The job summary, from the results file: every page measured so far, in this worker or an earlier one.
test.afterAll(() => {
  if (!existsSync(out)) return;
  const file = JSON.parse(readFileSync(out, "utf8")) as { pages: Record<string, { findings: Finding[] }> };
  const findings = pages.flatMap((p) => file.pages[p.name]?.findings ?? []);
  const what = mainUrl
    ? `Portal performance (${profile}): this pull request against main, on the same runner`
    : `Portal performance (${profile})`;
  const title =
    repeat === 1
      ? what
      : lastRound
        ? `${what}: median of ${repeat} runs' p95`
        : `${what}: run ${round} of ${repeat}, reported only`;
  const removed = planned.removed.map((p) => p.name);
  const scaled =
    !mainUrl && cpu.factor > 1
      ? `Time bounds scaled by ${cpu.factor} for this runner's CPU (score ${cpu.score}, reference ${cpu.reference}).\n\n`
      : "";
  writeFileSync(summaryOut, `### ${title}\n\n${scaled}${table(findings, undefined, removed)}`);
});

for (const spec of pages) {
  test(`${spec.name}: ${spec.path}`, async ({ browser }) => {
    // Main's own page of the same name (its path and marker), if main has it.
    const mainSpec = mainPageOf.get(spec.name);
    const sides = targets.filter((t) => t.name === "pr" || mainSpec);
    const specOf = (t: Target) => (t.name === "main" && mainSpec ? mainSpec : spec);
    const state = (t: Target) => (specOf(t).signedIn ? states.get(t.name) : undefined);
    const measure = (t: Target) => load(browser, t, specOf(t), state(t));
    test.setTimeout(30_000 + sides.length * runs * (profile === "throttled" ? 20_000 : 5_000));
    // Warm-up of each build: the server's caches and the browser's process, not counted.
    for (const t of sides) await measure(t);
    const samples: Record<Target["name"], Sample[]> = { main: [], pr: [] };
    // Interleaved, so what slows the runner for a while slows both builds alike, and in alternating order (main,
    // change, change, main, ...), so neither build always loads first.
    for (let i = 0; i < runs; i++) {
      const order = i % 2 === 0 ? sides : [...sides].reverse();
      for (const t of order) samples[t.name].push(await measure(t));
    }
    const pr = summarize(samples.pr);
    const main = mainSpec ? summarize(samples.main) : undefined;
    const bounds = boundsOf(spec.name);
    // Repeated, the last round checks the median of every round's p95 on each side; earlier rounds report their own.
    const roundsOf = (side: Target["name"], own: Sample) =>
      repeat > 1 && lastRound
        ? [...previous.flatMap((f) => previousP95(f, spec.name, side) ?? []), own]
        : [own];
    const rounds = roundsOf("pr", pr.p95);
    const mainRounds = main ? roundsOf("main", main.p95) : [];
    const checked = combineRuns(rounds);
    const findings = main
      ? compareRuns(spec.name, mainRounds, rounds, bounds)
      : mainUrl
        ? compareNew(spec.name, checked, bounds)
        : check(spec.name, checked, bounds);
    const repeated = rounds.length > 1;
    record(spec.name, {
      ...pr,
      main: main && {
        ...main,
        ...(repeated ? { rounds: mainRounds, medianOfRounds: combineRuns(mainRounds) } : {}),
      },
      findings,
      ...(repeated ? { rounds, medianOfRounds: checked } : {}),
    });
    if (main) console.log(row(spec.name, "main", main.p95));
    console.log(row(spec.name, "pr", pr.p95));
    if (repeated) {
      if (main)
        console.log(
          `median of ${mainRounds.length} runs: ` + row(spec.name, "main", combineRuns(mainRounds)),
        );
      console.log(`median of ${rounds.length} runs: ` + row(spec.name, "pr", checked));
    }
    if (mainUrl && !main) console.log(`portal ${spec.name}: new, not in main: no baseline`);
    const over = findings.filter(failed).map((f) => {
      const vs = Number.isFinite(f.base) ? ` (main ${Math.round(f.base)})` : "";
      return (
        `${f.metric}: ${f.verdict}, p95 ${Math.round(f.pr)}${vs}` +
        (f.bound === undefined ? "" : `, bound ${f.bound}`)
      );
    });
    // An earlier round of a repeated run reports only: the last checks the median.
    expect(lastRound ? over : [], `${spec.name} (web/perf/compare.ts, web/perf/budget.json)`).toEqual([]);
  });
}
