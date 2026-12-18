// SPDX-License-Identifier: Apache-2.0
// The portal's performance budget (docs/performance.md, "Portal"; run by test/perf/portal.sh): each main page is
// loaded cold (a new browser context, so nothing cached) PORTAL_PERF_RUNS times after one warm-up load, and the
// p95 of each measurement must stay within its bound in budget.json:
//
//   visible  ms from navigation until the page's content shows (its marker below is in the DOM): what the
//            person waits for, data included
//   lcp      Largest Contentful Paint, ms
//   tbt      Total Blocking Time until content is visible: the part over 50 ms of each long task, summed
//   js, css  bytes transferred for the page's scripts and style sheets (compressed, as served)
//
// A bound comes from measurements with its headroom stated (budget.json, docs/performance.md); a page without a
// bound is measured and reported only. Bounds are never loosened to pass: a page over its bound is a regression
// to fix, or a deliberate change whose new numbers are measured and explained in the change that makes it.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test, expect, type Browser, type BrowserContext } from "@playwright/test";

const base = process.env.STASHYARD_PERF_URL ?? "http://127.0.0.1:18090";
const runs = Number(process.env.PORTAL_PERF_RUNS ?? "20");
// No loads would give no p95 (NaN), which no bound catches: a run that measures nothing must fail, not pass.
if (!Number.isInteger(runs) || runs < 1)
  throw new Error(`PORTAL_PERF_RUNS must be a positive integer, not ${process.env.PORTAL_PERF_RUNS}`);
const profile = (process.env.PORTAL_PERF_PROFILE ?? "desktop") as Profile;
const out = process.env.PORTAL_PERF_OUT ?? "perf-results/portal.json";

type Profile = "desktop" | "throttled";
type Metric = "visible" | "lcp" | "tbt" | "js" | "css";
const metrics: Metric[] = ["visible", "lcp", "tbt", "js", "css"];

interface Budget {
  /** How the bounds were derived, for the person reading a failure. */
  note?: string;
  /** p95 bounds per page and metric; a missing one is reported, not checked. */
  pages: Record<string, Partial<Record<Metric, number>>>;
}
const budgets = JSON.parse(readFileSync(new URL("budget.json", import.meta.url), "utf8")) as Record<
  Profile,
  Budget
>;
const budget = budgets[profile];

/** A page, and the marker that says its content is visible: an element matching selector whose text contains text. */
interface PageSpec {
  name: string;
  path: string;
  signedIn: boolean;
  selector: string;
  text: string;
}

// The fixture (test/perf/seed.sql): perf-big holds 100 folders of 1,000 files, d0000/f0000.bin ... d0099/f0999.bin.
const pages: PageSpec[] = [
  { name: "sign-in", path: "/ui/login", signedIn: false, selector: "button", text: "Sign in" },
  { name: "repositories", path: "/ui/repositories", signedIn: true, selector: "a", text: "perf-big" },
  {
    // A folder of 1,000 files, every row rendered: visible when the last one is.
    name: "tree",
    path: "/ui/repositories/perf-big?path=d0050/",
    signedIn: true,
    selector: "a",
    text: "f0999.bin",
  },
  {
    name: "artifact",
    path: "/ui/repositories/perf-big/artifact?path=d0050/f0500.bin",
    signedIn: true,
    selector: "dd code",
    text: "sha256:",
  },
  // A substring match over the whole repository: 100 hits, one in each folder.
  { name: "search", path: "/ui/search?q=f0500", signedIn: true, selector: "main a", text: "f0500.bin" },
];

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

type Sample = Record<Metric, number>;

async function load(browser: Browser, spec: PageSpec, state: string | undefined): Promise<Sample> {
  const context: BrowserContext = await browser.newContext({
    storageState: spec.signedIn ? state : undefined,
    viewport: { width: 1280, height: 800 },
  });
  try {
    const page = await context.newPage();
    await page.addInitScript(observe);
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
    await page.goto(base + spec.path, { waitUntil: "commit" });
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

/** One page's line in the log: "portal p95" lines are what CI puts in the job summary. */
function row(name: string, p: Sample): string {
  return (
    `portal p95 ${profile} ${name.padEnd(12)} ` +
    metrics
      .map((m) => {
        const bound = budget.pages[name]?.[m];
        const unit = m === "js" || m === "css" ? " B" : " ms";
        return `${m} ${Math.round(p[m])}${unit}` + (bound === undefined ? "" : ` (≤ ${bound})`);
      })
      .join("  ")
  );
}

/** Adds a page's measurements to the results file. Each page writes its own, because Playwright starts a new
 * worker (and so loses what is in memory) after a failed test, and every page is measured whatever another's
 * result. test/perf/portal.sh removes the file before a run. */
function record(name: string, result: { p95: Sample; median: Sample; samples: Sample[] }) {
  mkdirSync(dirname(out), { recursive: true });
  let file = { profile, runs, budget, pages: {} as Record<string, unknown> };
  if (existsSync(out)) file = JSON.parse(readFileSync(out, "utf8")) as typeof file;
  file.pages[name] = result;
  writeFileSync(out, JSON.stringify(file, null, 2) + "\n");
}

let state: string | undefined;

test.beforeAll(async ({ browser }) => {
  const context = await browser.newContext();
  const res = await context.request.post(base + "/api/v1/auth/login", {
    data: { username: process.env.STASHYARD_PERF_USER, password: process.env.STASHYARD_PERF_PASSWORD },
  });
  expect(res.ok(), `sign-in: ${res.status()} ${await res.text()}`).toBe(true);
  state = join(dirname(out), "signed-in.json");
  mkdirSync(dirname(out), { recursive: true });
  await context.storageState({ path: state });
  await context.close();
});

for (const spec of pages) {
  test(`${spec.name}: ${spec.path}`, async ({ browser }) => {
    test.setTimeout(30_000 + runs * (profile === "throttled" ? 20_000 : 5_000));
    await load(browser, spec, state); // warm-up: the server's caches and the browser's process, not counted
    const samples: Sample[] = [];
    for (let i = 0; i < runs; i++) samples.push(await load(browser, spec, state));
    const summary = Object.fromEntries(metrics.map((m) => [m, p95(samples.map((s) => s[m]))])) as Sample;
    const median = Object.fromEntries(
      metrics.map((m) => {
        const sorted = samples.map((s) => s[m]).sort((a, b) => a - b);
        return [m, sorted[Math.floor(sorted.length / 2)] ?? NaN];
      }),
    ) as Sample;
    record(spec.name, { p95: summary, median, samples });
    console.log(row(spec.name, summary));
    const over = metrics.flatMap((m) => {
      const bound = budget.pages[spec.name]?.[m];
      // A value that is not a number (no samples, a missing entry) fails too: it would pass any comparison.
      if (!Number.isFinite(summary[m])) return [`${m} p95 is ${summary[m]}: nothing was measured`];
      return bound !== undefined && summary[m] > bound
        ? [`${m} p95 ${Math.round(summary[m])} > ${bound}`]
        : [];
    });
    expect(over, `${spec.name} over its budget (web/perf/budget.json)`).toEqual([]);
  });
}
