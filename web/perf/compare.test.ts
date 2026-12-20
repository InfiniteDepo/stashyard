// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import {
  allowed,
  calibrate,
  check,
  compare,
  compareNew,
  combineRuns,
  compareRuns,
  failed,
  medianOf,
  plan,
  scaleBounds,
  table,
  tbtMargin,
  type Sample,
} from "./compare";

const base: Sample = { visible: 100, lcp: 100, tbt: 0, js: 126000, css: 6400 };
const bounds = { visible: 250, lcp: 250, tbt: 50, js: 140000, css: 8000 };
const verdicts = (pr: Partial<Sample>, b: Sample = base) =>
  Object.fromEntries(compare("tree", b, { ...b, ...pr }, bounds).map((f) => [f.metric, f.verdict]));

describe("compare (pull requests and pushes to main)", () => {
  it("passes main against itself", () => {
    expect(compare("tree", base, base, bounds).filter(failed)).toEqual([]);
  });

  it("allows 15% plus 10 ms", () => {
    expect(allowed(100)).toBe(125);
    expect(verdicts({ visible: 125 }).visible).toBe("ok");
    expect(verdicts({ visible: 126 }).visible).toBe("slower than main");
  });

  it("fails a 30% slowdown", () => {
    expect(verdicts({ visible: 130, lcp: 130 })).toMatchObject({
      visible: "slower than main",
      lcp: "slower than main",
    });
  });

  it("fails the change more than 15% + 10 ms slower, whatever the bound", () => {
    // Well within the bound of 250, and still a regression.
    const fast: Sample = { ...base, visible: 60 };
    expect(verdicts({ visible: 80 }, fast).visible).toBe("slower than main");
  });

  it("gives blocking time 15% + 50 ms, one long task's worth", () => {
    const main: Sample = { ...base, tbt: 8 };
    expect(allowed(8, tbtMargin)).toBe(59.2);
    // Noise seen on a change that did not touch the portal: passes.
    expect(verdicts({ tbt: 27 }, main).tbt).toBe("ok");
    expect(verdicts({ tbt: 70 }, main).tbt).toBe("slower than main");
    // Visible and LCP keep 15% + 10 ms.
    expect(verdicts({ visible: 126, lcp: 126, tbt: 27 }, main)).toMatchObject({
      visible: "slower than main",
      lcp: "slower than main",
      tbt: "ok",
    });
  });

  it("does not fail a fast page on a few ms of noise", () => {
    const fast: Sample = { ...base, visible: 5, lcp: 5, tbt: 0 };
    expect(verdicts({ visible: 14, lcp: 15, tbt: 10 }, fast)).toMatchObject({
      visible: "ok",
      lcp: "ok",
      tbt: "ok",
    });
    expect(verdicts({ visible: 16 }, fast).visible).toBe("slower than main");
  });

  it("takes the margin on main's value, not on the bound", () => {
    // main 240: the change may take 286 ms. Between that and 297.5 (the margin on the bound of 250) it fails.
    const near: Sample = { ...base, visible: 240 };
    expect(verdicts({ visible: 286 }, near).visible).not.toBe("slower than main");
    expect(verdicts({ visible: 287 }, near).visible).toBe("slower than main");
    expect(verdicts({ visible: 297 }, near).visible).toBe("slower than main");
  });

  it("reports a time over its bound, and does not fail on it", () => {
    // Main over its bound on a slow runner, the change the same: passes, with the bound shown.
    const slowRunner: Sample = { ...base, visible: 294 };
    expect(verdicts({ visible: 294 }, slowRunner).visible).toBe("over its time bound (enforced nightly)");
    expect(compare("tree", slowRunner, slowRunner, bounds).filter(failed)).toEqual([]);
    // Main over its bound, the change under it.
    expect(verdicts({ visible: 240 }, slowRunner).visible).toBe("ok");
  });

  it("fails bytes over their bound", () => {
    expect(verdicts({ js: 139999 }).js).toBe("ok");
    expect(verdicts({ js: 140001 }).js).toBe("over budget");
    expect(verdicts({ css: 8001 }).css).toBe("over budget");
    // More than main's but within the bound passes: bytes depend on the build alone.
    expect(verdicts({ css: 7900 }).css).toBe("ok");
  });

  it("fails what was not measured", () => {
    expect(verdicts({ lcp: NaN }).lcp).toBe("not measured");
    expect(verdicts({ visible: Infinity }).visible).toBe("not measured");
    expect(verdicts({ js: Infinity }).js).toBe("not measured");
    expect(
      compare("tree", { ...base, tbt: NaN }, base, bounds).find((f) => f.metric === "tbt")?.verdict,
    ).toBe("not measured");
  });
});

describe("compareNew", () => {
  it("reports a new page's times and checks its bytes", () => {
    const fs = compareNew("builds", { ...base, visible: 900 }, bounds);
    expect(fs.find((f) => f.metric === "visible")?.verdict).toBe("new, no baseline");
    expect(fs.filter(failed)).toEqual([]);
    expect(
      compareNew("builds", { ...base, js: 150000 }, bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["js"]);
    expect(
      compareNew("builds", { ...base, lcp: NaN }, bounds)
        .filter(failed)
        .map((f) => f.verdict),
    ).toEqual(["not measured"]);
  });
});

describe("check (nightly)", () => {
  it("enforces every bound, times included", () => {
    expect(
      check("tree", { ...base, visible: 251 }, bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["visible"]);
    expect(
      check("tree", { ...base, js: 140001 }, bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["js"]);
    expect(
      check("tree", { ...base, lcp: Infinity }, bounds)
        .filter(failed)
        .map((f) => f.verdict),
    ).toEqual(["not measured"]);
  });
});

describe("plan", () => {
  const page = (name: string, text = "x") => ({ name, text });
  it("pairs pages by name, and lists new and removed ones", () => {
    const p = plan(
      [page("sign-in", "Log in"), page("tree"), page("builds")],
      [page("sign-in", "Sign in"), page("tree"), page("old")],
    );
    // Each side keeps its own page: main's marker for main's build.
    expect(p.both).toEqual([
      { pr: page("sign-in", "Log in"), main: page("sign-in", "Sign in") },
      { pr: page("tree"), main: page("tree") },
    ]);
    expect(p.added).toEqual([page("builds")]);
    expect(p.removed).toEqual([page("old")]);
  });
});

describe("table", () => {
  it("shows main, the change, the difference and the result", () => {
    const md = table(compare("tree", base, { ...base, visible: 130 }, bounds));
    expect(md).toContain("| Page | Metric | main p95 | PR p95 | Change | Bound | Result |");
    expect(md).toContain("| tree | visible | 100 ms | 130 ms | +30% | 250 ms | **slower than main** |");
    expect(md).toContain("| tree | js | 126000 B | 126000 B | +0% | 140000 B | ok |");
    expect(md).toContain("enforced by the nightly run");
  });

  it("marks new pages and lists removed ones", () => {
    const md = table(
      [...compare("tree", base, base, bounds), ...compareNew("builds", base, bounds)],
      undefined,
      ["old"],
    );
    expect(md).toContain("| builds | visible | — | 100 ms | — | 250 ms | new, no baseline |");
    expect(md).toContain("Removed (in main, not in this change): old.");
  });

  it("shows one build's values without a comparison", () => {
    const md = table(check("tree", base, bounds));
    expect(md).toContain("| Page | Metric | p95 | Bound | Result |");
    expect(md).toContain("| tree | visible | 100 ms | 250 ms | ok |");
  });
});

describe("medianOf (the nightly run's repeats)", () => {
  const run = (visible: number, lcp = visible): Sample => ({ visible, lcp, tbt: 0, js: 126000, css: 6400 });

  it("takes the middle of three p95 values, per metric", () => {
    const m = medianOf([run(300, 120), run(180, 400), run(200, 150)]);
    expect(m).toEqual({ visible: 200, lcp: 150, tbt: 0, js: 126000, css: 6400 });
  });

  it("passes a page that one slow run put over its bound", () => {
    const slow = run(400);
    const runs = [run(210), slow, run(220)];
    expect(
      check("tree", slow, bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["visible", "lcp"]);
    expect(check("tree", medianOf(runs), bounds).filter(failed)).toEqual([]);
  });

  it("fails a page that two of three runs put over its bound", () => {
    const runs = [run(260), run(270), run(200)];
    expect(medianOf(runs).visible).toBe(260);
    expect(
      check("tree", medianOf(runs), bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["visible", "lcp"]);
  });

  it("takes the mean of the two middle values for an even count, and the value itself for one", () => {
    expect(medianOf([run(100), run(300), run(200), run(400)]).visible).toBe(250);
    expect(medianOf([run(123)]).visible).toBe(123);
  });

  it("has no median for a metric a run did not measure, or for no runs", () => {
    const m = medianOf([run(100), { ...run(100), lcp: NaN }, run(100)]);
    expect(m.visible).toBe(100);
    expect(m.lcp).toBeNaN();
    expect(check("tree", m, bounds).find((f) => f.metric === "lcp")?.verdict).toBe("not measured");
    expect(medianOf([]).visible).toBeNaN();
  });
});

describe("compareRuns (the same-runner comparison, repeated)", () => {
  const at = (visible: number, lcp = visible, tbt = 0): Sample => ({
    visible,
    lcp,
    tbt,
    js: 126000,
    css: 6400,
  });
  const failing = (main: Sample[], pr: Sample[]) =>
    compareRuns("artifact", main, pr, bounds)
      .filter(failed)
      .map((f) => `${f.metric}: ${f.verdict}`);

  it("passes when one noisy run alone would fail", () => {
    // As seen on main: LCP 18% slower in one run (200 allows 240), on a change that did not touch the portal.
    const main = [at(200, 200), at(198, 199), at(201, 202)];
    const pr = [at(200, 245), at(199, 201), at(202, 203)];
    expect(
      compare("artifact", at(200, 200), at(200, 245), bounds)
        .filter(failed)
        .map((f) => f.metric),
    ).toEqual(["lcp"]);
    expect(failing(main, pr)).toEqual([]);
  });

  it("fails a slowdown that shows in most runs", () => {
    const main = [at(100), at(102), at(98)];
    const pr = [at(130), at(132), at(101)];
    expect(failing(main, pr)).toEqual(["visible: slower than main", "lcp: slower than main"]);
  });

  it("compares the medians with the usual margins", () => {
    // main's median 100 allows 125; blocking time: main's median 8 allows 59.2.
    expect(failing([at(100, 100, 8)], [at(125, 125, 59)])).toEqual([]);
    expect(failing([at(100, 100, 8)], [at(126, 100, 60)])).toEqual([
      "visible: slower than main",
      "tbt: slower than main",
    ]);
  });

  it("checks the largest bytes of any run, not the median", () => {
    expect(failing([at(100)], [at(100), { ...at(100), js: 150000 }, at(100)])).toEqual(["js: over budget"]);
    expect(combineRuns([at(100), { ...at(90), css: 9000 }, at(110)])).toMatchObject({
      visible: 100,
      css: 9000,
    });
  });

  it("checks the bytes against their bound, and fails a side with no runs", () => {
    expect(failing([at(100)], [{ ...at(100), js: 150000 }])).toEqual(["js: over budget"]);
    expect(failing([], [at(100)])).toContain("visible: not measured");
  });
});

describe("calibrate (the nightly bounds on a slower runner)", () => {
  it("scales by reference over score on a slower runner", () => {
    expect(calibrate(80, 100)).toEqual({ score: 80, reference: 100, factor: 1.25, tooSlow: false });
  });

  it("does not scale on a runner as fast or faster", () => {
    expect(calibrate(100, 100).factor).toBe(1);
    expect(calibrate(150, 100)).toMatchObject({ factor: 1, tooSlow: false });
  });

  it("allows up to 1.5x, and fails a runner that needs more", () => {
    expect(calibrate(200 / 3, 100)).toMatchObject({ factor: 1.5, tooSlow: false });
    expect(calibrate(66, 100)).toMatchObject({ factor: 1.5, tooSlow: true });
    expect(calibrate(10, 100).tooSlow).toBe(true);
  });

  it("fails a benchmark that measured nothing", () => {
    for (const score of [0, -1, NaN, Infinity]) expect(calibrate(score, 100).tooSlow).toBe(true);
  });

  it("does not scale without a reference", () => {
    expect(calibrate(10)).toEqual({ score: 10, factor: 1, tooSlow: false });
  });
});

describe("scaleBounds", () => {
  const b = { visible: 250, lcp: 150, tbt: 50, js: 140000, css: 8000 };

  it("scales the times, rounded up to a whole ms, and keeps the bytes", () => {
    expect(scaleBounds(b, 1.25)).toEqual({ visible: 313, lcp: 188, tbt: 63, js: 140000, css: 8000 });
    expect(scaleBounds(b, 1.1)).toMatchObject({ visible: 275, lcp: 165, tbt: 55 });
  });

  it("keeps the bounds at 1, and leaves out what has no bound", () => {
    expect(scaleBounds(b, 1)).toEqual(b);
    expect(scaleBounds({ lcp: 2500, js: 140000 }, 1.5)).toEqual({ lcp: 3750, js: 140000 });
  });
});
