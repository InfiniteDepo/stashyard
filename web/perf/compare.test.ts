// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { allowed, check, compare, compareNew, failed, plan, table, type Sample } from "./compare";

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
