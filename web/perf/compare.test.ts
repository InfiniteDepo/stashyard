// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { allowed, check, compare, failed, table, type Sample } from "./compare";

const base: Sample = { visible: 100, lcp: 100, tbt: 0, js: 126000, css: 6400 };
const bounds = { visible: 250, lcp: 250, tbt: 50, js: 140000, css: 8000 };
const verdicts = (pr: Partial<Sample>, b: Sample = base) =>
  Object.fromEntries(compare("tree", b, { ...b, ...pr }, bounds).map((f) => [f.metric, f.verdict]));

describe("compare", () => {
  it("passes main against itself", () => {
    expect(compare("tree", base, base, bounds).filter(failed)).toEqual([]);
  });

  it("allows 15% plus 10 ms", () => {
    expect(allowed(100)).toBeCloseTo(125);
    expect(verdicts({ visible: 125 }).visible).toBe("ok");
    expect(verdicts({ visible: 126 }).visible).toBe("slower than main");
  });

  it("fails a 30% slowdown", () => {
    const slower = { visible: 130, lcp: 130 };
    expect(verdicts(slower)).toMatchObject({ visible: "slower than main", lcp: "slower than main" });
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

  it("keeps the bounds as the outer cap", () => {
    // Main within its bound, the pull request a little over it: the runner's noise, reported only.
    const near: Sample = { ...base, visible: 240 };
    expect(verdicts({ visible: 260 }, near).visible).toBe("over budget, within noise");
    // Over by more than the margin: with main within the bound, slower than main too.
    expect(verdicts({ visible: 250 * 1.15 + 11 }, near).visible).toBe("slower than main");
    // Both over: the bound no longer holds.
    const over: Sample = { ...base, visible: 260 };
    expect(verdicts({ visible: 262 }, over).visible).toBe("over budget in both");
  });

  it("checks bytes against their bound alone", () => {
    expect(verdicts({ js: 139999 }).js).toBe("ok");
    expect(verdicts({ js: 140001 }).js).toBe("over budget");
    // Bytes vary only with the build: more than main's but within the bound passes.
    expect(verdicts({ css: 7900 }).css).toBe("ok");
  });

  it("fails what was not measured", () => {
    expect(verdicts({ lcp: NaN }).lcp).toBe("not measured");
    expect(
      compare("tree", { ...base, tbt: NaN }, base, bounds).find((f) => f.metric === "tbt")?.verdict,
    ).toBe("not measured");
  });
});

describe("check", () => {
  it("checks one build against the bounds", () => {
    const fs = check("tree", { ...base, visible: 251 }, bounds);
    expect(fs.filter(failed).map((f) => f.metric)).toEqual(["visible"]);
    expect(
      check("tree", { ...base, lcp: NaN }, bounds)
        .filter(failed)
        .map((f) => f.verdict),
    ).toEqual(["not measured"]);
  });
});

describe("table", () => {
  it("shows main, the pull request, the change and the result", () => {
    const md = table(compare("tree", base, { ...base, visible: 130 }, bounds));
    expect(md).toContain("| Page | Metric | main p95 | PR p95 | Change | Bound | Result |");
    expect(md).toContain("| tree | visible | 100 ms | 130 ms | +30% | 250 ms | **slower than main** |");
    expect(md).toContain("| tree | js | 126000 B | 126000 B | +0% | 140000 B | ok |");
  });

  it("shows one build's values without a comparison", () => {
    const md = table(check("tree", base, bounds));
    expect(md).toContain("| Page | Metric | p95 | Bound | Result |");
    expect(md).toContain("| tree | visible | 100 ms | 250 ms | ok |");
  });
});
