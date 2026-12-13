// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { bytes, list, plural, purlScopes, relative, severityRank } from "./format";

describe("format", () => {
  it("formats bytes in binary units", () => {
    expect(bytes(0)).toBe("0 B");
    expect(bytes(1023)).toBe("1023 B");
    expect(bytes(1536)).toBe("1.5 KiB");
    expect(bytes(10 * 1024 * 1024)).toBe("10 MiB");
    expect(bytes(undefined)).toBe("–");
  });
  it("formats relative times", () => {
    const now = Date.parse("2026-12-01T12:00:00Z");
    expect(relative("2026-11-28T12:00:00Z", now)).toBe("3 days ago");
    expect(relative(undefined, now)).toBe("never");
  });
  it("splits lists", () => {
    expect(list(" a, b\n\nc ,")).toEqual(["a", "b", "c"]);
    expect(plural(1, "artifact")).toBe("1 artifact");
    expect(plural(2, "artifact")).toBe("2 artifacts");
  });
});

describe("purlScopes", () => {
  it("splits package and version", () => {
    expect(purlScopes("pkg:npm/lodash@4.17.21")).toEqual({
      pkg: "pkg:npm/lodash",
      version: "pkg:npm/lodash@4.17.21",
    });
    expect(purlScopes("pkg:npm/%40types/node@22.0.0")).toEqual({
      pkg: "pkg:npm/%40types/node",
      version: "pkg:npm/%40types/node@22.0.0",
    });
    expect(purlScopes("pkg:maven/org.example/lib@1.0?classifier=sources")).toEqual({
      pkg: "pkg:maven/org.example/lib",
      version: "pkg:maven/org.example/lib@1.0",
    });
    expect(purlScopes("pkg:generic/tool")).toEqual({ pkg: "pkg:generic/tool", version: null });
  });
});

describe("severityRank", () => {
  it("orders critical highest and leaves no severity empty", () => {
    expect(severityRank("CRITICAL")).toBe(4);
    expect(severityRank("low")).toBe(1);
    expect(severityRank("moderate")).toBe(0);
    expect(severityRank(undefined)).toBeUndefined();
  });
});
