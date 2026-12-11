// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { bytes, list, plural, relative } from "./format";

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
