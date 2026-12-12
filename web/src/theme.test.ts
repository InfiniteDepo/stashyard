// SPDX-License-Identifier: Apache-2.0
import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { applyTheme, savedTheme, useTheme } from "./theme";

function meta(media: string) {
  const m = document.createElement("meta");
  m.name = "theme-color";
  m.setAttribute("media", media);
  document.head.append(m);
  return m;
}

afterEach(() => {
  applyTheme("system");
  document.head.querySelectorAll('meta[name="theme-color"]').forEach((m) => m.remove());
});

describe("theme", () => {
  it("saves an explicit choice, sets data-theme and the browser chrome colour", () => {
    const light = meta("(prefers-color-scheme: light)");
    const dark = meta("(prefers-color-scheme: dark)");
    applyTheme("dark");
    expect(savedTheme()).toBe("dark");
    expect(localStorage.getItem("stashyard.theme")).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect([light.content, dark.content]).toEqual(["#11161d", "#11161d"]);

    applyTheme("system");
    expect(localStorage.getItem("stashyard.theme")).toBeNull();
    expect(document.documentElement.dataset.theme).toBeUndefined();
    expect([light.content, dark.content]).toEqual(["#ffffff", "#11161d"]);
  });

  it("follows a choice made in another tab", () => {
    const { result } = renderHook(() => useTheme());
    expect(result.current.theme).toBe("system");
    act(() => {
      localStorage.setItem("stashyard.theme", "light");
      window.dispatchEvent(new StorageEvent("storage", { key: "stashyard.theme", newValue: "light" }));
    });
    expect(result.current.theme).toBe("light");
    expect(result.current.resolved).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("updates every user of the hook when the choice changes", () => {
    const a = renderHook(() => useTheme());
    const b = renderHook(() => useTheme());
    act(() => a.result.current.setTheme("dark"));
    expect(b.result.current.theme).toBe("dark");
    expect(b.result.current.resolved).toBe("dark");
  });
});
