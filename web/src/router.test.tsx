// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Link, match, navigate, safeNext } from "./router";

describe("router", () => {
  it("matches patterns", () => {
    expect(match("/repositories/:name", "/repositories/libs")).toEqual({ name: "libs" });
    expect(match("/repositories/:name", "/repositories/libs/setup")).toBeNull();
    expect(match("/", "/")).toEqual({});
    expect(match("/users/:name", "/users/a%40b")).toEqual({ name: "a@b" });
    expect(match("/users/:name", "/users/%E0")).toBeNull();
  });
  it("routes links in place under /ui", () => {
    navigate("/");
    render(<Link to="/repositories">Repositories</Link>);
    const a = screen.getByRole("link", { name: "Repositories" });
    expect(a).toHaveAttribute("href", "/ui/repositories");
    fireEvent.click(a);
    expect(window.location.pathname).toBe("/ui/repositories");
  });
  it("goes on after sign-in only to a portal path on this origin", () => {
    const origin = "https://stashyard.example";
    const ok: [string, string][] = [
      ["/repositories/libs?tab=browse", "/repositories/libs?tab=browse"],
      ["/ui/repositories/libs", "/repositories/libs"],
      ["/ui", "/"],
      ["/ui/", "/"],
      ["/search?q=a#results", "/search?q=a#results"],
      ["/users/a%40b", "/users/a%40b"],
    ];
    for (const [next, want] of ok) expect(safeNext(next, origin), next).toBe(want);
    const home = [
      null,
      "",
      "repositories",
      "//evil.example",
      "//evil.example/ui/",
      "/\\evil.example",
      "/\\/evil.example",
      "https://evil.example/ui/",
      "https://stashyard.example/ui/repositories", // absolute: a portal path is always relative
      "javascript:alert(1)",
      "/\t/evil.example",
      "/\n/evil.example",
      "/login",
      "/ui/login?next=/login",
    ];
    for (const next of home) expect(safeNext(next, origin), String(next)).toBe("/");
  });
});
