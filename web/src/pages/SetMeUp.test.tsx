// SPDX-License-Identifier: Apache-2.0
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SetMeUp } from "./SetMeUp";

afterEach(() => vi.restoreAllMocks());

describe("SetMeUp", () => {
  it("shows the snippets the server makes for the portal's address", async () => {
    const fetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          url: "http://localhost:3000/npm/js",
          snippets: [{ title: "Install packages", code: "npm install" }],
        }),
      ),
    );
    render(<SetMeUp rp={{ name: "js", format: "npm", kind: "local", anonymousRead: false }} />);
    expect(await screen.findByRole("heading", { name: "Install packages" })).toBeTruthy();
    expect(screen.getByText("http://localhost:3000/npm/js")).toBeTruthy();
    expect(screen.getByText("npm install")).toBeTruthy();
    expect(screen.getByRole("button", { name: /^Copy\s*Install packages$/ })).toBeTruthy();
    expect(String(fetch.mock.calls[0]?.[0])).toBe(
      "/api/v1/repositories/js/snippets?origin=" + encodeURIComponent(window.location.origin),
    );
  });
});
