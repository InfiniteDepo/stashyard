// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TokenPolicyEditor, VulnPolicyEditor, days, type Settings } from "./ServerSettings";

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

const fromConfig: Settings = {
  tokenPolicy: {
    source: "config",
    value: { maxLifetime: "8760h0m0s", defaultLifetime: "8760h0m0s", allowNonExpiring: false },
    config: { maxLifetime: "8760h0m0s", defaultLifetime: "8760h0m0s", allowNonExpiring: false },
  },
  vulnerabilityPolicy: {
    source: "database",
    value: { mode: "report-only", severities: ["critical"] },
    config: { mode: "block", severities: ["critical", "high"] },
    updatedBy: "alice",
    updatedAt: "2026-01-02T03:04:05Z",
  },
};

function mockFetch() {
  const calls: { method: string; url: string; body?: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (method === "GET") return json(fromConfig);
    return json({});
  });
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("days", () => {
  it("shows whole days", () => {
    expect(days("8760h0m0s")).toBe("365d");
    expect(days("36h0m0s")).toBe("36h0m0s");
    expect(days("1h30m0s")).toBe("1h30m0s");
  });
});

describe("TokenPolicyEditor", () => {
  it("shows the source and saves the whole policy", async () => {
    const calls = mockFetch();
    render(<TokenPolicyEditor />);
    expect(await screen.findByText("from configuration")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reset to configuration" })).toBeNull();
    const max = screen.getByLabelText("Maximum lifetime");
    expect(max).toHaveValue("365d");
    await userEvent.clear(max);
    await userEvent.type(max, "90d");
    await userEvent.click(screen.getByLabelText("Allow keys that never expire"));
    await userEvent.click(screen.getByRole("button", { name: "Save API key policy" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.url).toBe("/api/v1/system/settings/tokenPolicy");
    expect(put?.body).toEqual({ maxLifetime: "90d", defaultLifetime: "365d", allowNonExpiring: true });
  });
});

describe("VulnPolicyEditor", () => {
  it("shows who changed it and resets it to the configuration", async () => {
    const calls = mockFetch();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const changed = vi.fn();
    render(<VulnPolicyEditor onChange={changed} />);
    expect(await screen.findByText("changed at run time")).toBeInTheDocument();
    expect(screen.getByText(/by alice/)).toBeInTheDocument();
    expect(screen.getByLabelText("Mode")).toHaveValue("report-only");
    await userEvent.click(screen.getByRole("button", { name: "Reset to configuration" }));
    await waitFor(() => expect(changed).toHaveBeenCalled());
    expect(calls.find((c) => c.method === "DELETE")?.url).toBe("/api/v1/system/settings/vulnerabilityPolicy");
  });

  it("saves the counted severities", async () => {
    const calls = mockFetch();
    render(<VulnPolicyEditor />);
    await userEvent.click(await screen.findByLabelText("high"));
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      mode: "report-only",
      severities: ["critical", "high"],
    });
  });
});
