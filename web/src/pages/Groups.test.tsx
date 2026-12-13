// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Group } from "../types";
import { GroupPage, lifetimeText } from "./Groups";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("lifetimeText", () => {
  it("shows whole days as days and anything else as given", () => {
    expect(lifetimeText(undefined)).toBe("");
    expect(lifetimeText("720h0m0s")).toBe("30d");
    expect(lifetimeText("36h0m0s")).toBe("36h0m0s");
    expect(lifetimeText("1h30m0s")).toBe("1h30m0s");
  });
});

describe("GroupPage", () => {
  it("edits the maximum and default API key lifetimes", async () => {
    const group: Group = {
      name: "release-bots",
      description: "",
      externalNames: [],
      members: [],
      tokenMaxLifetime: "2160h0m0s",
    };
    const puts: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((_input, init) => {
      if (init?.method === "PUT") puts.push(JSON.parse(String(init.body)));
      return Promise.resolve(
        new Response(JSON.stringify(group), { headers: { "Content-Type": "application/json" } }),
      );
    });
    render(<GroupPage name="release-bots" />);
    const user = userEvent.setup();
    const max = await screen.findByLabelText("Maximum API key lifetime for members");
    expect((max as HTMLInputElement).value).toBe("90d");
    await user.type(screen.getByLabelText("Default API key lifetime for members"), "30d");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]).toMatchObject({ tokenMaxLifetime: "90d", tokenDefaultLifetime: "30d" });
  });
});
