// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { User } from "../types";
import { UserPage } from "./Users";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const json = (v: unknown) =>
  Promise.resolve(new Response(JSON.stringify(v), { headers: { "Content-Type": "application/json" } }));

const user: User = {
  username: "dana",
  displayName: "Dana",
  email: "owner@example.com",
  kind: "user",
  source: "oidc:corp",
  admin: false,
  disabled: true,
  passwordSet: false,
  groups: [],
  createdAt: "2026-01-01T00:00:00Z",
  scim: { provider: "corp", userName: "dana@example.com", inactiveRequestedAt: "2026-02-03T04:05:06Z" },
};

describe("UserPage", () => {
  it("explains a pending SCIM deactivation and shows the warning an enable returns", async () => {
    const patches: unknown[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/permissions")) return json({ repositories: [] });
      if (init?.method === "PATCH") {
        patches.push(JSON.parse(String(init.body)));
        return json({
          ...user,
          scim: { ...user.scim, inactiveRequestedAt: undefined, disabledAt: "2026-02-04T00:00:00Z" },
          warnings: ["the identity provider has deactivated dana (SCIM active=false), so they stay disabled"],
        });
      }
      return json(user);
    });
    render(<UserPage name="dana" />);
    expect(await screen.findByText(/deactivated this user \(SCIM active=false\)/)).toBeInTheDocument();
    expect(screen.getByText(/Enable them a second time to override it/)).toBeInTheDocument();
    const disabled = screen.getByLabelText(/^Disabled/);
    expect((disabled as HTMLInputElement).checked).toBe(true);
    const ui = userEvent.setup();
    await ui.click(disabled);
    await ui.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(patches).toHaveLength(1));
    expect(patches[0]).toMatchObject({ disabled: false });
    expect(await screen.findByText(/so they stay disabled/)).toBeInTheDocument();
    // The checkbox follows the result: still disabled.
    expect((screen.getByLabelText(/^Disabled/) as HTMLInputElement).checked).toBe(true);
  });

  it("says nothing about SCIM for a user it does not manage", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) =>
      String(input).endsWith("/permissions")
        ? json({ repositories: [] })
        : json({ ...user, disabled: false, scim: undefined }),
    );
    render(<UserPage name="dana" />);
    expect(await screen.findByText(/Signs in with oidc:corp/)).toBeInTheDocument();
    expect(screen.queryByText(/SCIM/)).not.toBeInTheDocument();
  });
});
