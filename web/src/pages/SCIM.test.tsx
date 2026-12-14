// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Provider, SCIMToken } from "../types";
import { SCIM, scimProviders, scimURL } from "./SCIM";

const corp: SCIMToken = {
  id: 4,
  provider: "corp",
  name: "entra",
  hint: "syscim_abcdef…",
  createdBy: "admin",
  createdAt: "2026-12-13T10:00:00Z",
};

const providers: Provider[] = [
  { name: "corp", type: "oidc", displayName: "Corporate login", loginURL: "/api/v1/auth/oidc/corp/login" },
  { name: "okta", type: "saml", displayName: "Okta", loginURL: "/api/v1/auth/saml/okta/login" },
  { name: "github", type: "github", displayName: "GitHub", loginURL: "/api/v1/auth/github/github/login" },
];

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

/** Serves the SCIM token API from an in-memory list, recording calls as "METHOD url body". */
function serve(list: SCIMToken[], ps: Provider[] = providers) {
  const calls: string[] = [];
  let next = 10;
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const method = init?.method ?? "GET";
    const url = String(input);
    const body = init?.body ? String(init.body) : "";
    calls.push(`${method} ${url} ${body}`.trim());
    if (url === "/api/v1/auth/providers") return json({ local: true, providers: ps });
    if (url === "/api/v1/scim/tokens" && method === "GET") return json({ tokens: list });
    if (url === "/api/v1/scim/tokens" && method === "POST") {
      const req = JSON.parse(body) as { provider: string; name: string };
      const t = { ...corp, id: next++, provider: req.provider, name: req.name || req.provider };
      list.push(t);
      return json({ ...t, secret: "syscim_new-secret" }, 201);
    }
    const rotate = /^\/api\/v1\/scim\/tokens\/(\d+)\/rotate$/.exec(url);
    if (rotate && method === "POST") {
      const t = { ...corp, id: next++ };
      list.push(t);
      return json({ ...t, secret: "syscim_rotated" }, 201);
    }
    const del = /^\/api\/v1\/scim\/tokens\/(\d+)$/.exec(url);
    if (del && method === "DELETE") {
      list.splice(
        list.findIndex((t) => t.id === Number(del[1])),
        1,
      );
      return json(null, 204);
    }
    return json({ error: "not found" }, 404);
  });
  return calls;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("SCIM helpers", () => {
  it("offers only OIDC and SAML providers, and builds the base URL", () => {
    expect(scimProviders(providers).map((p) => p.name)).toEqual(["corp", "okta"]);
    expect(scimURL("https://registry.example.org/")).toBe("https://registry.example.org/scim/v2");
  });
});

describe("SCIM page", () => {
  it("lists tokens without secrets and creates one, showing its secret once", async () => {
    const calls = serve([corp]);
    render(<SCIM />);
    const table = await screen.findByRole("table", { name: /SCIM tokens/ });
    expect(within(table).getByText("syscim_abcdef…")).toBeInTheDocument();
    expect(within(table).getByText("never")).toBeInTheDocument();
    const select = screen.getByLabelText("Provider");
    expect(
      within(select)
        .getAllByRole("option")
        .map((o) => o.textContent),
    ).toEqual(["Corporate login (corp)", "Okta (okta)"]);
    await userEvent.selectOptions(select, "okta");
    await userEvent.type(screen.getByLabelText(/^Name/), "okta-provisioning");
    await userEvent.click(screen.getByRole("button", { name: "Create token" }));
    expect(await screen.findByText("syscim_new-secret")).toBeInTheDocument();
    expect(calls).toContain(`POST /api/v1/scim/tokens {"provider":"okta","name":"okta-provisioning"}`);
    await waitFor(() =>
      expect(screen.getByRole("table", { name: /SCIM tokens/ })).toHaveTextContent("okta-provisioning"),
    );
  });

  it("rotates and deletes tokens", async () => {
    const calls = serve([corp]);
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(<SCIM />);
    await userEvent.click(await screen.findByRole("button", { name: "Rotate entra" }));
    expect(await screen.findByText("syscim_rotated")).toBeInTheDocument();
    expect(calls).toContain("POST /api/v1/scim/tokens/4/rotate");
    await waitFor(() => expect(screen.getAllByRole("button", { name: "Delete entra" })).toHaveLength(2));
    await userEvent.click(screen.getAllByRole("button", { name: "Delete entra" })[0] as HTMLElement);
    await waitFor(() => expect(calls.some((c) => c.startsWith("DELETE /api/v1/scim/tokens/"))).toBe(true));
  });

  it("explains that a provider is needed first", async () => {
    serve([], providers.slice(2));
    render(<SCIM />);
    expect(await screen.findByText(/Configure an OIDC or SAML provider/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create token" })).not.toBeInTheDocument();
  });
});
