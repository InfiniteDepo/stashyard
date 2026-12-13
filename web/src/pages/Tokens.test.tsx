// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SessionContext } from "../auth";
import { navigate } from "../router";
import type { Me, Token } from "../types";
import { Tokens } from "./Tokens";

function key(id: number, owner: string, name: string): Token {
  return {
    id,
    owner,
    name,
    hint: "abcd",
    repositories: [],
    readOnly: false,
    origin: "api",
    expiresAt: "2027-12-13T10:00:00Z",
    createdAt: "2026-12-13T10:00:00Z",
  };
}

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

type Handler = (method: string, url: string, body: unknown) => Promise<Response> | undefined;

function serve(handler: Handler) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const method = init?.method ?? "GET";
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    return handler(method, url, body) ?? json({ error: "not found" }, 404);
  });
  return calls;
}

function renderAs(me: Partial<Me>) {
  const full = { username: "dana", displayName: "", admin: false, groups: ["release-bots"], ...me } as Me;
  return render(
    <SessionContext.Provider value={{ me: full, refresh: () => {}, signOut: async () => {} }}>
      <Tokens />
    </SessionContext.Provider>,
  );
}

beforeEach(() => navigate("/tokens", { replace: true }));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Tokens", () => {
  it("links to the service accounts you manage", async () => {
    serve((method, url) => (method === "GET" && url === "/api/v1/tokens" ? json({ tokens: [] }) : undefined));
    renderAs({ serviceAccounts: ["ci-publisher"] });
    expect(await screen.findByRole("heading", { name: "Service accounts" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "API keys of ci-publisher" })).toHaveAttribute(
      "href",
      "/ui/tokens?serviceAccount=ci-publisher",
    );
  });

  it("shows no service accounts section to someone who manages none", async () => {
    serve((method, url) => (method === "GET" && url === "/api/v1/tokens" ? json({ tokens: [] }) : undefined));
    renderAs({ serviceAccounts: [] });
    expect(await screen.findByText("No API keys.")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Service accounts" })).toBeNull();
  });

  it("creates and rotates a service account's keys, showing each secret once", async () => {
    let keys = [key(7, "ci-publisher", "pipeline")];
    const calls = serve((method, url, body) => {
      if (method === "GET" && url === "/api/v1/tokens?serviceAccount=ci-publisher")
        return json({ tokens: keys });
      if (method === "POST" && url === "/api/v1/tokens") {
        const k = { ...key(8, "ci-publisher", (body as { name: string }).name), secret: "sy_new_secret" };
        keys = [...keys, k];
        return json(k, 201);
      }
      if (method === "POST" && url === "/api/v1/tokens/7/rotate")
        return json({ ...key(9, "ci-publisher", "pipeline"), secret: "sy_rotated_secret" });
      return undefined;
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    act(() => navigate("/tokens?serviceAccount=ci-publisher", { replace: true }));
    renderAs({ serviceAccounts: ["ci-publisher"] });
    const user = userEvent.setup();

    expect(screen.getByRole("heading", { level: 1, name: "API keys of ci-publisher" })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "API keys of ci-publisher" });
    expect(within(table).getByRole("row", { name: /pipeline/ })).toBeInTheDocument();
    // The account's page has no list of accounts and no admin list.
    expect(screen.queryByRole("heading", { name: "Service accounts" })).toBeNull();
    expect(screen.getByRole("link", { name: "Back to your keys" })).toHaveAttribute("href", "/ui/tokens");

    await user.type(screen.getByLabelText("Name"), "deploy");
    await user.type(screen.getByLabelText("Limit to repositories"), "libs-release");
    await user.click(screen.getByLabelText("Read-only"));
    await user.selectOptions(screen.getByLabelText("Expires"), "30");
    await user.click(screen.getByRole("button", { name: "Create key" }));
    expect(await screen.findByText("sy_new_secret")).toBeInTheDocument();
    expect(screen.getByText(/it is not shown again/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST" && c.url === "/api/v1/tokens")?.body).toEqual({
      name: "deploy",
      repositories: ["libs-release"],
      readOnly: true,
      serviceAccount: "ci-publisher",
      expiresIn: "720h",
    });
    // The list reloads, with the new key.
    const reloaded = await screen.findByRole("table", { name: "API keys of ci-publisher" });
    await waitFor(() => expect(within(reloaded).getByRole("row", { name: /deploy/ })).toBeInTheDocument());

    await user.click(
      within(screen.getByRole("table", { name: "API keys of ci-publisher" })).getByRole("button", {
        name: /^Rotate\s*pipeline$/,
      }),
    );
    expect(await screen.findByText("sy_rotated_secret")).toBeInTheDocument();
    expect(screen.queryByText("sy_new_secret")).toBeNull();
  });

  it("shows why someone outside the owner group cannot manage the keys, without the form", async () => {
    serve((method, url) =>
      method === "GET" && url === "/api/v1/tokens?serviceAccount=ci-publisher"
        ? json({ error: "forbidden: only members of release-bots manage the keys of ci-publisher" }, 403)
        : undefined,
    );
    act(() => navigate("/tokens?serviceAccount=ci-publisher", { replace: true }));
    renderAs({ groups: [], serviceAccounts: [] });
    expect(await screen.findByText(/only members of release-bots manage the keys/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create key" })).toBeNull();
  });

  it("keeps your own keys page as it was, with every key for admins", async () => {
    const calls = serve((method, url, body) => {
      if (method === "GET" && url === "/api/v1/tokens") return json({ tokens: [key(1, "admin", "laptop")] });
      if (method === "GET" && url === "/api/v1/admin/tokens")
        return json({ tokens: [key(1, "admin", "laptop"), key(7, "ci-publisher", "pipeline")] });
      if (method === "POST" && url === "/api/v1/tokens")
        return json({ ...key(2, "admin", (body as { name: string }).name), secret: "sy_own" }, 201);
      return undefined;
    });
    renderAs({ username: "admin", admin: true, serviceAccounts: ["ci-publisher"] });
    const user = userEvent.setup();
    expect(await screen.findByRole("table", { name: "Your API keys" })).toBeInTheDocument();
    expect(await screen.findByRole("table", { name: "All API keys" })).toHaveTextContent("ci-publisher");
    expect(screen.getByText(/As an admin you manage the keys of every service account/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Name"), "ci");
    await user.click(screen.getByRole("button", { name: "Create key" }));
    expect(await screen.findByText("sy_own")).toBeInTheDocument();
    const post = calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({ name: "ci", repositories: [], readOnly: false });
  });
});
