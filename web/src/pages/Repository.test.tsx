// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionContext } from "../auth";
import type { Me, Repository } from "../types";
import { RepositoryPage } from "./Repository";

const me = { username: "dev", displayName: "Dev", admin: false, groups: [] } as unknown as Me;

function repo(name: string): Repository {
  return { name, format: "generic", kind: "local", anonymousRead: false, local: { allowOverwrite: false } };
}

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

/** Answers repository reads, and each repository's webhook list from manages (a pending promise stays pending). */
function serve(manages: Record<string, boolean | Promise<Response>>) {
  vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
    const url = String(input);
    const m = url.match(/^\/api\/v1\/repositories\/([^/]+)(\/webhooks)?$/);
    if (!m) return json({ error: "not found" }, 404);
    const name = m[1] as string;
    if (!m[2]) return json(repo(name));
    const answer = manages[name];
    if (answer instanceof Promise) return answer;
    return answer ? json({ webhooks: [] }) : json({ error: "forbidden" }, 403);
  });
}

function page(name: string) {
  return (
    <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
      <RepositoryPage name={name} tab="webhooks" />
    </SessionContext.Provider>
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("Repository webhooks tab", () => {
  it("is not there for someone who may not manage the repository, even at its address", async () => {
    serve({ libs: false });
    render(page("libs"));
    expect(await screen.findByText("There is no such section.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Webhooks" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Add webhook" })).toBeNull();
  });

  it("is there for a manager", async () => {
    serve({ libs: true });
    render(page("libs"));
    expect(await screen.findByRole("link", { name: "Add webhook" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Webhooks" })).toHaveAttribute("aria-current", "page");
  });

  it("does not carry over to another repository while that one is checked", async () => {
    let answer: (r: Response) => void = () => {};
    const pending = new Promise<Response>((resolve) => (answer = resolve));
    serve({ libs: true, other: pending });
    const { rerender } = render(page("libs"));
    expect(await screen.findByRole("link", { name: "Webhooks" })).toBeInTheDocument();
    rerender(page("other"));
    expect(await screen.findByRole("heading", { level: 1, name: /other/ })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Webhooks" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Add webhook" })).toBeNull();
    await act(async () => answer(new Response(JSON.stringify({ error: "forbidden" }), { status: 403 })));
    expect(await screen.findByText("There is no such section.")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Webhooks" })).toBeNull();
  });
});
