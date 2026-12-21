// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionContext } from "../auth";
import type { Me, Repository } from "../types";
import { navigate } from "../router";
import { RepositoryPage } from "./Repository";
import { RepositoryForm } from "./RepositoryForm";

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

function page(name: string, tab = "webhooks") {
  return (
    <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
      <RepositoryPage name={name} tab={tab} />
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

describe("Repository cleanup and trash tabs", () => {
  it("are not there for someone who may not manage all of the repository, even at their address", async () => {
    serve({ libs: false });
    for (const tab of ["cleanup", "trash"]) {
      render(page("libs", tab));
      expect(await screen.findByText("There is no such section.")).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Cleanup" })).toBeNull();
      expect(screen.queryByRole("link", { name: "Trash" })).toBeNull();
      cleanup();
    }
  });

  it("are there for a manager", async () => {
    serve({ libs: true });
    render(page("libs"));
    expect(await screen.findByRole("link", { name: "Cleanup" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Trash" })).toBeInTheDocument();
  });
});

describe("Repository settings tab", () => {
  it("sends back the settings it does not change when another one is edited", async () => {
    const stored = {
      name: "acr-cache",
      format: "docker",
      kind: "remote",
      anonymousRead: false,
      remote: {
        url: "https://example.azurecr.io",
        passwordSet: false,
        offline: false,
        fileHosts: ["blobs.example.org"],
        sumdbKeys: ["kept"],
        cloudAuth: { type: "acr", tenantID: "example-tenant" },
        futureRemote: "kept",
      },
      futureSetting: { kept: true },
      cleanup: { enabled: true, default: { action: "cleanup", notDownloadedFor: "90d" } },
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    } as unknown as Repository;
    let body: unknown;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/system/info") return json({ formats: ["docker"] });
      if (url === "/api/v1/repositories" && !init?.method) return json({ repositories: [stored] });
      if (url === "/api/v1/repositories/acr-cache" && init?.method === "PUT") {
        body = JSON.parse(String(init.body));
        return json(body);
      }
      return json({ error: "not found" }, 404);
    });
    render(<RepositoryForm existing={stored} />);
    expect(screen.getByLabelText("Entra ID tenant")).toHaveValue("example-tenant");
    await userEvent.type(screen.getByLabelText("Description"), "Azure images");
    await userEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("Saved.")).toBeInTheDocument();
    expect(body).toEqual({
      name: "acr-cache",
      format: "docker",
      kind: "remote",
      description: "Azure images",
      anonymousRead: false,
      remote: {
        url: "https://example.azurecr.io",
        offline: false,
        fileHosts: ["blobs.example.org"],
        sumdbKeys: ["kept"],
        cloudAuth: { type: "acr", tenantID: "example-tenant" },
        futureRemote: "kept",
      },
      futureSetting: { kept: true },
      cleanup: { enabled: true, default: { action: "cleanup", notDownloadedFor: "90d" } },
    });
  });
});

describe("Repository overwrite rules", () => {
  it("adds, reorders and removes rules, and sends them in order", async () => {
    const stored: Repository = {
      name: "images",
      format: "docker",
      kind: "local",
      anonymousRead: false,
      local: { allowOverwrite: false, overwriteRules: [{ pattern: "**/v*", allow: false }] },
    };
    let body: Repository | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url === "/api/v1/system/info") return json({ formats: ["docker"] });
      if (url === "/api/v1/repositories" && !init?.method) return json({ repositories: [stored] });
      if (url === "/api/v1/repositories/images" && init?.method === "PUT") {
        body = JSON.parse(String(init.body)) as Repository;
        return json(body);
      }
      return json({ error: "not found" }, 404);
    });
    const user = userEvent.setup();
    render(<RepositoryForm existing={stored} />);
    expect(screen.getByLabelText("Pattern of rule 1")).toHaveValue("**/v*");
    expect(screen.getByLabelText("Uploads to rule 1")).toHaveValue("deny");

    await user.click(screen.getByRole("button", { name: "Add an overwrite rule" }));
    await user.type(screen.getByLabelText("Pattern of rule 2"), "**/latest");
    await user.selectOptions(screen.getByLabelText("Uploads to rule 2"), "allow");
    expect(screen.getByRole("button", { name: "Move rule 2 down" })).toBeDisabled();
    // latest first, so that it is decided before the v* rule.
    await user.click(screen.getByRole("button", { name: "Move rule 2 up" }));
    expect(screen.getByLabelText("Pattern of rule 1")).toHaveValue("**/latest");
    expect(screen.getByRole("button", { name: "Move rule 1 up" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Add an overwrite rule" }));
    await user.type(screen.getByLabelText("Pattern of rule 3"), "scratch/**");
    await user.click(screen.getByRole("button", { name: "Move rule 3 up" }));
    await user.click(screen.getByRole("button", { name: "Move rule 2 down" }));
    await user.click(screen.getByRole("button", { name: "Remove rule 3" }));

    await user.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("Saved.")).toBeInTheDocument();
    expect(body?.local).toEqual({
      allowOverwrite: false,
      overwriteRules: [
        { pattern: "**/latest", allow: true },
        { pattern: "**/v*", allow: false },
      ],
    });
  });
});

describe("Repository browse tab", () => {
  it("asks for the folder listing alongside the repository, not after it", async () => {
    window.history.pushState({}, "", "/ui/repositories/libs?path=a%2F");
    let answer: (r: Response) => void = () => {};
    const requested: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      requested.push(url);
      if (url === "/api/v1/repositories/libs")
        return new Promise<Response>((resolve) => {
          answer = resolve;
        });
      if (url === "/api/v1/repositories/libs/tree?path=a%2F")
        return json({
          path: "a/",
          entries: [
            { name: "x.bin", folder: false, artifacts: 1, size: 3, updatedAt: "2026-12-01T12:00:00Z" },
          ],
        });
      return json({ error: "not found" }, 404);
    });
    try {
      render(
        <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
          <RepositoryPage name="libs" tab="browse" />
        </SessionContext.Provider>,
      );
      // The repository has not answered yet, and its folder listing is already asked for.
      await vi.waitFor(() => expect(requested).toContain("/api/v1/repositories/libs/tree?path=a%2F"));
      await act(async () => answer(new Response(JSON.stringify(repo("libs")), { status: 200 })));
      expect(await screen.findByRole("link", { name: "x.bin" })).toHaveAttribute(
        "href",
        "/ui/repositories/libs/artifact?path=a%2Fx.bin",
      );
      expect(requested.filter((u) => u.includes("/tree"))).toHaveLength(1);
    } finally {
      window.history.pushState({}, "", "/");
    }
  });

  it("asks for no folder listing on other tabs", async () => {
    serve({ libs: true });
    render(page("libs"));
    expect(await screen.findByRole("link", { name: "Add webhook" })).toBeInTheDocument();
    const calls = vi.mocked(globalThis.fetch).mock.calls.map(([input]) => String(input));
    expect(calls.some((u) => u.includes("/tree"))).toBe(false);
  });
});

describe("Repository browse tab, moving between repositories and folders", () => {
  type Answer = (r: Response) => void;
  /** Every request waits until the test answers it, by URL. */
  function pending() {
    const waiting = new Map<string, Answer>();
    vi.spyOn(globalThis, "fetch").mockImplementation(
      (input) =>
        new Promise<Response>((resolve) => {
          waiting.set(String(input), resolve);
        }),
    );
    return async (url: string, body: unknown, status = 200) => {
      await vi.waitFor(() => expect(waiting.has(url)).toBe(true));
      const answer = waiting.get(url) as Answer;
      waiting.delete(url);
      await act(async () => answer(new Response(JSON.stringify(body), { status })));
    };
  }
  const file = (name: string) => ({
    name,
    folder: false,
    artifacts: 1,
    size: 3,
    updatedAt: "2026-12-01T12:00:00Z",
  });
  const browse = (name: string) => (
    <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
      <RepositoryPage name={name} tab="browse" />
    </SessionContext.Provider>
  );

  afterEach(() => window.history.pushState({}, "", "/"));

  it.each([
    ["listing", 200, { path: "", entries: [file("b.bin")] }],
    ["listing error", 500, { error: "B's listing failed" }],
  ])("shows B's %s only under B, when it answers before B's repository", async (_, status, body) => {
    window.history.pushState({}, "", "/ui/repositories/a");
    const answer = pending();
    const { rerender } = render(browse("a"));
    await answer("/api/v1/repositories/a", repo("a"));
    await answer("/api/v1/repositories/a/tree", { path: "", entries: [file("a.bin")] });
    expect(await screen.findByRole("link", { name: "a.bin" })).toBeInTheDocument();

    window.history.pushState({}, "", "/ui/repositories/b");
    rerender(browse("b"));
    await answer("/api/v1/repositories/b/tree", body, status);
    // Still A's page: neither B's rows nor B's error under it, and not A's rows either once B is asked for.
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^a\b/);
    expect(screen.queryByRole("link", { name: "b.bin" })).toBeNull();
    expect(screen.queryByText("B's listing failed")).toBeNull();

    await answer("/api/v1/repositories/b", repo("b"));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^b\b/);
    if (status === 200) {
      expect(await screen.findByRole("link", { name: "b.bin" })).toHaveAttribute(
        "href",
        "/ui/repositories/b/artifact?path=b.bin",
      );
    } else {
      expect(await screen.findByText("B's listing failed")).toBeInTheDocument();
    }
  });

  it("does not show the previous folder's rows, with links built from the new folder's path", async () => {
    vi.spyOn(window, "scrollTo").mockImplementation(() => {});
    window.history.pushState({}, "", "/ui/repositories/a?path=x%2F");
    const answer = pending();
    render(browse("a"));
    await answer("/api/v1/repositories/a", repo("a"));
    await answer("/api/v1/repositories/a/tree?path=x%2F", { path: "x/", entries: [file("one.bin")] });
    expect(await screen.findByRole("link", { name: "one.bin" })).toHaveAttribute(
      "href",
      "/ui/repositories/a/artifact?path=x%2Fone.bin",
    );

    act(() => navigate("/repositories/a?path=y%2F"));
    // y/ has not answered: x/'s rows are not shown as if they were in y/.
    expect(screen.queryByRole("link", { name: "one.bin" })).toBeNull();
    await answer("/api/v1/repositories/a/tree?path=y%2F", { path: "y/", entries: [file("two.bin")] });
    expect(await screen.findByRole("link", { name: "two.bin" })).toHaveAttribute(
      "href",
      "/ui/repositories/a/artifact?path=y%2Ftwo.bin",
    );
  });
});
