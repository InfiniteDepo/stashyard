// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { DivergenceEntry, HomeStatus, ReplicaStatus, ReplicationPeer } from "../types";
import { lag, linkKeyState, ReplicationPanel } from "./Replication";

const peer: ReplicationPeer = {
  name: "dr",
  description: "disaster recovery site",
  createdBy: "admin",
  createdAt: "2026-12-13T10:00:00Z",
  lastContactAt: "2026-12-13T11:00:00Z",
  repositories: ["libs"],
  hasKey: false,
  replicas: [],
  hasLinkKey: true,
  linkKeyRotating: false,
};

const home: ReplicationPeer = {
  ...peer,
  name: "hq",
  description: "",
  url: "https://registry.example.org",
  hasKey: true,
  repositories: [],
};

const replica: ReplicaStatus = {
  repository: "mirror",
  peer: "hq",
  homeRepository: "libs",
  state: "live",
  cursor: 40,
  head: 42,
  lagEvents: 2,
  lagSeconds: 5,
  openDivergence: 1,
  keptPaths: 3,
  homeEpoch: 2,
  promotable: false,
  homeWarning: "fence libs at hq before promoting",
  updatedAt: "2026-12-13T11:00:00Z",
};

const homeStatus: HomeStatus = { repository: "libs", enabled: true, peers: ["dr"], epoch: 1 };

const entry: DivergenceEntry = {
  id: 7,
  repository: "mirror",
  path: "a/b.txt",
  reason: "unreplicated",
  homeDigest: "sha256:aa",
  localDigest: "sha256:bb",
  detectedAt: "2026-12-13T10:30:00Z",
  kept: false,
};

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

/** Answers the status and divergence lists, and then whatever extra handles. */
function site(
  extra: Handler = () => undefined,
  state: { peers?: ReplicationPeer[]; replicas?: ReplicaStatus[]; homes?: HomeStatus[] } = {},
) {
  return serve((method, url, body) => {
    const r = extra(method, url, body);
    if (r) return r;
    if (method === "GET" && url === "/api/v1/replication/status")
      return json({
        protocol: 1,
        pulling: true,
        peers: state.peers ?? [peer, home],
        replicas: state.replicas ?? [replica],
        homes: state.homes ?? [homeStatus],
      });
    if (method === "GET" && url.startsWith("/api/v1/replication/divergence?"))
      return json({ entries: [entry] });
    return undefined;
  });
}

const proto = HTMLDialogElement.prototype;
beforeAll(() => {
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
});
afterAll(() => {
  delete (proto as Partial<HTMLDialogElement>).showModal;
  delete (proto as Partial<HTMLDialogElement>).close;
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("replication helpers", () => {
  it("describes lag and link key state", () => {
    expect(lag({ lagEvents: 0, lagSeconds: 0 })).toBe("caught up");
    expect(lag({ lagEvents: 1, lagSeconds: 4.6 })).toBe("1 event, 5s");
    expect(lag({ lagEvents: 9, lagSeconds: 7200 })).toBe("9 events, 2h");
    expect(linkKeyState(peer)).toBe("set");
    expect(linkKeyState({ ...peer, hasLinkKey: false })).toBe("none");
    expect(linkKeyState({ ...peer, linkKeyRotating: true })).toBe("rotating");
  });
});

describe("ReplicationPanel", () => {
  it("shows peers, replicas with their badges, homes and divergence", async () => {
    site();
    render(<ReplicationPanel />);
    const peers = await screen.findByRole("table", { name: "Peer sites" });
    expect(within(peers).getByText("disaster recovery site")).toBeTruthy();
    expect(within(peers).getByText("https://registry.example.org")).toBeTruthy();
    expect(within(peers).getByText("stored")).toBeTruthy();
    const replicas = screen.getByRole("table", { name: "Repositories replicated here" });
    expect(within(replicas).getByText("kept locally, differs from home: 3")).toBeTruthy();
    expect(within(replicas).getByText("1 open divergence")).toBeTruthy();
    expect(within(replicas).getByText("2 events, 5s")).toBeTruthy();
    expect(within(replicas).getByText("40 / 42")).toBeTruthy();
    expect(within(replicas).getByText("fence libs at hq before promoting")).toBeTruthy();
    expect(within(replicas).getByText("home not fenced")).toBeTruthy();
    const homes = screen.getByRole("table", { name: "Repositories whose home is this site" });
    expect(within(homes).getByText("takes writes")).toBeTruthy();
    const divergence = await screen.findByRole("table", { name: "Divergence entries" });
    expect(within(divergence).getByText("a/b.txt")).toBeTruthy();
  });

  it("shows a new peer's link key once, in a dialog", async () => {
    const calls = site((method, url) =>
      method === "POST" && url === "/api/v1/replication/peers"
        ? json({ ...peer, name: "edge", linkKey: "bGluay1rZXk=" }, 201)
        : undefined,
    );
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await screen.findByRole("table", { name: "Peer sites" });
    await user.type(screen.getByLabelText(/^Name/), "edge");
    await user.click(screen.getByRole("button", { name: "Add peer" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy the link key" });
    expect((within(dialog).getByLabelText("Link key") as HTMLInputElement).value).toBe("bGluay1rZXk=");
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ name: "edge", description: "" });
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByDisplayValue("bGluay1rZXk=")).toBeNull();
  });

  it("rotates a link key after confirmation, and finishes the rotation", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const calls = site(
      (method, url) => {
        if (method === "POST" && url === "/api/v1/replication/peers/dr/link-key")
          return json({ peer, change: "next", linkKey: "bmV4dC1rZXk=" });
        if (method === "POST" && url === "/api/v1/replication/peers/dr/link-key/finish")
          return json({ peer, change: "finished" });
        return undefined;
      },
      { peers: [{ ...peer, linkKeyRotating: true }] },
    );
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Rotate link key of dr" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy the link key" });
    expect(within(dialog).getByDisplayValue("bmV4dC1rZXk=")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    await user.click(screen.getByRole("button", { name: "Finish rotation of dr" }));
    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/v1/replication/peers/dr/link-key/finish")).toBe(true),
    );
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  it("enters a link key the other site showed", async () => {
    const calls = site((method, url) =>
      method === "POST" && url === "/api/v1/replication/peers/dr/link-key"
        ? json({ peer, change: "set" })
        : undefined,
    );
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Enter link key for dr" }));
    const form = screen.getByRole("form", { name: "Link key for dr" });
    await user.type(within(form).getByLabelText(/^Link key/), "b3RoZXI=");
    await user.click(within(form).getByRole("button", { name: "Save link key" }));
    await waitFor(() =>
      expect(calls.find((c) => c.method === "POST")?.body).toEqual({ linkKey: "b3RoZXI=" }),
    );
  });

  it("does not delete a peer the administrator does not confirm", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const calls = site();
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Delete dr" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  });

  it("creates a replication key, shows its secret once, and revokes keys after confirmation", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const key = {
      id: 5,
      peer: "dr",
      name: "primary",
      hint: "syr_ab…",
      createdBy: "admin",
      createdAt: "2026-12-13T10:00:00Z",
    };
    const calls = site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/peers/dr/keys") return json({ keys: [key] });
      if (method === "POST" && url === "/api/v1/replication/peers/dr/keys")
        return json({ ...key, id: 6, name: "second", secret: "syr_secret-value" }, 201);
      if (method === "DELETE" && url === "/api/v1/replication/peers/dr/keys/5") return json(null, 204);
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Keys of dr" }));
    const keys = await screen.findByRole("table", { name: "Replication keys of dr" });
    expect(within(keys).getByText("syr_ab…")).toBeTruthy();
    await user.type(screen.getByLabelText("Key name"), "second");
    await user.type(screen.getByLabelText(/^Expires in/), "90d");
    await user.click(screen.getByRole("button", { name: "Create key" }));
    const dialog = await screen.findByRole("dialog", { name: "Copy the replication key" });
    expect(within(dialog).getByDisplayValue("syr_secret-value")).toBeTruthy();
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ name: "second", expiresIn: "90d" });
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    await user.click(screen.getByRole("button", { name: "Revoke primary" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true));
  });

  it("acts on a replica and promotes it, with a strong warning when forced", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const calls = site((method, url) => {
      if (method === "POST" && url === "/api/v1/replication/replicas/mirror/pause") return json(replica);
      if (method === "POST" && url === "/api/v1/replication/replicas/mirror/resync") return json(replica);
      if (method === "POST" && url === "/api/v1/replication/replicas/mirror/promote")
        return json({
          repository: "mirror",
          oldHome: "hq",
          cursor: 42,
          epoch: 3,
          forced: true,
          warnings: ["demote libs at hq"],
        });
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Pause mirror" }));
    await user.click(screen.getByRole("button", { name: "Resync mirror" }));
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    await user.click(screen.getByRole("button", { name: "Promote mirror" }));
    const form = screen.getByRole("form", { name: "Promote mirror" });
    expect(within(form).queryByText("A forced promotion can lose writes.")).toBeNull();
    await user.click(within(form).getByLabelText(/^Force/));
    expect(within(form).getByText("A forced promotion can lose writes.")).toBeTruthy();
    await user.click(within(form).getByRole("button", { name: "Force promotion" }));
    expect(await screen.findByText("demote libs at hq")).toBeTruthy();
    expect(confirm.mock.calls[1]?.[0]).toMatch(/^Force the promotion of mirror\?/);
    expect(calls.filter((c) => c.method === "POST").map((c) => [c.url, c.body])).toEqual([
      ["/api/v1/replication/replicas/mirror/pause", undefined],
      ["/api/v1/replication/replicas/mirror/resync", undefined],
      ["/api/v1/replication/replicas/mirror/promote", { force: true }],
    ]);
  });

  it("fences, unfences with force, and demotes a home after confirmation", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const fenced = { ...homeStatus, fencedAt: "2026-12-13T11:00:00Z", epoch: 2 };
    let homes = [homeStatus];
    const calls = site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/status")
        return json({ protocol: 1, pulling: true, peers: [peer, home], replicas: [], homes });
      if (method === "POST" && url === "/api/v1/replication/homes/libs/fence") {
        homes = [fenced];
        return json(fenced);
      }
      if (method === "POST" && url === "/api/v1/replication/homes/libs/unfence") {
        homes = [homeStatus];
        return json(homeStatus);
      }
      if (method === "POST" && url === "/api/v1/replication/homes/libs/demote")
        return json({ repository: "libs", newHome: "hq", unreplicated: 2, warnings: [] });
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Fence libs" }));
    await user.click(await screen.findByRole("button", { name: "Unfence libs" }));
    await screen.findByRole("button", { name: "Fence libs" });
    await user.click(screen.getByRole("button", { name: "Demote libs" }));
    const form = screen.getByRole("form", { name: "Demote libs" });
    expect((within(form).getByLabelText("New home") as HTMLSelectElement).value).toBe("hq");
    await user.type(within(form).getByLabelText(/^Repository at the new home/), "libs-hq");
    await user.click(within(form).getByLabelText(/^Force/));
    await user.click(within(form).getByRole("button", { name: "Demote" }));
    expect(await screen.findByText(/2 unreplicated writes are listed as divergence/)).toBeTruthy();
    expect(calls.filter((c) => c.method === "POST").map((c) => [c.url, c.body])).toEqual([
      ["/api/v1/replication/homes/libs/fence", undefined],
      ["/api/v1/replication/homes/libs/unfence", { force: true }],
      ["/api/v1/replication/homes/libs/demote", { peer: "hq", repository: "libs-hq", force: true }],
    ]);
  });

  it("asks which peer to fence a repository for when it grants several", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const prompt = vi.spyOn(window, "prompt").mockReturnValue(" hq ");
    const two = { ...homeStatus, peers: ["dr", "hq"] };
    let homes = [two];
    const calls = site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/status")
        return json({ protocol: 1, pulling: true, peers: [peer, home], replicas: [], homes });
      if (method === "POST" && url === "/api/v1/replication/homes/libs/fence") {
        homes = [{ ...two, fencedAt: "2026-12-13T11:00:00Z", fencedFor: "hq", epoch: 2 }];
        return json(homes[0]);
      }
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Fence libs" }));
    expect(await screen.findByText(/fenced .* for hq/)).toBeTruthy();
    expect(prompt.mock.calls[0]?.[0]).toMatch(/\(dr, hq\)/);
    expect(calls.filter((c) => c.method === "POST").map((c) => [c.url, c.body])).toEqual([
      ["/api/v1/replication/homes/libs/fence", { peer: "hq" }],
    ]);
  });

  it("cancels a pending promotion by its epoch when unfencing, after confirmation", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    const pending = {
      ...homeStatus,
      fencedAt: "2026-12-13T11:00:00Z",
      epoch: 2,
      pending: { peer: "hq", epoch: 3, since: "2026-12-13T11:01:00Z", cancellableAt: "2026-12-13T11:06:00Z" },
    };
    let homes: HomeStatus[] = [pending];
    const calls = site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/status")
        return json({ protocol: 1, pulling: true, peers: [peer, home], replicas: [], homes });
      if (method === "POST" && url === "/api/v1/replication/homes/libs/unfence") {
        homes = [homeStatus];
        return json(homeStatus);
      }
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    expect(await screen.findByText("promotion pending (hq, epoch 3)")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Unfence libs" }));
    await screen.findByRole("button", { name: "Fence libs" });
    expect(confirm.mock.calls[0]?.[0]).toMatch(/^Cancel the promotion peer hq told this site of \(epoch 3\)/);
    expect(calls.filter((c) => c.method === "POST").map((c) => [c.url, c.body])).toEqual([
      ["/api/v1/replication/homes/libs/unfence", { force: true, cancelPending: 3 }],
    ]);
  });

  it("filters divergence, inspects an entry and resolves it", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    let resolved = false;
    const calls = site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/divergence/7")
        return json(
          resolved
            ? { ...entry, resolvedAt: "2026-12-13T12:00:00Z", resolution: "home", resolvedBy: "admin" }
            : { ...entry, currentDigest: "sha256:cc" },
        );
      if (method === "POST" && url === "/api/v1/replication/divergence/7/resolve") {
        resolved = true;
        return json({ ...entry, resolution: "home" });
      }
      return undefined;
    });
    const user = userEvent.setup();
    render(<ReplicationPanel />);
    await screen.findByRole("table", { name: "Divergence entries" });
    expect(calls.some((c) => c.url === "/api/v1/replication/divergence?status=open")).toBe(true);
    await user.type(screen.getByLabelText(/^Repository/, { selector: "input" }), "mirror");
    await user.selectOptions(screen.getByLabelText("Status"), "all");
    await user.click(screen.getByRole("button", { name: "Filter" }));
    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/v1/replication/divergence?repository=mirror&status=all")).toBe(
        true,
      ),
    );
    await user.click(await screen.findByRole("button", { name: "Inspect entry 7" }));
    expect(await screen.findByText("sha256:cc")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Take home's version" }));
    expect(window.confirm).toHaveBeenCalledWith(
      expect.stringMatching(/refused while a legal hold placed at this site/),
    );
    await waitFor(() =>
      expect(calls.find((c) => c.url === "/api/v1/replication/divergence/7/resolve")?.body).toEqual({
        resolution: "home",
      }),
    );
    expect(await screen.findByText(/^resolved: home by admin/)).toBeTruthy();
  });

  it("says what a resolution does for the entry's reason", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    let reason = "unreplicated";
    site((method, url) => {
      if (method === "GET" && url === "/api/v1/replication/divergence/7") return json({ ...entry, reason });
      return undefined;
    });
    const user = userEvent.setup();
    const { unmount } = render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Inspect entry 7" }));
    await screen.findByText("Current digest here");
    await user.click(screen.getByRole("button", { name: "Discard" }));
    expect(confirm).toHaveBeenLastCalledWith(
      expect.stringMatching(/replaced by the home's at its next change there/),
    );
    unmount();
    reason = "local_hold";
    render(<ReplicationPanel />);
    await user.click(await screen.findByRole("button", { name: "Inspect entry 7" }));
    await screen.findByText("Current digest here");
    await user.click(screen.getByRole("button", { name: "Take home's version" }));
    expect(confirm).toHaveBeenLastCalledWith(
      expect.stringMatching(/release the legal hold placed at this site/),
    );
  });
});
