// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SessionContext } from "../auth";
import type { Me, Repository } from "../types";
import { CleanupTab } from "./Cleanup";

const me: Me = {
  username: "admin",
  displayName: "",
  email: "",
  kind: "user",
  source: "local",
  admin: true,
  disabled: false,
  passwordSet: true,
  groups: [],
  createdAt: "",
  method: "session",
};

const repo: Repository = { name: "libs", format: "generic", kind: "local", anonymousRead: false };

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

afterEach(() => vi.restoreAllMocks());

describe("CleanupTab", () => {
  it("previews a draft rule, then saves it", async () => {
    const calls: { method: string; url: string; body?: unknown }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.endsWith("/cleanup/runs")) return json({ runs: [] });
      if (url.includes("/cleanup/preview"))
        return json({
          repository: "libs",
          generatedAt: "",
          scanned: 3,
          artifacts: 1,
          bytes: 100,
          keptForever: 0,
          protected: { newestVersion: 1 },
          rules: [{ rule: "old", action: "cleanup", matched: 2, artifacts: 1, bytes: 100 }],
          freedBytes: 100,
          trash: true,
          trashRetention: "14d",
          candidates: [
            { path: "snapshots/a.tgz", size: 100, uploadedAt: "", rule: "old", reason: "uploaded 40d ago" },
          ],
          truncated: false,
        });
      return json({ ...repo });
    });
    const saved = vi.fn();
    const user = userEvent.setup();
    render(
      <SessionContext.Provider value={{ me, refresh: () => {}, signOut: async () => {} }}>
        <CleanupTab rp={repo} onSaved={saved} />
      </SessionContext.Provider>,
    );
    await user.click(screen.getByRole("button", { name: "Add rule" }));
    await user.type(screen.getByLabelText("Name"), "old");
    await user.type(screen.getByLabelText("Paths"), "snapshots/**");
    await user.type(screen.getByLabelText("Uploaded more than"), "30d");
    expect(screen.getByRole("button", { name: "Run now" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByRole("table", { name: "Artifacts the run would delete" });
    expect(screen.getByText("snapshots/a.tgz")).toBeInTheDocument();
    const preview = calls.find((c) => c.method === "POST");
    expect(preview?.body).toEqual({
      enabled: false,
      rules: [{ name: "old", paths: ["snapshots/**"], action: "cleanup", olderThan: "30d" }],
    });

    await user.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(saved).toHaveBeenCalled());
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.url).toBe("/api/v1/repositories/libs");
    expect((put?.body as Repository).cleanup?.rules?.[0]?.paths).toEqual(["snapshots/**"]);
    expect(screen.getByRole("button", { name: "Run now" })).toBeEnabled();
  });
});
