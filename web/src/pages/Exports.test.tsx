// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ExportStatus, Repository } from "../types";
import { ExportsTab } from "./Exports";

const repo: Repository = {
  name: "files",
  format: "generic",
  kind: "local",
  anonymousRead: false,
  local: {
    allowOverwrite: false,
    exportTargets: [{ name: "mirror", type: "s3", bucket: "b", deletes: false }],
  },
};

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

afterEach(() => vi.restoreAllMocks());

describe("ExportsTab", () => {
  it("shows pending and failed exports and retries the failed ones", async () => {
    let failed = 1;
    const calls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (url.endsWith("/exports/retry")) {
        failed = 0;
        return json({ retried: 1 });
      }
      const st: ExportStatus = {
        pending: 2,
        failed,
        lastError: failed ? "export target mirror (s3 bucket b): AccessDenied: denied" : undefined,
        failedExports: failed
          ? [
              {
                id: 7,
                target: "mirror",
                path: "a/b.txt",
                op: "put",
                attempts: 1,
                lastError: "AccessDenied: denied",
                createdAt: "",
                updatedAt: "",
              },
            ]
          : [],
      };
      return json(st);
    });
    render(<ExportsTab rp={repo} />);
    expect(await screen.findByRole("cell", { name: "a/b.txt" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "AccessDenied: denied" })).toBeInTheDocument();
    expect(screen.getByText(/^Last error: export target mirror/)).toBeInTheDocument();
    expect(screen.getByText("mirror (s3)", { exact: false })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Retry failed exports" }));
    expect(await screen.findByText("Queued 1 again.")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Retry failed exports" })).toBeDisabled());
    expect(calls).toContain("POST /api/v1/repositories/files/exports/retry");
  });
});
