// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Upload } from "./Upload";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function serve(descriptor: unknown) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(descriptor)));
}

describe("Upload", () => {
  it("asks for the folder the format's plan names", async () => {
    const fetch = serve({
      name: "apk",
      ecosystems: ["Alpine"],
      upload: {
        kind: "path",
        accept: [".apk"],
        folder: {
          label: "Branch and repository",
          hint: "Where the package is listed.",
          required: true,
          segments: 2,
        },
      },
    });
    render(<Upload rp={{ name: "alpine", format: "apk", kind: "local", anonymousRead: false }} />);
    expect(await screen.findByLabelText(/Branch and repository/)).toBeTruthy();
    expect(screen.getByLabelText<HTMLInputElement>(/Files/).accept).toBe(".apk");
    expect(String(fetch.mock.calls[0]?.[0])).toBe("/api/v1/formats/apk");
  });

  it("shows the error when the format cannot be described", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "no such format" }), { status: 404 }),
    );
    render(<Upload rp={{ name: "odd", format: "nope", kind: "local", anonymousRead: false }} />);
    expect(await screen.findByText(/no such format/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upload" })).toBeNull();
  });

  it("points to the format's client when the portal does not upload", async () => {
    serve({
      name: "npm",
      ecosystems: ["npm"],
      upload: { kind: "client", accept: [], tool: "npm publish", why: "a publish sends metadata" },
    });
    render(<Upload rp={{ name: "js", format: "npm", kind: "local", anonymousRead: false }} />);
    expect(await screen.findByText("npm publish")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upload" })).toBeNull();
  });
});
