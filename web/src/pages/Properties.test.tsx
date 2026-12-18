// SPDX-License-Identifier: Apache-2.0
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Artifact } from "../types";
import { Properties, propertyErrors } from "./Properties";

const art: Artifact = {
  path: "app/1.0/app.jar",
  digest: "sha256:00",
  size: 1,
  contentType: "application/java-archive",
  createdAt: "",
  updatedAt: "",
  downloadCount: 0,
  properties: { qa: "passed", "build.number": "42" },
};

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("propertyErrors", () => {
  it("checks keys, duplicates, value sizes and the count", () => {
    expect(propertyErrors([{ key: "qa", value: "ok" }])).toEqual({});
    expect(propertyErrors([{ key: "bad key", value: "" }])[0]).toMatch(/letters, digits/);
    expect(propertyErrors([{ key: "-x", value: "" }])[0]).toMatch(/starting with/);
    expect(
      propertyErrors([
        { key: "a", value: "" },
        { key: "a", value: "" },
      ])[1],
    ).toMatch(/twice/);
    expect(propertyErrors([{ key: "a", value: "é".repeat(513) }])[0]).toMatch(/1024 bytes/);
    const many = Array.from({ length: 65 }, (_, i) => ({ key: `k${i}`, value: "" }));
    expect(propertyErrors(many)[""]).toMatch(/at most 64/);
  });
});

describe("Properties", () => {
  it("lists properties with search links and hides editing when read-only", () => {
    render(<Properties repo="libs" path={art.path} artifact={art} editable={false} onSaved={() => {}} />);
    expect(screen.getByText("build.number")).toBeTruthy();
    expect(screen.getByRole("link", { name: "passed" }).getAttribute("href")).toContain(
      "property=qa%3Dpassed",
    );
    expect(screen.queryByRole("button", { name: "Edit properties" })).toBeNull();
  });

  it("edits, adds and removes properties and saves them all with PUT", async () => {
    const calls: { method: string; url: string; body?: unknown }[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      calls.push({
        method: init?.method ?? "GET",
        url: String(input),
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      return Promise.resolve(
        new Response(JSON.stringify(art), { headers: { "Content-Type": "application/json" } }),
      );
    });
    const onSaved = vi.fn();
    render(<Properties repo="libs" path={art.path} artifact={art} editable onSaved={onSaved} />);
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Edit properties" }));
    await user.click(screen.getByRole("button", { name: "Remove build.number" }));
    await user.click(screen.getByRole("button", { name: "Add property" }));
    await user.type(screen.getByLabelText("Key 2"), "bad key");
    // Checked on submit: the error shows under the key and in the summary, the key gets focus, nothing is sent.
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/letters, digits/);
    expect(screen.getByLabelText("Key 2")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Key 2")).toHaveFocus();
    expect(calls).toEqual([]);
    await user.clear(screen.getByLabelText("Key 2"));
    await user.type(screen.getByLabelText("Key 2"), "env");
    await user.type(screen.getByLabelText("Value 2"), "prod");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(calls).toEqual([
      {
        method: "PUT",
        url: "/api/v1/repositories/libs/properties?path=app%2F1.0%2Fapp.jar",
        body: { properties: { qa: "passed", env: "prod" } },
      },
    ]);
  });

  it("shows the server's refusal", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ error: "permission denied: annotate on libs" }), { status: 403 }),
    );
    render(<Properties repo="libs" path={art.path} artifact={art} editable onSaved={() => {}} />);
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Edit properties" }));
    await user.click(screen.getByRole("button", { name: "Save" }));
    // In the summary at the top, and next to the Save button.
    expect(await screen.findByRole("alert")).toHaveTextContent("permission denied: annotate on libs");
    expect(screen.getAllByText("permission denied: annotate on libs")).toHaveLength(2);
  });
});
