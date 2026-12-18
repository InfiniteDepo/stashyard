// SPDX-License-Identifier: Apache-2.0
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import { TextField } from "./components";
import { Form, FormError, Submit, problemOf, validators } from "./form";
import { RepositoryForm } from "./pages/RepositoryForm";

afterEach(() => {
  vi.restoreAllMocks();
  document.body.innerHTML = "";
});

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

/** An input with a label, as in a Field, for problemOf. */
function control(attrs: Record<string, string>, value = ""): HTMLInputElement {
  document.body.innerHTML = `<label for="c">Upstream URL</label><input id="c">`;
  const el = document.getElementById("c") as HTMLInputElement;
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.value = value;
  return el;
}

describe("problemOf", () => {
  it("names the field in each problem, or uses the form's own message", () => {
    expect(problemOf(control({ required: "" }))).toBe("Upstream URL is required.");
    expect(
      problemOf(control({ required: "", "data-required-message": "Upstream URL is required for a remote." })),
    ).toBe("Upstream URL is required for a remote.");
    expect(problemOf(control({ type: "url" }, "registry"))).toMatch(/^Upstream URL must be a full URL/);
    expect(problemOf(control({ type: "url" }, "https://registry.example.org"))).toBeUndefined();
    expect(problemOf(control({ "data-validate": "http-url" }, "ftp://x.example"))).toMatch(
      /http:\/\/ or https/,
    );
    expect(problemOf(control({ pattern: "[a-z]+" }, "A"))).toBe("Upstream URL is not in the expected form.");
    expect(problemOf(control({ pattern: "[a-z]+", "data-invalid-message": "Lower case." }, "A"))).toBe(
      "Lower case.",
    );
    expect(problemOf(control({ type: "number", min: "0", max: "9" }, "12"))).toBe(
      "Upstream URL must be from 0 to 9.",
    );
    expect(problemOf(control({ minlength: "12" }, "short"))).toBe(
      "Upstream URL must be at least 12 characters.",
    );
    // Empty optional fields and disabled ones are not checked.
    expect(problemOf(control({ "data-validate": "duration" }))).toBeUndefined();
    expect(problemOf(control({ required: "", disabled: "" }))).toBeUndefined();
  });

  it("checks durations, ages and sizes as the server parses them", () => {
    const ok = (kind: string, v: string) => validators[kind]?.(v, "X") === undefined;
    expect(["10m", "1h30m", "1.5h", "30s"].every((v) => ok("duration", v))).toBe(true);
    expect(["10", "1d", "ten minutes"].some((v) => ok("duration", v))).toBe(false);
    expect(["30d", "12h", "90d"].every((v) => ok("age", v))).toBe(true);
    expect(["1.5d", "d", "1w"].some((v) => ok("age", v))).toBe(false);
    expect(["500MB", "10GiB", "1024"].every((v) => ok("size", v))).toBe(true);
    expect(["10 gigs", "-1"].some((v) => ok("size", v))).toBe(false);
  });
});

function Sample({ onSubmit }: { onSubmit: () => unknown }) {
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  return (
    <Form
      onSubmit={onSubmit}
      aria-label="Sample"
      validate={() => ({ name: name === "taken" ? "That name is taken." : undefined })}
    >
      <TextField label="Name" name="name" value={name} onChange={(e) => setName(e.target.value)} />
      <TextField
        label="Upstream URL"
        name="remote.url"
        type="url"
        required
        requiredMessage="Upstream URL is required for a remote repository."
        value={url}
        onChange={(e) => setUrl(e.target.value)}
      />
      <Submit busyLabel="Saving…">Create</Submit>
    </Form>
  );
}

describe("Form", () => {
  it("shows each problem inline and in a summary, focuses the first, and sends nothing", async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();
    render(<Sample onSubmit={onSubmit} />);
    await user.type(screen.getByLabelText("Name"), "taken");
    await user.click(screen.getByRole("button", { name: "Create" }));

    expect(onSubmit).not.toHaveBeenCalled();
    const summary = screen.getByRole("alert");
    expect(summary).toHaveTextContent("There are 2 problems");
    // Each summary entry links to its field.
    expect(screen.getByRole("link", { name: "That name is taken." })).toBeInTheDocument();
    const url = screen.getByLabelText("Upstream URL");
    expect(url).toHaveAttribute("aria-invalid", "true");
    const described = (url.getAttribute("aria-describedby") ?? "").split(" ");
    expect(described.map((id) => document.getElementById(id)?.textContent)).toContain(
      "Upstream URL is required for a remote repository.",
    );
    // The first field in error, in the form's order, has focus.
    expect(screen.getByLabelText("Name")).toHaveFocus();

    // Each error clears as its field is fixed.
    await user.clear(screen.getByLabelText("Name"));
    await user.type(screen.getByLabelText("Name"), "libs");
    await waitFor(() => expect(screen.getByLabelText("Name")).not.toHaveAttribute("aria-invalid"));
    expect(screen.getByRole("alert")).toHaveTextContent("There is a problem");
    await user.type(url, "https://registry.example.org");
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());

    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
  });

  it("disables the button with a busy label while the request runs", async () => {
    let finish = () => {};
    const user = userEvent.setup();
    render(<Sample onSubmit={() => new Promise<void>((r) => (finish = r))} />);
    await user.type(screen.getByLabelText("Upstream URL"), "https://registry.example.org");
    await user.click(screen.getByRole("button", { name: "Create" }));
    const button = screen.getByRole("button", { name: "Saving…" });
    expect(button).toBeDisabled();
    await act(async () => finish());
    expect(screen.getByRole("button", { name: "Create" })).toBeEnabled();
  });

  it("puts a server error on the field it names, and others next to the submit button", async () => {
    const user = userEvent.setup();
    const fetch = vi
      .spyOn(globalThis, "fetch")
      .mockImplementationOnce(() =>
        json(
          {
            error: "invalid repository: remote.url must be an absolute http or https URL",
            field: "remote.url",
          },
          400,
        ),
      )
      .mockImplementationOnce(() => json({ error: "permission denied" }, 403))
      .mockImplementationOnce(() => Promise.reject(new TypeError("Failed to fetch")));
    render(<Sample onSubmit={() => api.post("/repositories", {})} />);
    const url = screen.getByLabelText("Upstream URL");
    await user.type(url, "https://registry.example.org");
    await user.click(screen.getByRole("button", { name: "Create" }));
    await waitFor(() => expect(url).toHaveAttribute("aria-invalid", "true"));
    expect(url).toHaveFocus();
    expect(screen.getByRole("alert")).toHaveTextContent("remote.url must be an absolute http or https URL");

    // A general error: in the summary and next to the button, which it describes.
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findAllByText("permission denied")).toHaveLength(2);
    const button = screen.getByRole("button", { name: "Create" });
    expect(document.getElementById(button.getAttribute("aria-describedby") ?? "")).toHaveTextContent(
      "permission denied",
    );

    // Never silent: a request that does not reach the server shows too.
    await user.click(button);
    expect(await screen.findAllByText(/Failed to fetch/)).toHaveLength(2);
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("shows a FormError from onSubmit on its field", async () => {
    const user = userEvent.setup();
    render(
      <Sample
        onSubmit={() => {
          throw new FormError({ name: "There is a repository libs already." });
        }}
      />,
    );
    await user.type(screen.getByLabelText("Upstream URL"), "https://registry.example.org");
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(
      await screen.findByRole("link", { name: "There is a repository libs already." }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveFocus();
  });
});

describe("Create repository form", () => {
  it("a remote without an upstream URL shows why, focuses the field and sends nothing", async () => {
    const posts: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      if (init?.method === "POST") posts.push(String(input));
      if (String(input).endsWith("/system/info")) return json({ formats: ["generic", "pypi"] });
      return json({ repositories: [] });
    });
    const user = userEvent.setup();
    render(<RepositoryForm />);
    await user.type(screen.getByLabelText("Name"), "pypi-remote");
    await user.selectOptions(await screen.findByLabelText("Format"), "pypi");
    await user.selectOptions(screen.getByLabelText("Kind"), "remote");
    await user.click(screen.getByRole("button", { name: "Create repository" }));

    const url = screen.getByLabelText("Upstream URL");
    expect(url).toHaveFocus();
    expect(url).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("alert")).toHaveTextContent("Upstream URL is required for a remote repository.");
    expect(screen.getAllByText("Upstream URL is required for a remote repository.")).toHaveLength(2);
    expect(posts).toEqual([]);
  });
});

/** Every .tsx under src except the tests and form.tsx itself. */
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return name.endsWith(".tsx") && !name.endsWith(".test.tsx") && name !== "form.tsx" ? [path] : [];
  });
}

describe("every form", () => {
  it("is a Form with Submit buttons (form.tsx), so it validates and reports errors the same way", () => {
    const src = join(__dirname);
    const offenders = sources(src).flatMap((path) => {
      const text = readFileSync(path, "utf8");
      const found: string[] = [];
      if (/<form[\s>]/.test(text)) found.push(`${relative(src, path)}: <form> (use <Form>)`);
      if (/type=["']submit["']/.test(text))
        found.push(`${relative(src, path)}: a submit button (use <Submit>)`);
      if (/noValidate/.test(text)) found.push(`${relative(src, path)}: noValidate (Form sets it)`);
      return found;
    });
    expect(offenders).toEqual([]);
    // The check reads the real tree: a moved src would pass it silently.
    expect(sources(src).length).toBeGreaterThan(20);
  });
});
