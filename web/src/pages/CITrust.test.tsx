// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { navigate } from "../router";
import type { TrustRule, User } from "../types";
import {
  CITrust,
  claimsText,
  durationSeconds,
  durationText,
  parseClaims,
  trustDraft,
  trustErrorOf,
  trustRuleInput,
  validateTrustRule,
} from "./CITrust";

const rule: TrustRule = {
  name: "example-repo-main",
  issuer: "https://token.actions.githubusercontent.com",
  audience: "https://registry.example.org",
  claims: { repository: "example-org/example-repo", ref: "refs/heads/main" },
  serviceAccount: "ci-publisher",
  repositories: ["libs-release"],
  readOnly: true,
  tokenLifetime: "1h0m0s",
  createdAt: "2026-12-13T10:00:00Z",
  updatedAt: "2026-12-13T10:00:00Z",
};

const users = [
  { username: "alice", kind: "user" },
  { username: "ci-publisher", kind: "service" },
  { username: "nightly", kind: "service" },
] as User[];

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(status === 204 ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

type Handler = (method: string, url: string, body: unknown) => Promise<Response> | undefined;

/** Routes fetch calls to handler, recording them. */
function serve(handler: Handler) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const method = init?.method ?? "GET";
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    if (method === "GET" && url === "/api/v1/users") return json({ users });
    return handler(method, url, body) ?? json({ error: "trust rule not found" }, 404);
  });
  return calls;
}

beforeEach(() => navigate("/ci-trust", { replace: true }));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("trust rule form logic", () => {
  it("reads and shows durations", () => {
    expect(durationSeconds("1h")).toBe(3600);
    expect(durationSeconds("1h30m")).toBe(5400);
    expect(durationSeconds("90m")).toBe(5400);
    expect(durationSeconds("1h0m0s")).toBe(3600);
    expect(durationSeconds("45s")).toBe(45);
    expect(durationSeconds("")).toBeNaN();
    expect(durationSeconds("1d")).toBeNaN();
    expect(durationSeconds("soon")).toBeNaN();
    expect(durationText("1h0m0s")).toBe("1h");
    expect(durationText("30m0s")).toBe("30m");
    expect(durationText("1h30m0s")).toBe("1h30m");
    expect(durationText("12h0m0s")).toBe("12h");
    expect(durationText("1m30s")).toBe("1m30s");
  });

  it("reads claims as claim=pattern lines", () => {
    expect(claimsText(rule.claims)).toBe("repository=example-org/example-repo\nref=refs/heads/main");
    expect(parseClaims(" repository = example-org/* \n\nref=refs/tags/v=1*\n")).toEqual({
      claims: { repository: "example-org/*", ref: "refs/tags/v=1*" },
    });
    expect(parseClaims("repository").bad).toBe("repository");
    expect(parseClaims("=x").bad).toBe("=x");
    expect(parseClaims("sub=").bad).toBe("sub=");
  });

  it("round-trips a rule through the draft", () => {
    const d = trustDraft(rule);
    expect(d).toMatchObject({ tokenLifetime: "1h", repositories: "libs-release", readOnly: true });
    expect(validateTrustRule(d, rule)).toEqual({});
    const { createdAt, updatedAt, ...input } = rule;
    expect(createdAt && updatedAt).toBeTruthy();
    expect(trustRuleInput(d)).toEqual({ ...input, tokenLifetime: "1h" });
    expect(trustDraft()).toMatchObject({ name: "", claims: "", tokenLifetime: "1h", readOnly: false });
  });

  it("checks every field it can", () => {
    const d = { ...trustDraft(rule), name: "new-rule" };
    expect(validateTrustRule(d)).toEqual({});
    expect(validateTrustRule({ ...d, name: "New Rule" }).name).toMatch(/lowercase letters/);
    // An existing rule's name is not edited, so it is not checked.
    expect(validateTrustRule({ ...d, name: "" }, rule)).toEqual({});
    expect(validateTrustRule({ ...d, issuer: "http://ci.example.org" }).issuer).toMatch(/https URL/);
    expect(validateTrustRule({ ...d, issuer: "not a url" }).issuer).toMatch(/https URL/);
    expect(validateTrustRule({ ...d, audience: " " }).audience).toMatch(/audience/);
    expect(validateTrustRule({ ...d, claims: "" }).claims).toMatch(/at least one claim/);
    expect(validateTrustRule({ ...d, claims: "repository" }).claims).toBe(
      'Write each claim as claim=pattern, not "repository".',
    );
    expect(validateTrustRule({ ...d, serviceAccount: "" }).serviceAccount).toMatch(/service account/);
    for (const bad of ["30s", "13h", "1d", ""])
      expect(validateTrustRule({ ...d, tokenLifetime: bad }).tokenLifetime).toMatch(/1m to 12h/);
    for (const good of ["1m", "12h", "2h30m"])
      expect(validateTrustRule({ ...d, tokenLifetime: good }).tokenLifetime).toBeUndefined();
  });

  it("maps the server's 400 messages to their fields", () => {
    expect(trustErrorOf('invalid: issuer "http://x" must be an https URL').issuer).toBe(
      'Issuer "http://x" must be an https URL.',
    );
    expect(trustErrorOf('invalid: serviceAccount "alice" is not a service account').serviceAccount).toBe(
      'Service account "alice" is not a service account.',
    );
    expect(trustErrorOf("invalid: audience is required").audience).toBe("Audience is required.");
    expect(trustErrorOf("invalid: at least one claim pattern is required, so that x").claims).toMatch(
      /^At least one claim/,
    );
    expect(trustErrorOf('invalid: trust rule name "X" must be 1-128 characters').name).toMatch(/^Trust rule/);
    expect(trustErrorOf("invalid: tokenLifetime must be between 1m and 12h0m0s").tokenLifetime).toMatch(
      /1m to 12h/,
    );
    expect(trustErrorOf('bad request: invalid JSON body: invalid duration "x"').tokenLifetime).toMatch(
      /1m to 12h/,
    );
    expect(trustErrorOf("invalid: something else")).toEqual({ form: "Something else." });
  });
});

describe("CITrust", () => {
  it("shows the empty state, and an error with a retry", async () => {
    let fail = true;
    serve((method, url) =>
      method === "GET" && url === "/api/v1/ci-trust"
        ? fail
          ? json({ error: "internal error" }, 500)
          : json({ rules: [] })
        : undefined,
    );
    render(<CITrust />);
    expect(await screen.findByText(/internal error/)).toBeInTheDocument();
    fail = false;
    await userEvent.setup().click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByText(/No trust rules yet/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "CI trust" })).toBeInTheDocument();
  });

  it("lists rules with their claims and key scope", async () => {
    serve((method, url) =>
      method === "GET" && url === "/api/v1/ci-trust" ? json({ rules: [rule] }) : undefined,
    );
    render(<CITrust />);
    const table = await screen.findByRole("table", { name: "Trust rules" });
    const row = within(table).getByRole("row", { name: /example-repo-main/ });
    expect(row).toHaveTextContent("https://token.actions.githubusercontent.com");
    expect(row).toHaveTextContent("ref = refs/heads/main");
    expect(row).toHaveTextContent("ci-publisher");
    expect(row).toHaveTextContent("libs-release");
    expect(row).toHaveTextContent("read-only");
    expect(row).toHaveTextContent("for 1h");
  });

  it("creates a rule, checking fields first and refusing a taken name", async () => {
    const calls = serve((method, url, body) => {
      if (method === "GET" && url === "/api/v1/ci-trust") return json({ rules: [rule] });
      if (method === "GET" && url === "/api/v1/ci-trust/example-repo-main") return json(rule);
      if (method === "PUT" && url === "/api/v1/ci-trust/nightly-builds")
        return json({ ...rule, ...(body as object) });
      return undefined;
    });
    render(<CITrust />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("link", { name: "Add trust rule" }));
    const heading = await screen.findByRole("heading", { name: "Add a trust rule" });
    expect(heading).toHaveFocus();

    // Nothing filled in: the first field in error gets focus, nothing is sent.
    await user.click(screen.getByRole("button", { name: "Create trust rule" }));
    const name = screen.getByLabelText("Name");
    expect(name).toHaveAttribute("aria-invalid", "true");
    expect(name).toHaveFocus();
    expect(screen.getByLabelText("Claim patterns")).toHaveAccessibleDescription(/at least one claim pattern/);
    expect(calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    await user.type(name, "example-repo-main");
    await user.type(screen.getByLabelText("Issuer"), "https://token.actions.githubusercontent.com");
    await user.type(screen.getByLabelText("Audience"), "https://registry.example.org");
    await user.type(
      screen.getByLabelText("Claim patterns"),
      "repository=example-org/nightly{Enter}ref=refs/heads/*",
    );
    // Only service accounts are offered.
    const account = screen.getByLabelText("Service account");
    expect(within(account).queryByRole("option", { name: "alice" })).toBeNull();
    await user.selectOptions(account, "nightly");
    await user.clear(screen.getByLabelText("Key lifetime"));
    await user.type(screen.getByLabelText("Key lifetime"), "30m");
    await user.type(screen.getByLabelText("Limit the key to repositories"), "libs-snapshot, libs-nightly");
    await user.click(screen.getByRole("button", { name: "Create trust rule" }));
    await waitFor(() =>
      expect(name).toHaveAccessibleDescription(/There is a trust rule example-repo-main already/),
    );
    expect(calls.filter((c) => c.method === "PUT")).toHaveLength(0);

    await user.clear(name);
    await user.type(name, "nightly-builds");
    await user.click(screen.getByRole("button", { name: "Create trust rule" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "PUT")).toHaveLength(1));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      name: "nightly-builds",
      issuer: "https://token.actions.githubusercontent.com",
      audience: "https://registry.example.org",
      claims: { repository: "example-org/nightly", ref: "refs/heads/*" },
      serviceAccount: "nightly",
      repositories: ["libs-snapshot", "libs-nightly"],
      readOnly: false,
      tokenLifetime: "30m",
    });
    expect(await screen.findByText("Created the trust rule nightly-builds.")).toBeInTheDocument();
    expect(window.location.search).toBe("");
  });

  it("edits a rule and shows the server's field errors", async () => {
    let first = true;
    const calls = serve((method, url, body) => {
      if (method === "GET" && url === "/api/v1/ci-trust") return json({ rules: [rule] });
      if (method === "PUT" && url === "/api/v1/ci-trust/example-repo-main") {
        if (first) {
          first = false;
          return json({ error: 'invalid: serviceAccount "nightly" is not a service account' }, 400);
        }
        return json({ ...rule, ...(body as object) });
      }
      return undefined;
    });
    act(() => navigate("/ci-trust?edit=example-repo-main", { replace: true }));
    render(<CITrust />);
    const user = userEvent.setup();
    expect(
      await screen.findByRole("heading", { name: "Edit trust rule example-repo-main" }),
    ).toBeInTheDocument();
    // The name cannot change.
    expect(screen.queryByLabelText("Name")).toBeNull();
    expect(screen.getByLabelText("Claim patterns")).toHaveValue(
      "repository=example-org/example-repo\nref=refs/heads/main",
    );
    expect(screen.getByLabelText("Key lifetime")).toHaveValue("1h");
    expect(screen.getByLabelText("Read-only key")).toBeChecked();

    await user.selectOptions(screen.getByLabelText("Service account"), "nightly");
    await user.click(screen.getByRole("button", { name: "Save trust rule" }));
    const account = screen.getByLabelText("Service account");
    await waitFor(() => expect(account).toHaveAccessibleDescription(/is not a service account/));
    expect(account).toHaveFocus();

    await user.click(screen.getByLabelText("Read-only key"));
    await user.click(screen.getByRole("button", { name: "Save trust rule" }));
    expect(await screen.findByText("Saved the trust rule example-repo-main.")).toBeInTheDocument();
    const puts = calls.filter((c) => c.method === "PUT");
    expect(puts).toHaveLength(2);
    expect(puts[1]?.body).toMatchObject({
      name: "example-repo-main",
      readOnly: false,
      serviceAccount: "nightly",
    });
  });

  it("says when the rule in the address does not exist", async () => {
    serve((method, url) =>
      method === "GET" && url === "/api/v1/ci-trust" ? json({ rules: [] }) : undefined,
    );
    act(() => navigate("/ci-trust?edit=ghost", { replace: true }));
    render(<CITrust />);
    expect(await screen.findByText("There is no trust rule ghost.")).toBeInTheDocument();
  });

  it("deletes after a confirmation", async () => {
    let rules = [rule];
    const calls = serve((method, url) => {
      if (method === "GET" && url === "/api/v1/ci-trust") return json({ rules });
      if (method === "DELETE" && url === "/api/v1/ci-trust/example-repo-main") {
        rules = [];
        return json(null, 204);
      }
      return undefined;
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    render(<CITrust />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Delete example-repo-main" }));
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(0);
    await user.click(screen.getByRole("button", { name: "Delete example-repo-main" }));
    expect(confirm).toHaveBeenCalledTimes(2);
    const done = await screen.findByText("Deleted the trust rule example-repo-main.");
    expect(done.closest(".result-box")).toHaveFocus();
    expect(await screen.findByText(/No trust rules yet/)).toBeInTheDocument();
  });
});
