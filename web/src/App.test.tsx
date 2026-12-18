// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

function json(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
  );
}

const me = {
  username: "dana",
  displayName: "",
  admin: false,
  groups: [],
  source: "local",
  method: "password",
};

/** A server where dana is signed in once signedIn is true. */
function serve(state: { signedIn: boolean }) {
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = String(input);
    if (url.endsWith("/auth/me")) return state.signedIn ? json(me) : json({ error: "unauthenticated" }, 401);
    if (url.endsWith("/auth/providers")) return json({ local: true, providers: [] });
    if (url.endsWith("/auth/login") && init?.method === "POST") {
      state.signedIn = true;
      return json({});
    }
    if (url.includes("/repositories")) return json({ repositories: [] });
    return json({});
  });
}

afterEach(() => {
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/ui/");
});

describe("/ui/login", () => {
  it("signs in, then goes on to next", async () => {
    window.history.replaceState(null, "", "/ui/login?next=%2Frepositories");
    serve({ signedIn: false });
    const user = userEvent.setup();
    render(<App />);
    await user.type(await screen.findByLabelText("Username"), "dana");
    await user.type(screen.getByLabelText("Password"), "correct-horse-battery");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(window.location.pathname).toBe("/ui/repositories"));
    expect(window.location.search).toBe("");
    expect(await screen.findByRole("heading", { level: 1, name: "Repositories" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Not found" })).toBeNull();
  });

  it("sends a person already signed in home, never to another site", async () => {
    window.history.replaceState(null, "", "/ui/login?next=%2F%2Fevil.example%2F");
    serve({ signedIn: true });
    render(<App />);
    await waitFor(() => expect(window.location.pathname).toBe("/ui/"));
    expect(window.location.host).not.toBe("evil.example");
    // The home page has loaded: the test does not end with its first requests in flight.
    expect(await screen.findByRole("heading", { level: 1, name: "Welcome, dana" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Not found" })).toBeNull();
  });
});
