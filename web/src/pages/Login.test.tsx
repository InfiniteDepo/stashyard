// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Login } from "./Login";

afterEach(() => vi.restoreAllMocks());

describe("Login", () => {
  it("signs in with the CSRF header and shows errors", async () => {
    let attempts = 0;
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      if (String(input).endsWith("/auth/providers")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              local: true,
              providers: [
                {
                  name: "corp",
                  type: "oidc",
                  displayName: "Example SSO",
                  loginURL: "/api/v1/auth/oidc/corp/login",
                },
              ],
            }),
          ),
        );
      }
      attempts++;
      expect(new Headers(init?.headers).get("X-Stashyard-Request")).toBe("1");
      return Promise.resolve(
        attempts === 1
          ? new Response(JSON.stringify({ error: "invalid username or password" }), { status: 401 })
          : new Response(null, { status: 204 }),
      );
    });
    const signedIn = vi.fn();
    const user = userEvent.setup();
    render(<Login onSignedIn={signedIn} />);
    expect(await screen.findByRole("link", { name: "Example SSO" })).toHaveAttribute(
      "href",
      expect.stringContaining("/api/v1/auth/oidc/corp/login?returnTo="),
    );
    await user.type(screen.getByLabelText("Username"), "alice");
    await user.type(screen.getByLabelText("Password"), "wrong");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid username or password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(signedIn).toHaveBeenCalled());
    expect(fetch).toHaveBeenCalledTimes(3);
  });
});
