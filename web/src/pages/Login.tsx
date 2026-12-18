// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api } from "../api";
import { TextField } from "../components";
import { Form, Submit } from "../form";
import { useAsync, useTitle } from "../hooks";
import type { Provider } from "../types";

export function Login({ onSignedIn }: { onSignedIn: () => void }) {
  useTitle("Sign in");
  const providers = useAsync(
    () => api.get<{ local: boolean; ldap?: boolean; providers: Provider[] }>("/auth/providers"),
    [],
  );
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const login = async () => {
    await api.post("/auth/login", { username, password });
    onSignedIn();
  };
  const local = providers.data?.local ?? true;
  const sso = providers.data?.providers ?? [];
  return (
    <main className="centered" id="main">
      <h1>Sign in to Stashyard</h1>
      {local && (
        <Form onSubmit={login} aria-label="Sign in">
          {providers.data?.ldap && (
            <p className="muted">Use your directory (LDAP) account or a local account.</p>
          )}
          <TextField
            label="Username"
            autoComplete="username"
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <TextField
            label="Password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <div className="actions">
            <Submit busyLabel="Signing in…">Sign in</Submit>
          </div>
        </Form>
      )}
      {sso.length > 0 && (
        <>
          <h2>{local ? "Or sign in with" : "Sign in with"}</h2>
          <ul className="actions plain">
            {sso.map((p) => (
              <li key={p.name}>
                <a
                  className="button"
                  href={
                    p.loginURL +
                    "?returnTo=" +
                    encodeURIComponent(window.location.pathname + window.location.search)
                  }
                >
                  {p.displayName || p.name}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}
    </main>
  );
}
