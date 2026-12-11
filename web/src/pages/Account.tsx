// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { api } from "../api";
import { useSession } from "../auth";
import { Notice, Page, TextField } from "../components";
import { useAction, useTitle } from "../hooks";
import { Link } from "../router";

export function Account() {
  useTitle("Your account");
  const { me } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [done, setDone] = useState(false);
  const change = useAction(async () => {
    if (next !== again) throw new Error("The new passwords do not match.");
    await api.post("/auth/password", { current, new: next });
    setCurrent("");
    setNext("");
    setAgain("");
    setDone(true);
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setDone(false);
    void change.run();
  };
  return (
    <Page title="Your account">
      <dl className="props">
        <dt>Username</dt>
        <dd>{me.username}</dd>
        <dt>Name</dt>
        <dd>{me.displayName || "–"}</dd>
        <dt>Email</dt>
        <dd>{me.email || "–"}</dd>
        <dt>Signs in with</dt>
        <dd>{me.source || me.method}</dd>
        <dt>Groups</dt>
        <dd>{me.groups.join(", ") || "none"}</dd>
        <dt>Administrator</dt>
        <dd>{me.admin ? "yes" : "no"}</dd>
      </dl>
      <p>
        <Link to="/tokens">Manage your API keys</Link>
      </p>
      {me.source === "local" && (
        <>
          <h2>Change password</h2>
          <Notice kind="error">{change.error}</Notice>
          {done && <Notice kind="success">Password changed.</Notice>}
          <form onSubmit={submit}>
            <TextField
              label="Current password"
              type="password"
              autoComplete="current-password"
              required
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
            />
            <TextField
              label="New password"
              type="password"
              autoComplete="new-password"
              required
              value={next}
              onChange={(e) => setNext(e.target.value)}
            />
            <TextField
              label="New password again"
              type="password"
              autoComplete="new-password"
              required
              value={again}
              onChange={(e) => setAgain(e.target.value)}
            />
            <div className="actions">
              <button type="submit" className="primary" disabled={change.busy}>
                Change password
              </button>
            </div>
          </form>
        </>
      )}
    </Page>
  );
}
