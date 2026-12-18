// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api } from "../api";
import { useSession } from "../auth";
import { Await, Stat, TextField } from "../components";
import { Form, Submit } from "../form";
import { useAsync, useTitle } from "../hooks";
import { Link, navigate } from "../router";
import type { Repository, SystemInfo } from "../types";

export function Home() {
  useTitle("");
  const { me } = useSession();
  const repos = useAsync(() => api.get<{ repositories: Repository[] }>("/repositories"), []);
  const info = useAsync(() => api.get<SystemInfo>("/system/info"), []);
  const [q, setQ] = useState("");
  const search = () => {
    navigate("/search?q=" + encodeURIComponent(q));
  };
  return (
    <>
      <h1>Welcome, {me.displayName || me.username}</h1>
      <Form role="search" className="toolbar" onSubmit={search} summary={false}>
        <TextField
          label="Search artifacts"
          type="search"
          value={q}
          minLength={2}
          required
          requiredMessage="Enter at least 2 characters to search for."
          onChange={(e) => setQ(e.target.value)}
          placeholder="name, path or package URL"
        />
        <Submit>Search</Submit>
      </Form>
      <Await state={repos}>
        {(d) => {
          const by = (k: string) => d.repositories.filter((r) => r.kind === k).length;
          return (
            <dl className="stats">
              <Stat label="Repositories" value={d.repositories.length} />
              <Stat label="Local" value={by("local")} />
              <Stat label="Remote" value={by("remote")} />
              <Stat label="Virtual" value={by("virtual")} />
            </dl>
          );
        }}
      </Await>
      <p>
        <Link to="/repositories">Browse repositories</Link>
        {me.admin && (
          <>
            {" · "}
            <Link to="/repositories/new">Create a repository</Link>
          </>
        )}
        {" · "}
        <Link to="/tokens">Manage your API keys</Link>
      </p>
      {info.data && (
        <p className="muted">
          Stashyard {info.data.version} on node {info.data.node}
        </p>
      )}
    </>
  );
}
