// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { api, listLimit, qs } from "../api";
import { Page, TextField } from "../components";
import { DataTable } from "../DataTable";
import { bytes, relative } from "../format";
import { useAsync, useTitle } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { SearchHit } from "../types";

export function Search() {
  useTitle("Search");
  const { query } = useLocation();
  const q = query.get("q") ?? "";
  const repo = query.get("repository") ?? "";
  const [text, setText] = useState(q);
  const results = useAsync(
    () =>
      q.trim().length < 2
        ? Promise.resolve({ results: [] as SearchHit[] })
        : api.get<{ results: SearchHit[] }>("/search" + qs({ q, repository: repo, limit: listLimit })),
    [q, repo],
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    navigate("/search" + qs({ q: text, repository: repo }));
  };
  return (
    <Page title="Search">
      <form role="search" className="toolbar" onSubmit={submit}>
        <TextField
          label="Path or package URL contains"
          type="search"
          value={text}
          minLength={2}
          required
          onChange={(e) => setText(e.target.value)}
        />
        <button type="submit" className="primary">
          Search
        </button>
      </form>
      {repo && <p>Only in repository {repo}.</p>}
      {q.trim().length >= 2 && (
        <DataTable
          caption={`Search results for ${q}`}
          rows={results.data?.results}
          error={results.error}
          onRetry={results.reload}
          rowKey={(r) => r.repository + "/" + r.path}
          noun={["result", "results"]}
          empty={`Nothing found for “${q}”.`}
          truncated={
            results.data?.results.length === listLimit
              ? `showing the first ${listLimit}; narrow the search`
              : undefined
          }
          columns={[
            {
              key: "repository",
              header: "Repository",
              sort: (r) => r.repository,
              cell: (r) => <Link to={`/repositories/${r.repository}`}>{r.repository}</Link>,
            },
            {
              key: "path",
              header: "Path",
              wrap: true,
              sort: (r) => r.path,
              cell: (r) => (
                <>
                  <Link to={`/repositories/${r.repository}/artifact?path=${encodeURIComponent(r.path)}`}>
                    {r.path}
                  </Link>
                  {r.purl && <div className="muted mono">{r.purl}</div>}
                </>
              ),
            },
            {
              key: "size",
              header: "Size",
              num: true,
              optional: true,
              sort: (r) => r.size,
              cell: (r) => bytes(r.size),
            },
            {
              key: "updated",
              header: "Updated",
              optional: true,
              date: true,
              sort: (r) => r.updatedAt,
              cell: (r) => relative(r.updatedAt),
            },
          ]}
        />
      )}
    </Page>
  );
}
