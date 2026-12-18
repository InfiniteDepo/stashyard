// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api, listLimit, qs } from "../api";
import { Page, TextField } from "../components";
import { DataTable } from "../DataTable";
import { bytes, relative } from "../format";
import { Form, Submit } from "../form";
import { useAsync, useTitle } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { SearchHit } from "../types";

export function Search() {
  useTitle("Search");
  const { query } = useLocation();
  const q = query.get("q") ?? "";
  const repo = query.get("repository") ?? "";
  const property = query.get("property") ?? "";
  const [text, setText] = useState(q);
  const [prop, setProp] = useState(property);
  // A search needs text of at least 2 characters, or a property filter alone.
  const ready = q.trim().length >= 2 || (q.trim() === "" && property !== "");
  const results = useAsync(
    () =>
      !ready
        ? Promise.resolve({ results: [] as SearchHit[] })
        : api.get<{ results: SearchHit[] }>(
            "/search" +
              qs({
                q: q.trim() || undefined,
                property: property || undefined,
                repository: repo,
                limit: listLimit,
              }),
          ),
    [q, property, repo],
  );
  const submit = () => {
    navigate("/search" + qs({ q: text, property: prop || undefined, repository: repo }));
  };
  const what = [q && `“${q}”`, property && `property ${property}`].filter(Boolean).join(" and ");
  return (
    <Page title="Search">
      <Form role="search" className="toolbar" onSubmit={submit} summary={false}>
        <TextField
          label="Path or package URL contains"
          type="search"
          value={text}
          minLength={2}
          required={prop === ""}
          requiredMessage="Enter at least 2 characters to search for, or a property."
          onChange={(e) => setText(e.target.value)}
        />
        <TextField
          label="Property"
          placeholder="key=value or key"
          value={prop}
          onChange={(e) => setProp(e.target.value)}
        />
        <Submit>Search</Submit>
      </Form>
      {repo && <p>Only in repository {repo}.</p>}
      {ready && (
        <DataTable
          caption={`Search results for ${what}`}
          rows={results.data?.results}
          error={results.error}
          onRetry={results.reload}
          rowKey={(r) => r.repository + "/" + r.path}
          noun={["result", "results"]}
          empty={`Nothing found for ${what}.`}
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
