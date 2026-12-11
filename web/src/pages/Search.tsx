// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { api, qs } from "../api";
import { Await, Empty, Page, Table, TextField } from "../components";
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
        : api.get<{ results: SearchHit[] }>("/search" + qs({ q, repository: repo, limit: 200 })),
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
        <Await state={results}>
          {(d) =>
            d.results.length === 0 ? (
              <Empty>Nothing found for “{q}”.</Empty>
            ) : (
              <Table caption={`Search results for ${q}`}>
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th>Path</th>
                    <th className="num">Size</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {d.results.map((r) => (
                    <tr key={r.repository + "/" + r.path}>
                      <td>
                        <Link to={`/repositories/${r.repository}`}>{r.repository}</Link>
                      </td>
                      <td className="path">
                        <Link
                          to={`/repositories/${r.repository}/artifact?path=${encodeURIComponent(r.path)}`}
                        >
                          {r.path}
                        </Link>
                        {r.purl && <div className="muted">{r.purl}</div>}
                      </td>
                      <td className="num">{bytes(r.size)}</td>
                      <td>{relative(r.updatedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </Await>
      )}
    </Page>
  );
}
