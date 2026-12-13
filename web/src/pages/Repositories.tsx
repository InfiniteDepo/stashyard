// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api } from "../api";
import { useSession } from "../auth";
import { Badge, FormatChip, KindChip } from "../chips";
import { Await, Empty, Page, SelectField, Table, TextField } from "../components";
import { useAsync, useTitle } from "../hooks";
import { Link } from "../router";
import type { Repository } from "../types";

export function Repositories() {
  useTitle("Repositories");
  const { me } = useSession();
  const repos = useAsync(() => api.get<{ repositories: Repository[] }>("/repositories"), []);
  const [filter, setFilter] = useState("");
  const [kind, setKind] = useState("");
  return (
    <Page
      title="Repositories"
      actions={
        me.admin && (
          <Link className="button primary" to="/repositories/new">
            Create repository
          </Link>
        )
      }
    >
      <div className="toolbar">
        <TextField
          label="Filter by name"
          type="search"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <SelectField
          label="Kind"
          value={kind}
          onChange={(e) => setKind(e.target.value)}
          options={[["", "All kinds"], "local", "remote", "virtual"]}
        />
      </div>
      <Await state={repos}>
        {(d) => {
          const shown = d.repositories.filter(
            (r) => r.name.includes(filter.trim().toLowerCase()) && (!kind || r.kind === kind),
          );
          if (d.repositories.length === 0)
            return <Empty>No repositories yet{me.admin ? ": create the first one." : "."}</Empty>;
          if (shown.length === 0) return <Empty>No repository matches the filter.</Empty>;
          return (
            <Table caption="Repositories">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Format</th>
                  <th>Kind</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.name}>
                    <td>
                      <Link to={`/repositories/${r.name}`}>{r.name}</Link>
                    </td>
                    <td>
                      <FormatChip format={r.format} />
                    </td>
                    <td>
                      <KindChip kind={r.kind} />
                      {r.anonymousRead && (
                        <>
                          {" "}
                          <Badge
                            tone="warning"
                            icon="eye"
                            title="Anyone can read this repository without signing in"
                          >
                            public
                          </Badge>
                        </>
                      )}
                    </td>
                    <td>{r.description}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          );
        }}
      </Await>
    </Page>
  );
}
