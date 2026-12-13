// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api } from "../api";
import { useSession } from "../auth";
import { Badge, FormatChip, KindChip } from "../chips";
import { Page, SelectField, TextField } from "../components";
import { DataTable } from "../DataTable";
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
      <DataTable
        caption="Repositories"
        rows={repos.data?.repositories.filter(
          (r) => r.name.includes(filter.trim().toLowerCase()) && (!kind || r.kind === kind),
        )}
        error={repos.error}
        onRetry={repos.reload}
        rowKey={(r) => r.name}
        noun={["repository", "repositories"]}
        empty={
          repos.data?.repositories.length === 0
            ? `No repositories yet${me.admin ? ": create the first one." : "."}`
            : "No repository matches the filter."
        }
        initialSort={{ key: "name" }}
        columns={[
          {
            key: "name",
            header: "Name",
            sort: (r) => r.name,
            cell: (r) => (
              <>
                <Link to={`/repositories/${r.name}`}>{r.name}</Link>
                {r.description && <div className="muted">{r.description}</div>}
              </>
            ),
          },
          {
            key: "format",
            header: "Format",
            sort: (r) => r.format,
            cell: (r) => <FormatChip format={r.format} />,
          },
          {
            key: "kind",
            header: "Kind",
            sort: (r) => r.kind,
            cell: (r) => (
              <>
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
              </>
            ),
          },
        ]}
      />
    </Page>
  );
}
