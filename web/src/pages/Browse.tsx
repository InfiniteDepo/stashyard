// SPDX-License-Identifier: Apache-2.0

import { apiPath, api, qs } from "../api";
import { Notice } from "../components";
import { DataTable } from "../DataTable";
import { bytes, plural, relative } from "../format";
import { useAsync } from "../hooks";
import { Link, useLocation } from "../router";
import type { Repository, TreeEntry } from "../types";

/** The folder breadcrumbs of a path such as "a/b/": root, a, b. */
export function crumbs(path: string): { name: string; path: string }[] {
  const parts = path.split("/").filter(Boolean);
  return parts.map((name, i) => ({ name, path: parts.slice(0, i + 1).join("/") + "/" }));
}

export function Browse({ rp }: { rp: Repository }) {
  const { query } = useLocation();
  const path = query.get("path") ?? "";
  const tree = useAsync(
    () =>
      api.get<{ entries: TreeEntry[]; truncated?: boolean }>(
        apiPath`/repositories/${rp.name}/tree` + qs({ path }),
      ),
    [rp.name, path],
  );
  const base = `/repositories/${rp.name}`;
  if (rp.kind === "virtual") {
    return (
      <>
        <p>
          A virtual repository serves its members in order. Browse a member to see its content, or search all
          of them.
        </p>
        <ol>
          {(rp.virtual?.members ?? []).map((m) => (
            <li key={m}>
              <Link to={`/repositories/${m}`}>{m}</Link>
            </li>
          ))}
        </ol>
      </>
    );
  }
  return (
    <>
      <nav aria-label="Folder" className="breadcrumbs">
        <ol>
          <li>
            <Link to={base} aria-current={path === "" ? "page" : undefined}>
              {rp.name}
            </Link>
          </li>
          {crumbs(path).map((c) => (
            <li key={c.path}>
              <Link
                to={`${base}?path=${encodeURIComponent(c.path)}`}
                aria-current={c.path === path ? "page" : undefined}
              >
                {c.name}
              </Link>
            </li>
          ))}
        </ol>
      </nav>
      <p>
        <Link to={`/search?repository=${encodeURIComponent(rp.name)}`}>Search this repository</Link>
      </p>
      {tree.data?.truncated && <Notice>Only the first entries are shown. Use search to find others.</Notice>}
      <DataTable
        caption={`Contents of ${path || rp.name}`}
        rows={tree.data?.entries}
        error={tree.error}
        onRetry={tree.reload}
        rowKey={(e) => (e.folder ? "d:" : "f:") + e.name}
        noun={["entry", "entries"]}
        group={(e) => (e.folder ? 0 : 1)}
        empty={path ? "This folder is empty." : "This repository has no artifacts yet."}
        columns={[
          {
            key: "name",
            header: "Name",
            wrap: true,
            sort: (e) => e.name,
            cell: (e) =>
              e.folder ? (
                <>
                  <Link to={`${base}?path=${encodeURIComponent(path + e.name + "/")}`}>{e.name}/</Link>{" "}
                  <span className="muted">({plural(e.artifacts, "artifact")})</span>
                </>
              ) : (
                <Link to={`${base}/artifact?path=${encodeURIComponent(path + e.name)}`}>{e.name}</Link>
              ),
          },
          {
            key: "size",
            header: "Size",
            num: true,
            optional: true,
            sort: (e) => e.size,
            cell: (e) => bytes(e.size),
          },
          {
            key: "updated",
            header: "Updated",
            optional: true,
            date: true,
            sort: (e) => e.updatedAt,
            cell: (e) => relative(e.updatedAt),
          },
        ]}
      />
    </>
  );
}
