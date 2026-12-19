// SPDX-License-Identifier: Apache-2.0

import { apiPath, api, qs } from "../api";
import { Notice } from "../components";
import { DataTable } from "../DataTable";
import { bytes, plural, relative } from "../format";
import { useAsync, type Async } from "../hooks";
import { Link, useLocation } from "../router";
import type { Repository, TreeEntry } from "../types";

/** The folder breadcrumbs of a path such as "a/b/": root, a, b. */
export function crumbs(path: string): { name: string; path: string }[] {
  const parts = path.split("/").filter(Boolean);
  return parts.map((name, i) => ({ name, path: parts.slice(0, i + 1).join("/") + "/" }));
}

export interface TreeList {
  /** The repository the listing is of. */
  name: string;
  /** The folder it is of: ?path= as asked for (the answer's own path is normalized, "a" becoming "a/"). */
  path: string;
  entries: TreeEntry[];
  truncated?: boolean;
}

/** A listing that failed, with the repository and folder it was of, like a TreeList. */
export class TreeError extends Error {
  constructor(
    cause: unknown,
    readonly repository: string,
    readonly path: string,
  ) {
    super(cause instanceof Error ? cause.message : String(cause), { cause });
  }
}

/** The folder listing at ?path=, while browse is true. RepositoryPage asks for it alongside the repository rather
 * than after it: on a large folder the two requests one after the other were a visible part of the page's time. Its
 * rows render as a transition, so the page around them paints first and the thousand rows do not hold the main
 * thread in one long task. */
export function useTree(name: string, browse: boolean): Async<TreeList | undefined> {
  const { query } = useLocation();
  const path = query.get("path") ?? "";
  return useAsync(
    () =>
      browse
        ? api.get<Omit<TreeList, "name" | "path">>(apiPath`/repositories/${name}/tree` + qs({ path })).then(
            (list) => ({ ...list, name, path }),
            (e: unknown) => Promise.reject(new TreeError(e, name, path)),
          )
        : Promise.resolve(undefined),
    [name, path, browse],
    { transition: true },
  );
}

export function Browse({ rp, tree: all }: { rp: Repository; tree: Async<TreeList | undefined> }) {
  const { query } = useLocation();
  const path = query.get("path") ?? "";
  // Another repository's or folder's listing (or its error), while this one's loads, is not shown: its rows would
  // be under the wrong heading, with links built from this folder's path.
  const ours = (repository: string, folder: string) => repository === rp.name && folder === path;
  const tree = {
    ...all,
    data: all.data && ours(all.data.name, all.data.path) ? all.data : undefined,
    error:
      all.error instanceof TreeError && ours(all.error.repository, all.error.path) ? all.error : undefined,
  };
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
