// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { apiPath, api, listLimit, qs } from "../api";
import { Await, Empty, Notice, TextField, confirmed } from "../components";
import { DataTable } from "../DataTable";
import { bytes, date, relative } from "../format";
import { Form, Submit } from "../form";
import { useAction, useAsync } from "../hooks";
import type { Repository, TrashEntry } from "../types";

interface Restored {
  restored: string[];
  conflicts: string[];
}

export function TrashTab({ rp }: { rp: Repository }) {
  const [after, setAfter] = useState(0);
  const trash = useAsync(
    () =>
      api.get<{ entries: TrashEntry[]; next?: number }>(
        apiPath`/repositories/${rp.name}/trash` + qs({ limit: listLimit, after }),
      ),
    [rp.name, after],
  );
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [prefix, setPrefix] = useState("");
  const [result, setResult] = useState<string>();
  const done = (r: Restored) => {
    const parts = [`Restored ${r.restored.length}.`];
    if (r.conflicts.length)
      parts.push(
        `${r.conflicts.length} kept in the trash because the path exists again: ${r.conflicts.join(", ")}.`,
      );
    setResult(parts.join(" "));
    setSelected(new Set());
    trash.reload();
  };
  const restore = useAction(async (body: { ids?: number[]; prefix?: string; all?: boolean }) => {
    done(await api.post<Restored>(apiPath`/repositories/${rp.name}/trash/restore`, body));
  });
  const purge = useAction(async (ids: number[] | "all") => {
    if (ids === "all") await api.del(apiPath`/repositories/${rp.name}/trash`);
    else for (const id of ids) await api.del(apiPath`/repositories/${rp.name}/trash/${id}`);
    setResult(ids === "all" ? "Trash emptied." : `Deleted ${ids.length} for good.`);
    setSelected(new Set());
    trash.reload();
  });
  const error = restore.error || purge.error;
  const toggle = (id: number, on: boolean) =>
    setSelected((s) => {
      const n = new Set(s);
      if (on) n.add(id);
      else n.delete(id);
      return n;
    });

  return (
    <>
      <p>
        Deleted artifacts stay here until their retention ends, then garbage collection frees their storage.
        Restoring puts an artifact back at its path, counting as a fresh upload.
      </p>
      <Notice kind="error">{error}</Notice>
      {result && <Notice kind="success">{result}</Notice>}
      <Form
        className="toolbar"
        aria-label="Restore a folder"
        summary={false}
        onSubmit={async () =>
          done(await api.post<Restored>(apiPath`/repositories/${rp.name}/trash/restore`, { prefix }))
        }
      >
        <TextField
          label="Restore everything under"
          placeholder="snapshots/"
          required
          value={prefix}
          onChange={(e) => setPrefix(e.target.value)}
        />
        <Submit className="" busyLabel="Restoring…" disabled={restore.busy}>
          Restore folder
        </Submit>
      </Form>
      <Await state={trash}>
        {(d) =>
          d.entries.length === 0 && after === 0 ? (
            <Empty>The trash is empty.</Empty>
          ) : (
            <>
              <div className="actions">
                <button
                  type="button"
                  className="primary"
                  disabled={selected.size === 0 || restore.busy}
                  onClick={() => void restore.run({ ids: [...selected] })}
                >
                  Restore selected ({selected.size})
                </button>
                <button
                  type="button"
                  disabled={restore.busy}
                  onClick={() =>
                    confirmed("Restore every artifact in the trash?") && void restore.run({ all: true })
                  }
                >
                  Restore all
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={selected.size === 0 || purge.busy}
                  onClick={() =>
                    confirmed(`Delete ${selected.size} artifacts for good?`) && void purge.run([...selected])
                  }
                >
                  Delete selected for good
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={purge.busy}
                  onClick={() =>
                    confirmed("Empty the trash? This cannot be undone.") && void purge.run("all")
                  }
                >
                  Empty trash
                </button>
              </div>
              {/* The server pages the trash, so its columns are not sortable: sorting one page would mislead. */}
              <DataTable
                caption="Trash"
                rows={d.entries}
                rowKey={(e) => e.id}
                noun={["artifact on this page", "artifacts on this page"]}
                empty="No more artifacts in the trash."
                columns={[
                  {
                    key: "select",
                    header: "Select",
                    hideHeader: true,
                    cell: (e) => (
                      <input
                        type="checkbox"
                        aria-label={`Select ${e.path}, deleted ${date(e.deletedAt)}`}
                        checked={selected.has(e.id)}
                        onChange={(ev) => toggle(e.id, ev.target.checked)}
                      />
                    ),
                  },
                  {
                    key: "path",
                    header: "Path",
                    wrap: true,
                    cell: (e) => (
                      <>
                        {e.path}
                        <div className="muted">
                          {e.rule ? `rule ${e.rule}` : "deleted"} by {e.deletedBy}
                        </div>
                      </>
                    ),
                  },
                  { key: "size", header: "Size", num: true, cell: (e) => bytes(e.size) },
                  {
                    key: "deleted",
                    header: "Deleted",
                    optional: true,
                    cell: (e) => date(e.deletedAt),
                  },
                  {
                    key: "expires",
                    header: "Expires",
                    date: true,
                    cell: (e) => relative(e.expiresAt),
                  },
                ]}
              />
              <div className="actions">
                {after > 0 && (
                  <button type="button" onClick={() => setAfter(0)}>
                    First page
                  </button>
                )}
                {d.next && (
                  <button type="button" onClick={() => setAfter(d.next ?? 0)}>
                    Next page
                  </button>
                )}
              </div>
            </>
          )
        }
      </Await>
    </>
  );
}
