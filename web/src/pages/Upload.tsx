// SPDX-License-Identifier: Apache-2.0

import { useRef, useState, type FormEvent } from "react";
import { artifactURL, upload } from "../api";
import { Field, Notice, Table, TextField } from "../components";
import { bytes } from "../format";
import { Link } from "../router";
import type { Repository } from "../types";

interface Item {
  file: File;
  path: string;
  progress: number;
  state: "waiting" | "uploading" | "done" | "failed";
  error?: string;
}

/** Joins a folder and a file name into a repository path. */
export function uploadPath(folder: string, name: string): string {
  const f = folder.trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return f ? `${f}/${name}` : name;
}

export function Upload({ rp }: { rp: Repository }) {
  const [folder, setFolder] = useState("");
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const update = (i: number, patch: Partial<Item>) =>
    setItems((xs) => xs.map((x, j) => (j === i ? { ...x, ...patch } : x)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const files = Array.from(input.current?.files ?? []);
    if (files.length === 0) return;
    const queue: Item[] = files.map((file) => ({
      file,
      path: uploadPath(folder, file.name),
      progress: 0,
      state: "waiting",
    }));
    setItems(queue);
    setBusy(true);
    for (const [i, it] of queue.entries()) {
      update(i, { state: "uploading" });
      try {
        await upload(artifactURL(rp.format, rp.name, it.path), it.file, (p) => update(i, { progress: p }));
        update(i, { state: "done", progress: 1 });
      } catch (err) {
        update(i, { state: "failed", error: err instanceof Error ? err.message : String(err) });
      }
    }
    setBusy(false);
    if (input.current) input.current.value = "";
  };

  const done = items.filter((i) => i.state === "done").length;
  const failed = items.filter((i) => i.state === "failed").length;
  return (
    <>
      {rp.kind === "virtual" && <p>Uploads go to {rp.virtual?.defaultDeploy}.</p>}
      <form onSubmit={(e) => void submit(e)}>
        <TextField
          label="Folder"
          hint="Where in the repository the files go, e.g. releases/1.0. Empty means the top level."
          value={folder}
          onChange={(e) => setFolder(e.target.value)}
        />
        <Field label="Files">{(p) => <input {...p} ref={input} type="file" multiple required />}</Field>
        <div className="actions">
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Uploading…" : "Upload"}
          </button>
        </div>
      </form>
      {!busy && items.length > 0 && (
        <Notice kind={failed ? "error" : "success"}>
          {done} of {items.length} uploaded{failed ? `, ${failed} failed` : ""}.
        </Notice>
      )}
      {items.length > 0 && (
        <Table caption="Uploads">
          <thead>
            <tr>
              <th>Path</th>
              <th className="num">Size</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {items.map((it) => (
              <tr key={it.path}>
                <td className="path">
                  {it.state === "done" ? (
                    <Link to={`/repositories/${rp.name}/artifact?path=${encodeURIComponent(it.path)}`}>
                      {it.path}
                    </Link>
                  ) : (
                    it.path
                  )}
                </td>
                <td className="num">{bytes(it.file.size)}</td>
                <td>
                  {it.state === "uploading" ? (
                    <progress value={it.progress} max={1} aria-label={`Uploading ${it.path}`} />
                  ) : it.state === "failed" ? (
                    <span className="field-error">Failed: {it.error}</span>
                  ) : (
                    it.state
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </>
  );
}
