// SPDX-License-Identifier: Apache-2.0

import { useRef, useState, type FormEvent } from "react";
import { upload } from "../api";
import { Await, Field, Notice, Table, TextField } from "../components";
import { bytes } from "../format";
import { useAsync } from "../hooks";
import { Link } from "../router";
import type { Repository } from "../types";
import { checkFile, checkFolder, formatDescriptor, uploadRequest, type UploadPlan } from "../uploads";

interface Item {
  file: File;
  /** The stored path, if the upload names it (PUT); a publish endpoint (POST) names it from the package. */
  path?: string;
  progress: number;
  state: "waiting" | "uploading" | "done" | "failed";
  error?: string;
}

/** The Upload tab: uploads files as the repository's format describes (its upload plan, from the server). */
export function Upload({ rp }: { rp: Repository }) {
  const state = useAsync(() => formatDescriptor(rp.format), [rp.format]);
  // A form per format: the previous format's plan and inputs never show while the next one loads.
  return (
    <Await state={state}>
      {(d) => (d.name === rp.format ? <UploadForm key={rp.format} rp={rp} plan={d.upload} /> : null)}
    </Await>
  );
}

function UploadForm({ rp, plan }: { rp: Repository; plan: UploadPlan }) {
  const [folder, setFolder] = useState("");
  const [items, setItems] = useState<Item[]>([]);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const input = useRef<HTMLInputElement>(null);

  const update = (i: number, patch: Partial<Item>) =>
    setItems((xs) => xs.map((x, j) => (j === i ? { ...x, ...patch } : x)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const files = Array.from(input.current?.files ?? []);
    if (files.length === 0) return;
    const bad = [checkFolder(plan, folder), ...files.map((f) => checkFile(plan, f.name))].filter(
      (m) => m !== null,
    );
    setProblem(bad.join(". "));
    if (bad.length > 0) return;
    const queue: Item[] = files.map((file) => ({
      file,
      path: uploadRequest(plan, rp.format, rp.name, folder, file.name).path,
      progress: 0,
      state: "waiting",
    }));
    setItems(queue);
    setBusy(true);
    for (const [i, it] of queue.entries()) {
      update(i, { state: "uploading" });
      try {
        const req = uploadRequest(plan, rp.format, rp.name, folder, it.file.name);
        await upload(req.url, it.file, (p) => update(i, { progress: p }), undefined, req.method);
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
  if (plan.kind === "client") {
    return (
      <Notice>
        {rp.format} packages are published with <strong>{plan.tool}</strong>, not from the portal: {plan.why}.
        See <Link to={`/repositories/${rp.name}/setup`}>Set me up</Link> for the commands.
      </Notice>
    );
  }
  return (
    <>
      {rp.kind === "virtual" && <p>Uploads go to {rp.virtual?.defaultDeploy}.</p>}
      {plan.note && <p>{plan.note}</p>}
      <Notice kind="error">{problem}</Notice>
      <form onSubmit={(e) => void submit(e)}>
        {plan.kind === "path" && plan.folder && (
          <TextField
            label={plan.folder.label}
            hint={plan.folder.hint}
            placeholder={plan.folder.placeholder}
            required={plan.folder.required}
            value={folder}
            onChange={(e) => setFolder(e.target.value)}
          />
        )}
        <Field label="Files">
          {(p) => (
            <input
              {...p}
              ref={input}
              type="file"
              multiple
              required
              accept={plan.accept.length > 0 ? plan.accept.join(",") : undefined}
            />
          )}
        </Field>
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
              <th>{plan.kind === "post" ? "File" : "Path"}</th>
              <th className="num">Size</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {items.map((it, i) => (
              <tr key={i}>
                <td className="path">
                  {it.path === undefined ? (
                    it.file.name
                  ) : it.state === "done" ? (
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
