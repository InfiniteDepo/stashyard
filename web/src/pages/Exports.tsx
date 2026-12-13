// SPDX-License-Identifier: Apache-2.0
// A generic local repository's exports to its export targets: what is pending or failed, and a retry.

import { useState } from "react";
import { apiPath, api } from "../api";
import { Await, Notice, Stat, Table } from "../components";
import { relative } from "../format";
import { useAction, useAsync } from "../hooks";
import type { ExportStatus, Repository } from "../types";

export function ExportsTab({ rp }: { rp: Repository }) {
  const status = useAsync(() => api.get<ExportStatus>(apiPath`/repositories/${rp.name}/exports`), [rp.name]);
  const [result, setResult] = useState<string>();
  const retry = useAction(async () => {
    const r = await api.post<{ retried: number }>(apiPath`/repositories/${rp.name}/exports/retry`, {});
    setResult(`Queued ${r.retried} again.`);
    status.reload();
  });
  const targets = rp.local?.exportTargets ?? [];
  return (
    <>
      <p>
        Uploads are copied to {targets.map((t) => `${t.name} (${t.type})`).join(", ") || "no export targets"}.
        Targets are set in the repository's settings.
      </p>
      <Notice kind="error">{retry.error}</Notice>
      {result && <Notice kind="success">{result}</Notice>}
      <Await state={status}>
        {(st) => (
          <>
            <dl className="stats">
              <Stat label="Pending" value={st.pending} />
              <Stat label="Failed" value={st.failed} />
            </dl>
            {st.lastError && (
              <Notice kind={st.failed ? "error" : "info"}>
                Last error{st.lastErrorAt ? ` (${relative(st.lastErrorAt)})` : ""}: {st.lastError}
              </Notice>
            )}
            <div className="toolbar">
              <button type="button" onClick={() => status.reload()}>
                Refresh
              </button>
              <button
                type="button"
                className="primary"
                disabled={retry.busy || st.failed === 0}
                onClick={() => void retry.run()}
              >
                Retry failed exports
              </button>
            </div>
            {st.failedExports.length > 0 && (
              <Table caption="Failed exports">
                <thead>
                  <tr>
                    <th scope="col">Path</th>
                    <th scope="col">Target</th>
                    <th scope="col">Attempts</th>
                    <th scope="col">Error</th>
                  </tr>
                </thead>
                <tbody>
                  {st.failedExports.map((f) => (
                    <tr key={f.id}>
                      <td>
                        {f.op === "delete" ? "delete " : ""}
                        {f.path}
                      </td>
                      <td>{f.target}</td>
                      <td>{f.attempts}</td>
                      <td>{f.lastError}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </>
        )}
      </Await>
    </>
  );
}
