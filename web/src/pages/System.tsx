// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { api, qs } from "../api";
import { FormatChip, KindChip, StateChip, StatusDot } from "../chips";
import { Await, Empty, Notice, Page, SelectField, Stat, Table, Tabs, TextField } from "../components";
import { bytes, date, relative } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link } from "../router";
import { TokenPolicyEditor } from "./ServerSettings";
import type { AuditEntry, JobQueue, Node, Repository, StorageUsage, SystemInfo } from "../types";

export function System({ tab }: { tab: string }) {
  useTitle("System");
  const tabs: [string, string, string][] = [
    ["nodes", "Nodes", "/system"],
    ["storage", "Storage", "/system/storage"],
    ["jobs", "Jobs", "/system/jobs"],
    ["cleanup", "Cleanup policies", "/system/cleanup"],
    ["keys", "API key policy", "/system/keys"],
    ["audit", "Audit log", "/system/audit"],
  ];
  return (
    <Page title="System">
      <Tabs label="System sections" tabs={tabs} current={tab} />
      {tab === "nodes" && <Nodes />}
      {tab === "storage" && <Storage />}
      {tab === "jobs" && <Jobs />}
      {tab === "cleanup" && <CleanupPolicies />}
      {tab === "keys" && <TokenPolicyEditor />}
      {tab === "audit" && <Audit />}
    </Page>
  );
}

function Nodes() {
  const nodes = useAsync(() => api.get<{ nodes: Node[] }>("/system/nodes"), []);
  const info = useAsync(() => api.get<SystemInfo>("/system/info"), []);
  return (
    <>
      {info.data && (
        <p>
          This page was served by <strong>{info.data.node}</strong>, version {info.data.version} (
          {info.data.commit}), database schema {info.data.schemaVersion}. Formats:{" "}
          {info.data.formats.join(", ")}.
        </p>
      )}
      <Await state={nodes}>
        {(d) => (
          <Table caption="Nodes">
            <thead>
              <tr>
                <th>Node</th>
                <th>Health</th>
                <th>Version</th>
                <th>Started</th>
                <th>Last heartbeat</th>
              </tr>
            </thead>
            <tbody>
              {d.nodes.map((n) => (
                <tr key={n.id}>
                  <td>{n.id}</td>
                  <td>
                    {n.healthy ? (
                      <StatusDot tone="success">healthy</StatusDot>
                    ) : (
                      <StatusDot tone="danger">not responding</StatusDot>
                    )}
                  </td>
                  <td>
                    {n.version} <span className="muted">({n.commit})</span>
                  </td>
                  <td>{date(n.startedAt)}</td>
                  <td>{relative(n.lastSeen)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Await>
    </>
  );
}

function Storage() {
  const usage = useAsync(() => api.get<StorageUsage>("/system/storage"), []);
  const [msg, setMsg] = useState<string>();
  const gc = useAction(async () => {
    const r = await api.post<{ queued: boolean }>("/system/gc");
    setMsg(r.queued ? "Garbage collection queued." : "Garbage collection is already queued.");
  });
  return (
    <Await state={usage}>
      {(u) => (
        <>
          <dl className="stats">
            <Stat label="Stored (deduplicated)" value={bytes(u.storedBytes)} />
            <Stat label="Blobs" value={u.blobs.toLocaleString()} />
            <Stat label="Artifacts" value={u.artifacts.toLocaleString()} />
            <Stat label="Artifact size (logical)" value={bytes(u.logicalBytes)} />
            <Stat label="In trash" value={bytes(u.trashBytes)} />
          </dl>
          <Notice kind="error">{gc.error}</Notice>
          {msg && <Notice kind="success">{msg}</Notice>}
          <p>
            Identical content is stored once. Garbage collection removes blobs nothing references any more.{" "}
            <button type="button" disabled={gc.busy} onClick={() => void gc.run()}>
              Run garbage collection
            </button>
          </p>
          <Table caption="Storage by repository">
            <thead>
              <tr>
                <th>Repository</th>
                <th>Kind</th>
                <th className="num">Artifacts</th>
                <th className="num">Size</th>
                <th className="num">Trash</th>
              </tr>
            </thead>
            <tbody>
              {u.repositories.map((r) => (
                <tr key={r.repository}>
                  <td>
                    <Link to={`/repositories/${r.repository}`}>{r.repository}</Link>
                  </td>
                  <td>
                    <FormatChip format={r.format} /> <KindChip kind={r.kind} />
                  </td>
                  <td className="num">{r.artifacts.toLocaleString()}</td>
                  <td className="num">{bytes(r.bytes)}</td>
                  <td className="num">{r.trashItems ? `${bytes(r.trashBytes)} (${r.trashItems})` : "–"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
    </Await>
  );
}

function Jobs() {
  const [state, setState] = useState("");
  const jobs = useAsync(() => api.get<JobQueue>("/system/jobs" + qs({ state, limit: 100 })), [state]);
  return (
    <>
      <div className="toolbar">
        <SelectField
          label="State"
          value={state}
          onChange={(e) => setState(e.target.value)}
          options={[["", "All"], "queued", "running", "succeeded", "failed"]}
        />
        <button type="button" onClick={jobs.reload}>
          Refresh
        </button>
      </div>
      <Await state={jobs}>
        {(j) => (
          <>
            <Table caption="Jobs by kind and state">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>State</th>
                  <th className="num">Count</th>
                </tr>
              </thead>
              <tbody>
                {j.counts.map((c) => (
                  <tr key={c.kind + c.state}>
                    <td>{c.kind}</td>
                    <td>
                      <StateChip state={c.state} />
                    </td>
                    <td className="num">{c.count}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <h2>Recent jobs</h2>
            {j.jobs.length === 0 ? (
              <Empty>No jobs.</Empty>
            ) : (
              <Table caption="Recent jobs">
                <thead>
                  <tr>
                    <th className="num">Id</th>
                    <th>Kind</th>
                    <th>State</th>
                    <th>Attempts</th>
                    <th>Created</th>
                    <th>Finished</th>
                  </tr>
                </thead>
                <tbody>
                  {j.jobs.map((x) => (
                    <tr key={x.id}>
                      <td className="num">{x.id}</td>
                      <td>{x.kind}</td>
                      <td>
                        <StateChip state={x.state} />
                        {x.lockedBy && <div className="muted">on {x.lockedBy}</div>}
                        {x.lastError && <div className="field-error">{x.lastError}</div>}
                      </td>
                      <td>
                        {x.attempts}/{x.maxAttempts}
                      </td>
                      <td>{relative(x.createdAt)}</td>
                      <td>{relative(x.finishedAt)}</td>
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

function CleanupPolicies() {
  const repos = useAsync(() => api.get<{ repositories: Repository[] }>("/repositories"), []);
  return (
    <Await state={repos}>
      {(d) => {
        const rs = d.repositories.filter((r) => r.kind !== "virtual");
        return rs.length === 0 ? (
          <Empty>No local or remote repositories.</Empty>
        ) : (
          <Table caption="Cleanup policies">
            <thead>
              <tr>
                <th>Repository</th>
                <th>Scheduled</th>
                <th>Schedule (UTC)</th>
                <th className="num">Rules</th>
                <th>Default</th>
                <th>Trash</th>
              </tr>
            </thead>
            <tbody>
              {rs.map((r) => {
                const c = r.cleanup;
                return (
                  <tr key={r.name}>
                    <td>
                      <Link to={`/repositories/${r.name}/cleanup`}>{r.name}</Link>
                    </td>
                    <td>
                      {c?.enabled ? (
                        <StatusDot tone="success">on</StatusDot>
                      ) : (
                        <StatusDot tone="neutral">off</StatusDot>
                      )}
                    </td>
                    <td>{c ? `${c.schedule?.at ?? "02:00"} every ${c.schedule?.every ?? "1d"}` : "–"}</td>
                    <td className="num">{c?.rules?.length ?? 0}</td>
                    <td>{c?.default ? c.default.action : "keep"}</td>
                    <td>
                      {c?.trash
                        ? c.trash.enabled
                          ? `on, ${c.trash.retention ?? "14d"}`
                          : "off"
                        : r.kind === "remote"
                          ? "off"
                          : "on, 14d"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        );
      }}
    </Await>
  );
}

function Audit() {
  const [filter, setFilter] = useState({ actor: "", action: "", target: "" });
  const [applied, setApplied] = useState(filter);
  const [before, setBefore] = useState<number[]>([]);
  const cursor = before[before.length - 1];
  const entries = useAsync(
    () =>
      api.get<{ entries: AuditEntry[]; next?: number }>(
        "/audit" + qs({ ...applied, before: cursor, limit: 100 }),
      ),
    [applied, cursor],
  );
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setBefore([]);
    setApplied(filter);
  };
  return (
    <>
      <form className="toolbar" onSubmit={submit}>
        <TextField
          label="Actor"
          value={filter.actor}
          onChange={(e) => setFilter({ ...filter, actor: e.target.value })}
        />
        <TextField
          label="Action"
          placeholder="repository.create"
          value={filter.action}
          onChange={(e) => setFilter({ ...filter, action: e.target.value })}
        />
        <TextField
          label="Target"
          value={filter.target}
          onChange={(e) => setFilter({ ...filter, target: e.target.value })}
        />
        <button type="submit">Filter</button>
      </form>
      <p>
        <a href={"/api/v1/audit" + qs({ ...applied, format: "csv" })}>Download as CSV</a>
      </p>
      <Await state={entries}>
        {(d) =>
          d.entries.length === 0 ? (
            <Empty>No audit entries.</Empty>
          ) : (
            <>
              <Table caption="Audit log">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Result</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {d.entries.map((e) => (
                    <tr key={e.id}>
                      <td>{date(e.at)}</td>
                      <td>
                        {e.actor}
                        {e.ip && <div className="muted">{e.ip}</div>}
                      </td>
                      <td>{e.action}</td>
                      <td className="path">{e.target}</td>
                      <td>
                        {e.success ? <StatusDot tone="success">ok</StatusDot> : <StateChip state="failed" />}
                      </td>
                      <td className="path">
                        {e.details && Object.keys(e.details).length ? (
                          <code>{JSON.stringify(e.details)}</code>
                        ) : (
                          ""
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <div className="actions">
                {before.length > 0 && (
                  <button type="button" onClick={() => setBefore(before.slice(0, -1))}>
                    Newer
                  </button>
                )}
                {d.next && (
                  <button type="button" onClick={() => setBefore([...before, d.next as number])}>
                    Older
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
