// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { api, qs } from "../api";
import { FormatChip, KindChip, StateChip, StatusDot } from "../chips";
import { Await, Notice, Page, SelectField, Stat, Table, Tabs, TextField } from "../components";
import { DataTable } from "../DataTable";
import { bytes, date, relative } from "../format";
import { Form, Submit } from "../form";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link } from "../router";
import { TokenPolicyEditor } from "./ServerSettings";
import { ReplicationPanel } from "./Replication";
import { WebhooksPanel } from "./Webhooks";
import type { AuditEntry, JobQueue, Node, Repository, StorageUsage, SystemInfo } from "../types";

export function System({ tab }: { tab: string }) {
  useTitle("System");
  const tabs: [string, string, string][] = [
    ["nodes", "Nodes", "/system"],
    ["storage", "Storage", "/system/storage"],
    ["jobs", "Jobs", "/system/jobs"],
    ["cleanup", "Cleanup policies", "/system/cleanup"],
    ["keys", "API key policy", "/system/keys"],
    ["webhooks", "Webhooks", "/system/webhooks"],
    ["replication", "Replication", "/system/replication"],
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
      {tab === "webhooks" && <WebhooksPanel />}
      {tab === "replication" && <ReplicationPanel />}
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
      <DataTable
        caption="Nodes"
        rows={nodes.data?.nodes}
        error={nodes.error}
        onRetry={nodes.reload}
        rowKey={(n) => n.id}
        noun={["node", "nodes"]}
        initialSort={{ key: "node" }}
        columns={[
          { key: "node", header: "Node", mono: true, sort: (n) => n.id, cell: (n) => n.id },
          {
            key: "health",
            header: "Health",
            sort: (n) => (n.healthy ? 1 : 0),
            cell: (n) =>
              n.healthy ? (
                <StatusDot tone="success">healthy</StatusDot>
              ) : (
                <StatusDot tone="danger">not responding</StatusDot>
              ),
          },
          {
            key: "version",
            header: "Version",
            mono: true,
            sort: (n) => n.version,
            cell: (n) => (
              <>
                {n.version} <span className="muted">({n.commit})</span>
              </>
            ),
          },
          {
            key: "started",
            header: "Started",
            optional: true,
            date: true,
            sort: (n) => n.startedAt,
            cell: (n) => date(n.startedAt),
          },
          {
            key: "seen",
            header: "Last heartbeat",
            date: true,
            sort: (n) => n.lastSeen,
            cell: (n) => relative(n.lastSeen),
          },
        ]}
      />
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
          <DataTable
            caption="Storage by repository"
            rows={u.repositories}
            rowKey={(r) => r.repository}
            noun={["repository", "repositories"]}
            initialSort={{ key: "size", dir: "descending" }}
            columns={[
              {
                key: "repository",
                header: "Repository",
                sort: (r) => r.repository,
                cell: (r) => <Link to={`/repositories/${r.repository}`}>{r.repository}</Link>,
              },
              {
                key: "kind",
                header: "Kind",
                sort: (r) => `${r.format} ${r.kind}`,
                cell: (r) => (
                  <>
                    <FormatChip format={r.format} /> <KindChip kind={r.kind} />
                  </>
                ),
              },
              {
                key: "artifacts",
                header: "Artifacts",
                num: true,
                sort: (r) => r.artifacts,
                cell: (r) => r.artifacts.toLocaleString(),
              },
              { key: "size", header: "Size", num: true, sort: (r) => r.bytes, cell: (r) => bytes(r.bytes) },
              {
                key: "trash",
                header: "Trash",
                num: true,
                optional: true,
                sort: (r) => r.trashBytes,
                cell: (r) => (r.trashItems ? `${bytes(r.trashBytes)} (${r.trashItems})` : "–"),
              },
            ]}
          />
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
            <DataTable
              caption="Recent jobs"
              rows={j.jobs}
              rowKey={(x) => x.id}
              noun={["job", "jobs"]}
              empty="No jobs."
              columns={[
                { key: "id", header: "Id", num: true, sort: (x) => x.id, cell: (x) => x.id },
                { key: "kind", header: "Kind", sort: (x) => x.kind, cell: (x) => x.kind },
                {
                  key: "state",
                  header: "State",
                  sort: (x) => x.state,
                  cell: (x) => (
                    <>
                      <StateChip state={x.state} />
                      {x.lockedBy && <div className="muted">on {x.lockedBy}</div>}
                      {x.lastError && <div className="field-error">{x.lastError}</div>}
                    </>
                  ),
                },
                {
                  key: "attempts",
                  header: "Attempts",
                  num: true,
                  sort: (x) => x.attempts,
                  cell: (x) => `${x.attempts}/${x.maxAttempts}`,
                },
                {
                  key: "created",
                  header: "Created",
                  optional: true,
                  date: true,
                  sort: (x) => x.createdAt,
                  cell: (x) => relative(x.createdAt),
                },
                {
                  key: "finished",
                  header: "Finished",
                  date: true,
                  sort: (x) => x.finishedAt,
                  cell: (x) => relative(x.finishedAt),
                },
              ]}
            />
          </>
        )}
      </Await>
    </>
  );
}

function CleanupPolicies() {
  const repos = useAsync(() => api.get<{ repositories: Repository[] }>("/repositories"), []);
  return (
    <DataTable
      caption="Cleanup policies"
      rows={repos.data?.repositories.filter((r) => r.kind !== "virtual")}
      error={repos.error}
      onRetry={repos.reload}
      rowKey={(r) => r.name}
      noun={["repository", "repositories"]}
      empty="No local or remote repositories."
      initialSort={{ key: "repository" }}
      columns={[
        {
          key: "repository",
          header: "Repository",
          sort: (r) => r.name,
          cell: (r) => <Link to={`/repositories/${r.name}/cleanup`}>{r.name}</Link>,
        },
        {
          key: "scheduled",
          header: "Scheduled",
          sort: (r) => (r.cleanup?.enabled ? 1 : 0),
          cell: (r) =>
            r.cleanup?.enabled ? (
              <StatusDot tone="success">on</StatusDot>
            ) : (
              <StatusDot tone="neutral">off</StatusDot>
            ),
        },
        {
          key: "schedule",
          header: "Schedule (UTC)",
          cell: (r) =>
            r.cleanup
              ? `${r.cleanup.schedule?.at ?? "02:00"} every ${r.cleanup.schedule?.every ?? "1d"}`
              : "–",
        },
        {
          key: "rules",
          header: "Rules",
          num: true,
          sort: (r) => r.cleanup?.rules?.length ?? 0,
          cell: (r) => r.cleanup?.rules?.length ?? 0,
        },
        {
          key: "default",
          header: "Default",
          cell: (r) => (r.cleanup?.default ? r.cleanup.default.action : "keep"),
        },
        {
          key: "trash",
          header: "Trash",
          optional: true,
          cell: (r) => {
            const c = r.cleanup;
            return c?.trash
              ? c.trash.enabled
                ? `on, ${c.trash.retention ?? "14d"}`
                : "off"
              : r.kind === "remote"
                ? "off"
                : "on, 14d";
          },
        },
      ]}
    />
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
  const submit = () => {
    setBefore([]);
    setApplied(filter);
  };
  return (
    <>
      <Form className="toolbar" onSubmit={submit} summary={false} aria-label="Filter the audit log">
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
        <Submit className="">Filter</Submit>
      </Form>
      <p>
        <a href={"/api/v1/audit" + qs({ ...applied, format: "csv" })}>Download as CSV</a>
      </p>
      <DataTable
        caption="Audit log"
        rows={entries.data?.entries}
        error={entries.error}
        onRetry={entries.reload}
        rowKey={(e) => e.id}
        noun={["entry on this page", "entries on this page"]}
        empty="No audit entries."
        columns={[
          { key: "when", header: "When", cell: (e) => <span className="nowrap">{date(e.at)}</span> },
          {
            key: "actor",
            header: "Actor",
            cell: (e) => (
              <>
                {e.actor}
                {e.ip && <div className="muted mono">{e.ip}</div>}
              </>
            ),
          },
          { key: "action", header: "Action", mono: true, cell: (e) => e.action },
          { key: "target", header: "Target", wrap: true, cell: (e) => e.target },
          {
            key: "result",
            header: "Result",
            cell: (e) =>
              e.success ? <StatusDot tone="success">ok</StatusDot> : <StateChip state="failed" />,
          },
          {
            key: "details",
            header: "Details",
            wrap: true,
            optional: true,
            cell: (e) =>
              e.details && Object.keys(e.details).length ? <code>{JSON.stringify(e.details)}</code> : "",
          },
        ]}
      />
      {entries.data && (
        <div className="actions">
          {before.length > 0 && (
            <button type="button" onClick={() => setBefore(before.slice(0, -1))}>
              Newer
            </button>
          )}
          {entries.data.next && (
            <button type="button" onClick={() => setBefore([...before, entries.data?.next as number])}>
              Older
            </button>
          )}
        </div>
      )}
    </>
  );
}
