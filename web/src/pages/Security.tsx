// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { BlockedDownloads } from "../BlockedChart";
import { apiPath, api, listLimit, qs } from "../api";
import { useSession } from "../auth";
import { SeverityChip, StateChip, StatusDot } from "../chips";
import {
  Await,
  Check,
  Empty,
  Field,
  Notice,
  Page,
  SelectField,
  Table,
  Tabs,
  TextField,
  confirmed,
} from "../components";
import { DataTable } from "../DataTable";
import { date, list, relative, severityRank } from "../format";
import { Form, Submit, SubmitStatus, type FormErrors } from "../form";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, useLocation } from "../router";
import type { Decision, ExceptionRequest, Finding, VulnEvent, VulnException, VulnStatus } from "../types";
import { VulnPolicyEditor } from "./ServerSettings";

export function Security({ tab }: { tab: string }) {
  useTitle("Security");
  const { me } = useSession();
  // The server-wide log of blocked downloads is for admins; repository readers see their repository's on its
  // Security tab.
  const tabs: [string, string, string][] = [
    ["overview", "Overview", "/security"],
    ...(me.admin ? [["blocked", "Blocked downloads", "/security/blocked"] as [string, string, string]] : []),
    ["requests", "Exception requests", "/security/requests"],
    ["exceptions", "Exceptions", "/security/exceptions"],
  ];
  return (
    <Page title="Security">
      <Tabs label="Security sections" tabs={tabs} current={tab} />
      {tab === "overview" && <Overview />}
      {tab === "blocked" &&
        (me.admin ? (
          <Blocked />
        ) : (
          <Notice kind="error">The server-wide log of blocked downloads needs administrator rights.</Notice>
        ))}
      {tab === "requests" && <Requests />}
      {tab === "exceptions" && <Exceptions />}
    </Page>
  );
}

function Overview() {
  const { me } = useSession();
  const status = useAsync(() => api.get<VulnStatus>("/vulnerabilities/status"), []);
  const [msg, setMsg] = useState<string>();
  const refresh = useAction(async () => {
    const r = await api.post<{ queued: boolean }>("/vulnerabilities/refresh");
    setMsg(r.queued ? "Refresh queued." : "A refresh is already queued.");
  });
  return (
    <Await state={status}>
      {(s) => (
        <>
          {me.admin && (
            <section aria-labelledby="blocked-trend">
              <h2 id="blocked-trend">Blocked downloads</h2>
              <BlockedDownloads />
              <p>
                <Link to="/security/blocked">See every blocked download</Link>
              </p>
            </section>
          )}
          <h2>Server-wide policy</h2>
          <dl className="props">
            <dt>Mode</dt>
            <dd>{s.policy.mode}</dd>
            <dt>Counted severities</dt>
            <dd>{s.policy.severities.join(", ") || "none"}</dd>
            <dt>Only fixed vulnerabilities</dt>
            <dd>{s.policy.fixedOnly ? "yes" : "no"}</dd>
            {s.minAge && (
              <>
                <dt>Minimum package age</dt>
                <dd>{s.minAge}</dd>
              </>
            )}
            {s.policy.allowLicenses && (
              <>
                <dt>Allowed licenses</dt>
                <dd>{s.policy.allowLicenses.join(", ")}</dd>
              </>
            )}
            {s.policy.denyLicenses && (
              <>
                <dt>Denied licenses</dt>
                <dd>{s.policy.denyLicenses.join(", ")}</dd>
              </>
            )}
          </dl>
          <p className="hint">
            The server-wide policy comes from the server configuration unless an administrator changed it
            here; each repository can override it in its settings.
          </p>
          {me.admin && <VulnPolicyEditor onChange={status.reload} />}
          <h2>Advisory database</h2>
          <Notice kind="error">{refresh.error}</Notice>
          {msg && <Notice kind="success">{msg}</Notice>}
          {me.admin && (
            <p>
              <button type="button" disabled={refresh.busy} onClick={() => void refresh.run()}>
                Refresh now
              </button>
            </p>
          )}
          {s.feeds.length === 0 ? (
            <Empty>No advisory feed has been downloaded yet.</Empty>
          ) : (
            <Table caption="Advisory feeds">
              <thead>
                <tr>
                  <th>Ecosystem</th>
                  <th className="num">Advisories</th>
                  <th>Updated</th>
                  <th>Last checked</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {s.feeds.map((f) => (
                  <tr key={f.name}>
                    <td>{f.name}</td>
                    <td className="num">{f.advisories.toLocaleString()}</td>
                    <td>{relative(f.refreshedAt)}</td>
                    <td>{relative(f.checkedAt)}</td>
                    <td>
                      {f.error ? (
                        <span className="field-error">{f.error}</span>
                      ) : (
                        <StatusDot tone="success">ok</StatusDot>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </>
      )}
    </Await>
  );
}

function Blocked() {
  const [outcome, setOutcome] = useState("blocked");
  const events = useAsync(
    () => api.get<{ events: VulnEvent[] }>("/vulnerabilities/events" + qs({ outcome, limit: listLimit })),
    [outcome],
  );
  return (
    <>
      <Check
        label="Include downloads that were only reported"
        checked={outcome === ""}
        onChange={(e) => setOutcome(e.target.checked ? "" : "blocked")}
      />
      <DataTable
        caption="Blocked downloads"
        rows={events.data?.events}
        error={events.error}
        onRetry={events.reload}
        rowKey={(e) => e.id}
        noun={["download", "downloads"]}
        empty={`No ${outcome || "blocked or reported"} downloads in the last 30 days.`}
        truncated={events.data?.events.length === listLimit ? `the latest ${listLimit}` : undefined}
        columns={[
          {
            key: "when",
            header: "When",
            date: true,
            sort: (e) => e.at,
            cell: (e) => <span className="nowrap">{date(e.at)}</span>,
          },
          {
            key: "artifact",
            header: "Artifact",
            wrap: true,
            sort: (e) => `${e.repository}/${e.path}`,
            cell: (e) => (
              <>
                <Link to={`/repositories/${e.repository}/artifact?path=${encodeURIComponent(e.path)}`}>
                  {e.repository}/{e.path}
                </Link>
                {e.actor && <div className="muted">by {e.actor}</div>}
              </>
            ),
          },
          {
            key: "outcome",
            header: "Outcome",
            sort: (e) => e.outcome,
            cell: (e) => <StateChip state={e.outcome} />,
          },
          {
            key: "severity",
            header: "Severity",
            sort: (e) => severityRank(e.severity),
            cell: (e) => (e.severity ? <SeverityChip severity={e.severity} /> : "–"),
          },
          {
            key: "why",
            header: "Why",
            optional: true,
            cell: (e) => [...(e.advisories ?? []), ...(e.rules ?? [])].join(", "),
          },
        ]}
      />
    </>
  );
}

type Draft = {
  repository: string;
  package: string;
  versions: string;
  digest: string;
  advisories: string;
  rules: string;
  reason: string;
  expiresAt: string;
};

/** draftFrom pre-fills the form from the address (the link in a 403 message or on an artifact page). */
export function draftFrom(query: URLSearchParams): Draft {
  return {
    repository: query.get("repository") ?? "",
    package: query.get("package") ?? "",
    versions: query.get("versions") ?? "",
    digest: query.get("digest") ?? "",
    advisories: query.get("advisories") ?? "",
    rules: query.get("rules") ?? "",
    reason: "",
    expiresAt: defaultExpiry(),
  };
}

/**
 * maliciousIds lists a finding's malicious-package report ids (MAL-*): its id or, when it was merged under a GHSA
 * or CVE, its aliases. An exception for a known malicious package must name every one of them.
 */
export function maliciousIds(f: Finding): string[] {
  return [f.id, ...(f.aliases ?? [])].filter((id) => /^MAL-./i.test(id));
}

/** requestLink is the portal address of a request form pre-filled from a scan decision, as the 403 message links. */
export function requestLink(repository: string, d: Decision, digest?: string): string {
  const pkg = d.package;
  const counted = (d.findings ?? [])
    .filter((x) => x.counted)
    .flatMap((x) => (x.malicious ? maliciousIds(x) : [x.id]));
  const rules = (d.violations ?? []).filter((v) => !v.exception).map((v) => v.rule);
  // Accepting a known malicious package takes the malicious rule (and an administrator's approval).
  if ((d.findings ?? []).some((x) => x.counted && x.malicious)) rules.push("malicious");
  return (
    "/security/requests" +
    qs({
      repository,
      // The package URL without its version (and qualifiers), as exceptions name packages.
      package: pkg ? pkg.purl.replace(/[?#].*$/, "").replace(/@[^@/]*$/, "") : undefined,
      versions: pkg?.version,
      digest: pkg ? undefined : digest,
      advisories: counted.join(", "),
      rules: rules.join(", "),
    })
  );
}

/** bodyOf turns the form into the JSON the exception and exception request endpoints take. */
export function bodyOf(f: Draft): Record<string, unknown> {
  const body: Record<string, unknown> = {
    repository: f.repository.trim(),
    advisories: list(f.advisories),
    rules: list(f.rules),
    reason: f.reason.trim(),
    expiresAt: new Date(f.expiresAt + "T23:59:59Z").toISOString(),
  };
  if (f.package.trim()) body.package = f.package.trim();
  if (f.versions.trim()) body.versions = f.versions.trim();
  if (f.digest.trim()) body.digest = f.digest.trim();
  return body;
}

function appliesTo(e: { package?: string; versions?: string; digest?: string }) {
  return e.package ? `${e.package}${e.versions ? " " + e.versions : ""}` : <code>{e.digest}</code>;
}

/** The server's rules across an exception's fields, checked before sending. */
export function exceptionErrors(f: Draft): FormErrors {
  return {
    package:
      !f.package.trim() && !f.digest.trim()
        ? "Give a package URL (without a version), or a digest."
        : undefined,
    versions: f.versions.trim() && !f.package.trim() ? "Versions needs a package URL." : undefined,
    advisories:
      !f.advisories.trim() && !f.rules.trim()
        ? "List the advisories to accept (or * for all), or the rules to waive."
        : undefined,
  };
}

function ExceptionFields({
  f,
  setF,
  repositoryHint,
}: {
  f: Draft;
  setF: (f: Draft) => void;
  repositoryHint: string;
}) {
  return (
    <>
      <div className="grid">
        <TextField
          label="Repository"
          name="repository"
          required
          hint={repositoryHint}
          value={f.repository}
          onChange={(e) => setF({ ...f, repository: e.target.value })}
        />
        <TextField
          label="Package URL"
          name="package"
          placeholder="pkg:npm/lodash"
          hint="Without a version. Or give a digest."
          value={f.package}
          onChange={(e) => setF({ ...f, package: e.target.value })}
        />
        <TextField
          label="Versions"
          name="versions"
          placeholder=">=4.17.0, <4.17.21"
          hint="Empty means every version."
          value={f.versions}
          onChange={(e) => setF({ ...f, versions: e.target.value })}
        />
        <TextField
          label="Digest"
          name="digest"
          placeholder="sha256:…"
          pattern="sha256:[0-9a-f]{64}"
          invalidMessage="Digest must be sha256: followed by 64 hexadecimal digits."
          value={f.digest}
          onChange={(e) => setF({ ...f, digest: e.target.value })}
        />
        <TextField
          label="Advisories"
          name="advisories"
          placeholder="CVE-2026-0001, GHSA-…"
          hint="Comma separated, or * for every vulnerability."
          value={f.advisories}
          onChange={(e) => setF({ ...f, advisories: e.target.value })}
        />
        <TextField
          label="Waived rules"
          name="rules"
          placeholder="license, min-age"
          value={f.rules}
          onChange={(e) => setF({ ...f, rules: e.target.value })}
        />
        <TextField
          label="Expires on"
          name="expiresAt"
          type="date"
          required
          hint="At most the longest lifetime the server allows."
          value={f.expiresAt}
          onChange={(e) => setF({ ...f, expiresAt: e.target.value })}
        />
      </div>
      <Field label="Reason" name="reason">
        {(p) => (
          <textarea
            {...p}
            required
            value={f.reason}
            onChange={(e) => setF({ ...f, reason: e.target.value })}
          />
        )}
      </Field>
    </>
  );
}

function Requests() {
  const { query } = useLocation();
  const [status, setStatus] = useState("pending");
  const list_ = useAsync(
    () => api.get<{ requests: ExceptionRequest[] }>("/vulnerabilities/exception-requests" + qs({ status })),
    [status],
  );
  const [f, setF] = useState(() => draftFrom(query));
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState<string>();
  const [sent, setSent] = useState<string>();
  const submitRequest = async () => {
    setSent(undefined);
    const q = await api.post<ExceptionRequest>("/vulnerabilities/exception-requests", bodyOf(f));
    setSent(
      `Request ${q.id} submitted. Someone with the scan-exception permission on ${q.repository} approves or rejects it.`,
    );
    setF({ ...draftFrom(new URLSearchParams()), repository: f.repository });
    list_.reload();
  };
  const decide = useAction(async (q: ExceptionRequest, verdict: "approve" | "reject") => {
    const r = await api.post<ExceptionRequest>(
      apiPath`/vulnerabilities/exception-requests/${q.id}/${verdict}`,
      note.trim() ? { note: note.trim() } : {},
    );
    setMsg(
      verdict === "approve"
        ? `Request ${q.id} approved: exception ${r.exceptionId ?? ""} granted.`
        : `Request ${q.id} rejected.`,
    );
    setNote("");
    list_.reload();
  });
  return (
    <>
      <p>
        Anyone who can read a repository may request an exception. Someone with the scan-exception permission
        on the repository approves it, which grants the exception, or rejects it. Nobody decides their own
        request.
      </p>
      <Notice kind="error">{decide.error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
      <SelectField
        label="Show"
        value={status}
        onChange={(e) => setStatus(e.target.value)}
        options={[
          ["pending", "Pending requests"],
          ["", "All requests"],
        ]}
      />
      <Await state={list_}>
        {(d) =>
          d.requests.length === 0 ? (
            <Empty>No {status ? "pending " : ""}requests.</Empty>
          ) : (
            <>
              {d.requests.some((q) => q.canDecide) && (
                <TextField
                  label="Note with your decision"
                  hint="Optional; shown to the requester."
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              )}
              <Table caption="Exception requests">
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th>Applies to</th>
                    <th>Accepts</th>
                    <th>Reason</th>
                    <th>Expires</th>
                    <th>Status</th>
                    <th>
                      <span className="visually-hidden">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {d.requests.map((q) => (
                    <tr key={q.id}>
                      <td>{q.repository}</td>
                      <td className="path">{appliesTo(q)}</td>
                      <td>{[...q.advisories, ...q.rules].join(", ")}</td>
                      <td>
                        {q.reason}
                        <div className="muted">
                          requested by {q.requestedBy}, {relative(q.createdAt)}
                        </div>
                      </td>
                      <td>{date(q.expiresAt)}</td>
                      <td>
                        <StateChip state={q.status} />
                        {q.decidedBy && (
                          <div className="muted">
                            by {q.decidedBy}
                            {q.note ? `: ${q.note}` : ""}
                          </div>
                        )}
                      </td>
                      <td>
                        {q.canDecide && (
                          <div className="actions">
                            <button
                              type="button"
                              className="primary"
                              disabled={decide.busy}
                              onClick={() => void decide.run(q, "approve")}
                            >
                              Approve<span className="visually-hidden"> request {q.id}</span>
                            </button>
                            <button
                              type="button"
                              className="danger"
                              disabled={decide.busy}
                              onClick={() => void decide.run(q, "reject")}
                            >
                              Reject<span className="visually-hidden"> request {q.id}</span>
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </>
          )
        }
      </Await>
      <h2>Request an exception</h2>
      <Form onSubmit={submitRequest} validate={() => exceptionErrors(f)} aria-label="Request an exception">
        <ExceptionFields f={f} setF={setF} repositoryHint="The repository the artifact is in." />
        <div className="actions">
          <Submit busyLabel="Submitting…">Submit request</Submit>
          <SubmitStatus>{sent}</SubmitStatus>
        </div>
      </Form>
    </>
  );
}

function Exceptions() {
  const { query } = useLocation();
  const [expired, setExpired] = useState(false);
  const list_ = useAsync(
    () => api.get<{ exceptions: VulnException[] }>("/vulnerabilities/exceptions" + qs({ expired })),
    [expired],
  );
  const [f, setF] = useState(() => draftFrom(query));
  const [msg, setMsg] = useState<string>();
  const create = async () => {
    setMsg(undefined);
    await api.post("/vulnerabilities/exceptions", bodyOf(f));
    setMsg("Exception granted.");
    list_.reload();
  };
  const revoke = useAction(async (e: VulnException) => {
    if (!confirmed(`Revoke exception ${e.id}? Downloads it allowed are checked again.`)) return;
    await api.del(apiPath`/vulnerabilities/exceptions/${e.id}`);
    list_.reload();
  });
  return (
    <>
      <p>
        An exception accepts named vulnerabilities (or a license or minimum-age rule) for a package or one
        artifact until it expires. Granting one directly needs the scan-exception permission on the
        repository; without it, <Link to="/security/requests">request an exception</Link>.
      </p>
      <Notice kind="error">{revoke.error}</Notice>
      <Check
        label="Show expired exceptions"
        checked={expired}
        onChange={(e) => setExpired(e.target.checked)}
      />
      <Await state={list_}>
        {(d) =>
          d.exceptions.length === 0 ? (
            <Empty>No exceptions.</Empty>
          ) : (
            <Table caption="Exceptions">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Applies to</th>
                  <th>Accepts</th>
                  <th>Reason</th>
                  <th>Expires</th>
                  <th>
                    <span className="visually-hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.exceptions.map((e) => (
                  <tr key={e.id}>
                    <td>{e.repository === "*" ? "all repositories" : e.repository}</td>
                    <td className="path">{appliesTo(e)}</td>
                    <td>{[...e.advisories, ...e.rules].join(", ")}</td>
                    <td>
                      {e.reason}
                      <div className="muted">approved by {e.approver}</div>
                    </td>
                    <td>{date(e.expiresAt)}</td>
                    <td>
                      <button type="button" className="danger" onClick={() => void revoke.run(e)}>
                        Revoke<span className="visually-hidden"> exception {e.id}</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )
        }
      </Await>
      <h2>Grant an exception</h2>
      <Form onSubmit={create} validate={() => exceptionErrors(f)} aria-label="Grant an exception">
        <ExceptionFields f={f} setF={setF} repositoryHint="A repository name, or * for all (admins)." />
        <div className="actions">
          <Submit busyLabel="Granting…">Grant exception</Submit>
          <SubmitStatus>{msg}</SubmitStatus>
        </div>
      </Form>
    </>
  );
}

// defaultExpiry is a month from today (yyyy-mm-dd): exceptions must expire, and a month is a sensible start.
function defaultExpiry(): string {
  return new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
}
