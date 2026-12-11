// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { api, qs } from "../api";
import { useSession } from "../auth";
import {
  Await,
  Badge,
  Check,
  Empty,
  Field,
  Notice,
  Page,
  Table,
  Tabs,
  TextField,
  confirmed,
} from "../components";
import { date, list, relative } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, useLocation } from "../router";
import type { VulnEvent, VulnException, VulnStatus } from "../types";
import { severityKind } from "./RepoSecurity";

export function Security({ tab }: { tab: string }) {
  useTitle("Security");
  const tabs: [string, string, string][] = [
    ["overview", "Overview", "/security"],
    ["blocked", "Blocked downloads", "/security/blocked"],
    ["exceptions", "Exceptions", "/security/exceptions"],
  ];
  return (
    <Page title="Security">
      <Tabs label="Security sections" tabs={tabs} current={tab} />
      {tab === "overview" && <Overview />}
      {tab === "blocked" && <Blocked />}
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
            The server-wide policy is set in the server configuration; each repository can override it in its
            settings.
          </p>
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
                      {f.error ? <span className="field-error">{f.error}</span> : <Badge kind="ok">ok</Badge>}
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
    () => api.get<{ events: VulnEvent[] }>("/vulnerabilities/events" + qs({ outcome, limit: 200 })),
    [outcome],
  );
  return (
    <>
      <Check
        label="Include downloads that were only reported"
        checked={outcome === ""}
        onChange={(e) => setOutcome(e.target.checked ? "" : "blocked")}
      />
      <Await state={events}>
        {(d) =>
          d.events.length === 0 ? (
            <Empty>No {outcome || "blocked or reported"} downloads in the last 30 days.</Empty>
          ) : (
            <Table caption="Blocked downloads">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Artifact</th>
                  <th>Outcome</th>
                  <th>Severity</th>
                  <th>Why</th>
                </tr>
              </thead>
              <tbody>
                {d.events.map((e) => (
                  <tr key={e.id}>
                    <td>{date(e.at)}</td>
                    <td className="path">
                      <Link to={`/repositories/${e.repository}/artifact?path=${encodeURIComponent(e.path)}`}>
                        {e.repository}/{e.path}
                      </Link>
                      {e.actor && <div className="muted">by {e.actor}</div>}
                    </td>
                    <td>
                      <Badge kind={e.outcome === "blocked" ? "danger" : "warn"}>{e.outcome}</Badge>
                    </td>
                    <td>{e.severity ? <Badge kind={severityKind(e.severity)}>{e.severity}</Badge> : "–"}</td>
                    <td>{[...(e.advisories ?? []), ...(e.rules ?? [])].join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )
        }
      </Await>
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
  const [f, setF] = useState(() => ({
    repository: query.get("repository") ?? "",
    package: "",
    versions: "",
    digest: "",
    advisories: "",
    rules: "",
    reason: "",
    expiresAt: defaultExpiry(),
  }));
  const [msg, setMsg] = useState<string>();
  const create = useAction(async () => {
    const body: Record<string, unknown> = {
      repository: f.repository.trim(),
      advisories: list(f.advisories),
      rules: list(f.rules),
      reason: f.reason.trim(),
    };
    if (f.package.trim()) body.package = f.package.trim();
    if (f.versions.trim()) body.versions = f.versions.trim();
    if (f.digest.trim()) body.digest = f.digest.trim();
    body.expiresAt = new Date(f.expiresAt + "T23:59:59Z").toISOString();
    await api.post("/vulnerabilities/exceptions", body);
    setMsg("Exception granted.");
    list_.reload();
  });
  const revoke = useAction(async (e: VulnException) => {
    if (!confirmed(`Revoke exception ${e.id}? Downloads it allowed are checked again.`)) return;
    await api.del(`/vulnerabilities/exceptions/${e.id}`);
    list_.reload();
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void create.run();
  };
  return (
    <>
      <p>
        An exception accepts named vulnerabilities (or a license or minimum-age rule) for a package or one
        artifact until it expires. Granting one needs the scan-exception permission on the repository; ask a
        repository manager if you lack it.
      </p>
      <Notice kind="error">{create.error || revoke.error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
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
                    <td className="path">
                      {e.package ? (
                        `${e.package}${e.versions ? " " + e.versions : ""}`
                      ) : (
                        <code>{e.digest}</code>
                      )}
                    </td>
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
      <form onSubmit={submit}>
        <div className="grid">
          <TextField
            label="Repository"
            required
            hint="A repository name, or * for all (admins)."
            value={f.repository}
            onChange={(e) => setF({ ...f, repository: e.target.value })}
          />
          <TextField
            label="Package URL"
            placeholder="pkg:npm/lodash"
            hint="Without a version. Or give a digest."
            value={f.package}
            onChange={(e) => setF({ ...f, package: e.target.value })}
          />
          <TextField
            label="Versions"
            placeholder=">=4.17.0, <4.17.21"
            hint="Empty means every version."
            value={f.versions}
            onChange={(e) => setF({ ...f, versions: e.target.value })}
          />
          <TextField
            label="Digest"
            placeholder="sha256:…"
            value={f.digest}
            onChange={(e) => setF({ ...f, digest: e.target.value })}
          />
          <TextField
            label="Advisories"
            placeholder="CVE-2026-0001, GHSA-…"
            hint="Comma separated, or * for every vulnerability."
            value={f.advisories}
            onChange={(e) => setF({ ...f, advisories: e.target.value })}
          />
          <TextField
            label="Waived rules"
            placeholder="license, min-age"
            value={f.rules}
            onChange={(e) => setF({ ...f, rules: e.target.value })}
          />
          <TextField
            label="Expires on"
            type="date"
            required
            hint="At most the longest lifetime the server allows."
            value={f.expiresAt}
            onChange={(e) => setF({ ...f, expiresAt: e.target.value })}
          />
        </div>
        <Field label="Reason">
          {(p) => (
            <textarea
              {...p}
              required
              value={f.reason}
              onChange={(e) => setF({ ...f, reason: e.target.value })}
            />
          )}
        </Field>
        <div className="actions">
          <button type="submit" className="primary" disabled={create.busy}>
            Grant exception
          </button>
        </div>
      </form>
    </>
  );
}

// defaultExpiry is a month from today (yyyy-mm-dd): exceptions must expire, and a month is a sensible start.
function defaultExpiry(): string {
  return new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
}
