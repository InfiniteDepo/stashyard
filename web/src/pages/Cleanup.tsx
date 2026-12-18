// SPDX-License-Identifier: Apache-2.0
// Cleanup rules for a repository: edit, preview (dry run), save, run now, and the run history.

import { useState } from "react";
import { apiPath, api } from "../api";
import { useSession } from "../auth";
import { StateChip } from "../chips";
import { Await, Check, Empty, Field, Notice, SelectField, Stat, Table, TextField } from "../components";
import { bytes, date, list, plural } from "../format";
import { ActionError, Form, Submit, SubmitStatus } from "../form";
import { useAction, useAsync, useTimeout } from "../hooks";
import { Link } from "../router";
import type { CleanupPolicy, CleanupPreview, CleanupRule, CleanupRun, Repository } from "../types";

export interface RuleDraft {
  name: string;
  paths: string;
  action: "cleanup" | "keep";
  olderThan: string;
  notDownloadedFor: string;
  keepLatest: string;
  maxSize: string;
  prereleaseOnly: boolean;
  allowDeleteLatest: boolean;
}

export interface PolicyDraft {
  enabled: boolean;
  at: string;
  every: string;
  trash: "default" | "on" | "off";
  retention: string;
  rules: RuleDraft[];
  defaultAction: "" | "keep" | "cleanup";
  def: RuleDraft;
}

const emptyRule = (): RuleDraft => ({
  name: "",
  paths: "",
  action: "cleanup",
  olderThan: "",
  notDownloadedFor: "",
  keepLatest: "",
  maxSize: "",
  prereleaseOnly: false,
  allowDeleteLatest: false,
});

function ruleDraft(r: CleanupRule): RuleDraft {
  return {
    name: r.name ?? "",
    paths: (r.paths ?? []).join("\n"),
    action: r.action,
    olderThan: r.olderThan ?? "",
    notDownloadedFor: r.notDownloadedFor ?? "",
    keepLatest: r.keepLatest ? String(r.keepLatest) : "",
    maxSize: r.maxSize !== undefined && r.maxSize !== 0 ? String(r.maxSize) : "",
    prereleaseOnly: r.prereleaseOnly ?? false,
    allowDeleteLatest: r.allowDeleteLatest ?? false,
  };
}

// Readable names of the protections a preview counts; others are shown as the server names them.
const protectionLabels: Record<string, string> = {
  legalHold: "under legal hold",
  newestVersion: "newest versions",
  virtualRelease: "in a virtual repository release",
};

export function policyDraft(p?: CleanupPolicy): PolicyDraft {
  return {
    enabled: p?.enabled ?? false,
    at: p?.schedule?.at ?? "",
    every: p?.schedule?.every ?? "",
    trash: p?.trash ? (p.trash.enabled ? "on" : "off") : "default",
    retention: p?.trash?.retention ?? "",
    rules: (p?.rules ?? []).map(ruleDraft),
    defaultAction: p?.default?.action ?? "",
    def: p?.default ? ruleDraft(p.default) : emptyRule(),
  };
}

function ruleOf(d: RuleDraft, withPaths: boolean): CleanupRule {
  const r: CleanupRule = { action: d.action };
  if (d.name.trim()) r.name = d.name.trim();
  if (withPaths) r.paths = list(d.paths);
  if (d.action === "cleanup") {
    if (d.olderThan.trim()) r.olderThan = d.olderThan.trim();
    if (d.notDownloadedFor.trim()) r.notDownloadedFor = d.notDownloadedFor.trim();
    if (d.keepLatest.trim()) r.keepLatest = Number(d.keepLatest);
    if (d.maxSize.trim()) r.maxSize = /^\d+$/.test(d.maxSize.trim()) ? Number(d.maxSize) : d.maxSize.trim();
    if (d.prereleaseOnly) r.prereleaseOnly = true;
    if (d.allowDeleteLatest) r.allowDeleteLatest = true;
  }
  return r;
}

/** Builds the API policy from the form. */
export function policyOf(d: PolicyDraft): CleanupPolicy {
  const p: CleanupPolicy = { enabled: d.enabled };
  if (d.at.trim() || d.every.trim()) {
    p.schedule = {};
    if (d.at.trim()) p.schedule.at = d.at.trim();
    if (d.every.trim()) p.schedule.every = d.every.trim();
  }
  if (d.trash !== "default") {
    p.trash = { enabled: d.trash === "on" };
    if (d.trash === "on" && d.retention.trim()) p.trash.retention = d.retention.trim();
  }
  if (d.rules.length) p.rules = d.rules.map((r) => ruleOf(r, true));
  if (d.defaultAction) p.default = ruleOf({ ...d.def, action: d.defaultAction }, false);
  return p;
}

function Criteria({ r, set }: { r: RuleDraft; set: (r: RuleDraft) => void }) {
  if (r.action !== "cleanup") return null;
  const f = <K extends keyof RuleDraft>(k: K, v: RuleDraft[K]) => set({ ...r, [k]: v });
  return (
    <fieldset>
      <legend>Delete artifacts that meet every criterion set</legend>
      <div className="grid">
        <TextField
          label="Uploaded more than"
          validate="age"
          placeholder="30d"
          hint="Days (30d) or a duration (12h)."
          value={r.olderThan}
          onChange={(e) => f("olderThan", e.target.value)}
        />
        <TextField
          label="Not downloaded for"
          validate="age"
          placeholder="90d"
          value={r.notDownloadedFor}
          onChange={(e) => f("notDownloadedFor", e.target.value)}
        />
        <TextField
          label="Keep the newest versions"
          type="number"
          min={0}
          step={1}
          hint="Per package; files without package coordinates count per folder."
          value={r.keepLatest}
          onChange={(e) => f("keepLatest", e.target.value)}
        />
        <TextField
          label="Keep the total under"
          validate="size"
          placeholder="10GiB"
          hint="Deletes the least recently used first."
          value={r.maxSize}
          onChange={(e) => f("maxSize", e.target.value)}
        />
      </div>
      <Check
        label="Only pre-release and snapshot versions"
        checked={r.prereleaseOnly}
        onChange={(e) => f("prereleaseOnly", e.target.checked)}
      />
      <Check
        label="May delete the newest version"
        hint="Normally the newest version of each package (or newest file of each folder) is always kept."
        checked={r.allowDeleteLatest}
        onChange={(e) => f("allowDeleteLatest", e.target.checked)}
      />
    </fieldset>
  );
}

export function CleanupTab({ rp, onSaved }: { rp: Repository; onSaved: () => void }) {
  const { me } = useSession();
  const [d, setD] = useState<PolicyDraft>(() => policyDraft(rp.cleanup));
  const [dirty, setDirty] = useState(false);
  const [preview, setPreview] = useState<CleanupPreview>();
  const [message, setMessage] = useState<string>();
  const later = useTimeout();
  const runs = useAsync(
    () => api.get<{ runs: CleanupRun[] }>(apiPath`/repositories/${rp.name}/cleanup/runs`),
    [rp.name],
  );
  const edit = (next: PolicyDraft) => {
    setD(next);
    setDirty(true);
    setMessage(undefined);
  };
  const setRule = (i: number, r: RuleDraft) =>
    edit({ ...d, rules: d.rules.map((x, j) => (j === i ? r : x)) });

  // The form's two actions: Preview (a dry run of the policy as edited) and Save policy.
  const submit = async (action?: string) => {
    setMessage(undefined);
    if (action === "save") {
      await api.put(apiPath`/repositories/${rp.name}`, { ...rp, cleanup: policyOf(d) });
      setDirty(false);
      setMessage("Cleanup policy saved.");
      onSaved();
      return;
    }
    setPreview(
      await api.post<CleanupPreview>(
        apiPath`/repositories/${rp.name}/cleanup/preview` + "?limit=500",
        policyOf(d),
      ),
    );
  };
  const run = useAction(async () => {
    const r = await api.post<{ queued: boolean }>(apiPath`/repositories/${rp.name}/cleanup/run`);
    setMessage(
      r.queued
        ? "Cleanup run queued. It appears in the history below when it starts."
        : "A run is already queued.",
    );
    setPreview(undefined);
    later(runs.reload, 1500);
  });

  return (
    <>
      <p>
        Rules apply in order: the first rule whose paths match an artifact decides. Artifacts no rule matches
        follow the default. Preview shows exactly what a run would delete now.{" "}
        {!me.admin && "Only administrators can change the policy."}
      </p>
      <Form onSubmit={submit} aria-label="Cleanup policy">
        <fieldset>
          <legend>Schedule and trash</legend>
          <Check
            label="Run on a schedule"
            hint="Previews and manual runs work either way."
            checked={d.enabled}
            onChange={(e) => edit({ ...d, enabled: e.target.checked })}
          />
          <div className="grid">
            <TextField
              label="At (UTC)"
              placeholder="02:00"
              pattern="([01][0-9]|2[0-3]):[0-5][0-9]"
              invalidMessage="At (UTC) must be a time of day such as 02:00."
              value={d.at}
              onChange={(e) => edit({ ...d, at: e.target.value })}
            />
            <TextField
              label="Every"
              validate="age"
              placeholder="1d"
              hint="At least 1h."
              value={d.every}
              onChange={(e) => edit({ ...d, every: e.target.value })}
            />
            <SelectField
              label="Trash"
              value={d.trash}
              onChange={(e) => edit({ ...d, trash: e.target.value as PolicyDraft["trash"] })}
              options={[
                [
                  "default",
                  rp.kind === "remote" ? "Default (off for remote caches)" : "Default (on, 14 days)",
                ],
                ["on", "Keep deleted artifacts in the trash"],
                ["off", "Delete for good"],
              ]}
            />
            {d.trash === "on" && (
              <TextField
                label="Trash retention"
                validate="age"
                placeholder="14d"
                value={d.retention}
                onChange={(e) => edit({ ...d, retention: e.target.value })}
              />
            )}
          </div>
        </fieldset>

        <h2>Rules</h2>
        {d.rules.length === 0 && <Empty>No path rules. Add one, or set a default below.</Empty>}
        {d.rules.map((r, i) => {
          const label = r.name || `Rule ${i + 1}`;
          return (
            <section key={i} className="rule" aria-label={label}>
              <div className="rule-head">
                <h3>
                  {i + 1}. {label}
                </h3>
                <div className="actions">
                  <button
                    type="button"
                    disabled={i === 0}
                    aria-label={`Move ${label} up`}
                    onClick={() => {
                      const rs = [...d.rules];
                      [rs[i - 1], rs[i]] = [rs[i] as RuleDraft, rs[i - 1] as RuleDraft];
                      edit({ ...d, rules: rs });
                    }}
                  >
                    Up
                  </button>
                  <button
                    type="button"
                    aria-label={`Remove ${label}`}
                    onClick={() => edit({ ...d, rules: d.rules.filter((_, j) => j !== i) })}
                  >
                    Remove
                  </button>
                </div>
              </div>
              <div className="grid">
                <TextField
                  label="Name"
                  value={r.name}
                  onChange={(e) => setRule(i, { ...r, name: e.target.value })}
                />
                <SelectField
                  label="Action"
                  value={r.action}
                  onChange={(e) => setRule(i, { ...r, action: e.target.value as RuleDraft["action"] })}
                  options={[
                    ["cleanup", "Clean up"],
                    ["keep", "Keep forever"],
                  ]}
                />
              </div>
              <Field
                label="Paths"
                hint="One pattern per line: * within a folder, ** across folders, e.g. snapshots/**."
              >
                {(p) => (
                  <textarea
                    {...p}
                    required
                    value={r.paths}
                    onChange={(e) => setRule(i, { ...r, paths: e.target.value })}
                  />
                )}
              </Field>
              <Criteria r={r} set={(x) => setRule(i, x)} />
            </section>
          );
        })}
        <p>
          <button type="button" onClick={() => edit({ ...d, rules: [...d.rules, emptyRule()] })}>
            Add rule
          </button>
        </p>

        <h2>Default</h2>
        <section className="rule" aria-label="Default rule">
          <SelectField
            label="Artifacts no rule matches"
            value={d.defaultAction}
            onChange={(e) => edit({ ...d, defaultAction: e.target.value as PolicyDraft["defaultAction"] })}
            options={[
              ["", "Keep (no default)"],
              ["cleanup", "Clean up"],
            ]}
          />
          {d.defaultAction === "cleanup" && (
            <Criteria r={{ ...d.def, action: "cleanup" }} set={(x) => edit({ ...d, def: x })} />
          )}
        </section>

        <div className="actions">
          <Submit value="preview" className="" busyLabel="Previewing…">
            Preview
          </Submit>
          {me.admin && (
            <Submit
              value="save"
              showError={false}
              disabled={!dirty}
              title={dirty ? undefined : "No changes to save"}
            >
              Save policy
            </Submit>
          )}
          <button
            type="button"
            className="danger"
            disabled={run.busy || dirty}
            title={dirty ? "Save the policy first" : undefined}
            onClick={() => void run.run()}
          >
            Run now
          </button>
          <SubmitStatus>{message}</SubmitStatus>
        </div>
        <ActionError>{run.error}</ActionError>
        {dirty && <p className="hint">Unsaved changes: Run now uses the saved policy, so save first.</p>}
      </Form>

      {preview && <PreviewView p={preview} repo={rp.name} />}

      <h2>Run history</h2>
      <p>
        <button type="button" onClick={runs.reload}>
          Refresh
        </button>
      </p>
      <Await state={runs}>
        {(r) =>
          r.runs.length === 0 ? (
            <Empty>No runs yet.</Empty>
          ) : (
            <Table caption="Cleanup runs">
              <thead>
                <tr>
                  <th>Started</th>
                  <th>Trigger</th>
                  <th>State</th>
                  <th className="num">Trashed</th>
                  <th className="num">Deleted</th>
                  <th className="num">Skipped</th>
                  <th className="num">Size</th>
                </tr>
              </thead>
              <tbody>
                {r.runs.map((x) => (
                  <tr key={x.id}>
                    <td>{date(x.startedAt)}</td>
                    <td>
                      {x.trigger} by {x.actor}
                    </td>
                    <td>
                      <StateChip state={x.state} />
                      {x.error && <div className="field-error">{x.error}</div>}
                    </td>
                    <td className="num">{x.trashed}</td>
                    <td className="num">{x.deleted}</td>
                    <td className="num">{x.skipped}</td>
                    <td className="num">{bytes(x.bytes)}</td>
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

function PreviewView({ p, repo }: { p: CleanupPreview; repo: string }) {
  const protectedTotal = Object.values(p.protected).reduce((a, b) => a + b, 0);
  return (
    <section aria-labelledby="preview-title">
      <h2 id="preview-title">Preview</h2>
      <p role="status">
        A run now would delete {plural(p.artifacts, "artifact")} ({bytes(p.bytes)}) of{" "}
        {p.scanned.toLocaleString()}
        {p.trash ? `, kept in the trash for ${p.trashRetention ?? "14d"}` : ", for good"}.
      </p>
      <dl className="stats">
        <Stat label="To delete" value={p.artifacts.toLocaleString()} />
        <Stat label="Space freed" value={bytes(p.freedBytes)} />
        <Stat label="Kept forever" value={p.keptForever.toLocaleString()} />
        <Stat label="Protected" value={protectedTotal.toLocaleString()} />
      </dl>
      {protectedTotal > 0 && (
        <p className="hint">
          Protected:{" "}
          {Object.entries(p.protected)
            .map(([k, n]) => `${n} ${protectionLabels[k] ?? k}`)
            .join(", ")}
          .
        </p>
      )}
      <Table caption="Preview by rule">
        <thead>
          <tr>
            <th>Rule</th>
            <th>Action</th>
            <th className="num">Matched</th>
            <th className="num">Deleted</th>
            <th className="num">Size</th>
          </tr>
        </thead>
        <tbody>
          {p.rules.map((r) => (
            <tr key={r.rule}>
              <td>{r.rule}</td>
              <td>{r.action === "keep" ? "keep forever" : "clean up"}</td>
              <td className="num">{r.matched}</td>
              <td className="num">{r.artifacts}</td>
              <td className="num">{bytes(r.bytes)}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      {p.candidates.length > 0 && (
        <Table caption="Artifacts the run would delete">
          <thead>
            <tr>
              <th>Path</th>
              <th>Rule</th>
              <th>Reason</th>
              <th className="num">Size</th>
            </tr>
          </thead>
          <tbody>
            {p.candidates.map((c) => (
              <tr key={c.path}>
                <td className="path">
                  <Link to={`/repositories/${repo}/artifact?path=${encodeURIComponent(c.path)}`}>
                    {c.path}
                  </Link>
                </td>
                <td>{c.rule}</td>
                <td>{c.reason}</td>
                <td className="num">{bytes(c.size)}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {p.truncated && <Notice>Only the first {p.candidates.length} artifacts are listed.</Notice>}
    </section>
  );
}
