// SPDX-License-Identifier: Apache-2.0
// Create a repository, or edit one (the repository's Settings tab). Cleanup has its own tab.

import { useState, type FormEvent } from "react";
import { apiPath, api } from "../api";
import { Await, Check, Field, Notice, Page, SelectField, TextField } from "../components";
import { list } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { navigate } from "../router";
import type { ExportTarget, Kind, Repository, SystemInfo, VulnPolicy } from "../types";

const severities = ["critical", "high", "medium", "low", "unknown"];

/** Example distribution settings of the formats that hold distribution packages. */
const distributions: Record<string, string> = {
  apt: "debian:12 or ubuntu:22.04",
  apk: "alpine:v3.18",
  rpm: "rocky:9 or almalinux:9",
};

/** One export target in the form. secret is a new account key, SAS token or secret access key; empty keeps the
 * stored one. */
export interface ExportDraft {
  name: string;
  type: "azure" | "s3";
  account: string;
  container: string;
  bucket: string;
  region: string;
  prefix: string;
  endpoint: string;
  deletes: boolean;
  /** How an Azure target signs in. */
  azureAuth: "identity" | "key" | "sas";
  accessKeyID: string;
  roleARN: string;
  externalID: string;
  secret: string;
  /** Whether a secret of the chosen kind is stored. */
  secretSet: boolean;
}

export function exportDraftOf(t?: ExportTarget): ExportDraft {
  const c = t?.credentials;
  const azureAuth = c?.accountKeySet ? "key" : c?.sasTokenSet ? "sas" : "identity";
  return {
    name: t?.name ?? "",
    type: t?.type ?? "s3",
    account: t?.account ?? "",
    container: t?.container ?? "",
    bucket: t?.bucket ?? "",
    region: t?.region ?? "",
    prefix: t?.prefix ?? "",
    endpoint: t?.endpoint ?? "",
    deletes: t?.deletes ?? false,
    azureAuth,
    accessKeyID: c?.accessKeyID ?? "",
    roleARN: c?.roleARN ?? "",
    externalID: c?.externalID ?? "",
    secret: "",
    secretSet: t?.type === "azure" ? azureAuth !== "identity" : !!c?.secretAccessKeySet,
  };
}

/** Builds an export target for the API. Secrets are write-only: a new one is sent, "" clears one that no longer
 * applies, and one left out is kept. */
export function exportTargetOf(d: ExportDraft): ExportTarget {
  const t: ExportTarget = { name: d.name.trim(), type: d.type, deletes: d.deletes };
  if (d.prefix.trim()) t.prefix = d.prefix.trim();
  if (d.endpoint.trim()) t.endpoint = d.endpoint.trim();
  if (d.type === "azure") {
    t.account = d.account.trim();
    t.container = d.container.trim();
    t.credentials = {};
    if (d.azureAuth !== "key") t.credentials.accountKey = "";
    else if (d.secret) t.credentials.accountKey = d.secret;
    if (d.azureAuth !== "sas") t.credentials.sasToken = "";
    else if (d.secret) t.credentials.sasToken = d.secret;
  } else {
    t.bucket = d.bucket.trim();
    if (d.region.trim()) t.region = d.region.trim();
    t.credentials = {};
    if (d.accessKeyID.trim()) t.credentials.accessKeyID = d.accessKeyID.trim();
    if (d.roleARN.trim()) t.credentials.roleARN = d.roleARN.trim();
    if (d.externalID.trim()) t.credentials.externalID = d.externalID.trim();
    if (d.secret) t.credentials.secretAccessKey = d.secret;
    else if (!d.accessKeyID.trim()) t.credentials.secretAccessKey = "";
  }
  return t;
}

/** The form's editable state, as strings and flags. */
export interface RepoDraft {
  name: string;
  format: string;
  kind: Kind;
  description: string;
  anonymousRead: boolean;
  allowOverwrite: boolean;
  maxUploadSize: string;
  quotaSoftBytes: string;
  quotaHardBytes: string;
  versionPolicy: string;
  distribution: string;
  url: string;
  username: string;
  password: string;
  clearPassword: boolean;
  offline: boolean;
  metadataTTL: string;
  timeout: string;
  include: string;
  exclude: string;
  exportTargets: ExportDraft[];
  members: string[];
  defaultDeploy: string;
  vulnMode: string;
  vulnSeverities: string[] | null;
  vulnFixedOnly: "" | "true" | "false";
  vulnMinAge: string;
  allowLicenses: string;
  denyLicenses: string;
}

export function draftOf(r?: Repository): RepoDraft {
  const v = r?.vulnerabilities;
  return {
    name: r?.name ?? "",
    format: r?.format ?? "generic",
    kind: r?.kind ?? "local",
    description: r?.description ?? "",
    anonymousRead: r?.anonymousRead ?? false,
    allowOverwrite: r?.local?.allowOverwrite ?? false,
    maxUploadSize: r?.local?.maxUploadSize ? String(r.local.maxUploadSize) : "",
    quotaSoftBytes: r?.local?.quota?.softBytes ? String(r.local.quota.softBytes) : "",
    quotaHardBytes: r?.local?.quota?.hardBytes ? String(r.local.quota.hardBytes) : "",
    versionPolicy: r?.local?.versionPolicy ?? "",
    distribution: r?.local?.distribution ?? r?.remote?.distribution ?? "",
    url: r?.remote?.url ?? "",
    username: r?.remote?.username ?? "",
    password: "",
    clearPassword: false,
    offline: r?.remote?.offline ?? false,
    metadataTTL: r?.remote?.metadataTTL ?? "",
    timeout: r?.remote?.timeout ?? "",
    include: (r?.remote?.include ?? []).join("\n"),
    exclude: (r?.remote?.exclude ?? []).join("\n"),
    exportTargets: (r?.local?.exportTargets ?? []).map(exportDraftOf),
    members: r?.virtual?.members ?? [],
    defaultDeploy: r?.virtual?.defaultDeploy ?? "",
    vulnMode: v?.mode ?? "",
    vulnSeverities: v?.severities ?? null,
    vulnFixedOnly: v?.fixedOnly === undefined ? "" : v.fixedOnly ? "true" : "false",
    vulnMinAge: v?.minAge ?? "",
    allowLicenses: (v?.licenses?.allow ?? []).join(", "),
    denyLicenses: (v?.licenses?.deny ?? []).join(", "),
  };
}

/** Builds the API body. Settings this form does not edit (cleanup) are kept from the existing repository. */
export function repositoryOf(d: RepoDraft, existing?: Repository): Repository {
  const r: Repository = {
    name: d.name.trim(),
    format: d.format,
    kind: d.kind,
    description: d.description.trim(),
    anonymousRead: d.anonymousRead,
  };
  if (existing?.cleanup) r.cleanup = existing.cleanup;
  if (d.kind === "local") {
    r.local = { allowOverwrite: d.allowOverwrite };
    if (d.maxUploadSize.trim()) r.local.maxUploadSize = Number(d.maxUploadSize);
    // The byte limits are edited here; artifact-count limits (API and configuration as code) are kept.
    const quota = { ...existing?.local?.quota };
    delete quota.softBytes;
    delete quota.hardBytes;
    if (d.quotaSoftBytes.trim()) quota.softBytes = Number(d.quotaSoftBytes);
    if (d.quotaHardBytes.trim()) quota.hardBytes = Number(d.quotaHardBytes);
    if (Object.keys(quota).length) r.local.quota = quota;
    if (d.versionPolicy && d.format === "maven") r.local.versionPolicy = d.versionPolicy;
    if (d.distribution.trim() && d.format in distributions) r.local.distribution = d.distribution.trim();
    if (d.format === "generic" && d.exportTargets.length)
      r.local.exportTargets = d.exportTargets.map(exportTargetOf);
  } else if (d.kind === "remote") {
    r.remote = { url: d.url.trim(), offline: d.offline };
    if (d.username.trim()) r.remote.username = d.username.trim();
    // The password is write-only: send it to set it, "" to clear it, or leave it out to keep the stored one.
    if (d.password) r.remote.password = d.password;
    else if (d.clearPassword) r.remote.password = "";
    if (d.metadataTTL.trim()) r.remote.metadataTTL = d.metadataTTL.trim();
    if (d.timeout.trim()) r.remote.timeout = d.timeout.trim();
    const inc = list(d.include);
    const exc = list(d.exclude);
    if (inc.length) r.remote.include = inc;
    if (exc.length) r.remote.exclude = exc;
    if (d.distribution.trim() && d.format in distributions) r.remote.distribution = d.distribution.trim();
  } else {
    r.virtual = { members: d.members };
    if (d.defaultDeploy) r.virtual.defaultDeploy = d.defaultDeploy;
  }
  const v: VulnPolicy = {};
  if (d.vulnMode) v.mode = d.vulnMode;
  if (d.vulnSeverities) v.severities = d.vulnSeverities;
  if (d.vulnFixedOnly) v.fixedOnly = d.vulnFixedOnly === "true";
  if (d.vulnMinAge.trim()) v.minAge = d.vulnMinAge.trim();
  const allow = list(d.allowLicenses);
  const deny = list(d.denyLicenses);
  if (allow.length || deny.length) {
    v.licenses = {};
    if (allow.length) v.licenses.allow = allow;
    if (deny.length) v.licenses.deny = deny;
  }
  if (Object.keys(v).length) r.vulnerabilities = v;
  return r;
}

export function RepositoryForm({ existing, onSaved }: { existing?: Repository; onSaved?: () => void }) {
  useTitle(existing ? `Settings of ${existing.name}` : "Create repository");
  const info = useAsync(() => api.get<SystemInfo>("/system/info"), []);
  const repos = useAsync(() => api.get<{ repositories: Repository[] }>("/repositories"), []);
  const [d, setD] = useState<RepoDraft>(() => draftOf(existing));
  const [saved, setSaved] = useState(false);
  const set = <K extends keyof RepoDraft>(k: K, v: RepoDraft[K]) => {
    setSaved(false);
    setD((x) => ({ ...x, [k]: v }));
  };
  const save = useAction(async () => {
    const body = repositoryOf(d, existing);
    if (existing) {
      await api.put(apiPath`/repositories/${existing.name}`, body);
      setSaved(true);
      onSaved?.();
    } else {
      await api.post("/repositories", body);
      navigate(`/repositories/${body.name}`);
    }
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void save.run();
  };
  const setTarget = (i: number, patch: Partial<ExportDraft>) =>
    set(
      "exportTargets",
      d.exportTargets.map((t, j) => (j === i ? { ...t, ...patch } : t)),
    );
  const candidates = (repos.data?.repositories ?? []).filter(
    (r) => r.format === d.format && r.name !== d.name,
  );

  const form = (
    <form onSubmit={submit} noValidate={false}>
      <Notice kind="error">{save.error}</Notice>
      {saved && <Notice kind="success">Saved.</Notice>}
      <fieldset>
        <legend>Repository</legend>
        <div className="grid">
          <TextField
            label="Name"
            required
            pattern="[a-z0-9][a-z0-9._\-]{0,63}"
            hint="Lower-case letters, digits, '.', '_' and '-'. Cannot be changed later."
            value={d.name}
            disabled={!!existing}
            onChange={(e) => set("name", e.target.value)}
          />
          <Await state={info}>
            {(i) => (
              <SelectField
                label="Format"
                value={d.format}
                disabled={!!existing}
                onChange={(e) => set("format", e.target.value)}
                options={i.formats}
              />
            )}
          </Await>
          <SelectField
            label="Kind"
            value={d.kind}
            disabled={!!existing}
            onChange={(e) => set("kind", e.target.value as Kind)}
            options={[
              ["local", "Local: stores uploads"],
              ["remote", "Remote: caches an upstream"],
              ["virtual", "Virtual: groups other repositories"],
            ]}
          />
        </div>
        <TextField
          label="Description"
          value={d.description}
          onChange={(e) => set("description", e.target.value)}
        />
        <Check
          label="Anyone may read without signing in"
          checked={d.anonymousRead}
          onChange={(e) => set("anonymousRead", e.target.checked)}
        />
      </fieldset>

      {d.kind === "local" && (
        <fieldset>
          <legend>Uploads</legend>
          <Check
            label="Allow overwriting an existing artifact"
            checked={d.allowOverwrite}
            onChange={(e) => set("allowOverwrite", e.target.checked)}
          />
          <TextField
            label="Maximum upload size in bytes"
            type="number"
            min={0}
            hint="Empty means no limit."
            value={d.maxUploadSize}
            onChange={(e) => set("maxUploadSize", e.target.value)}
          />
          <TextField
            label="Storage quota, soft limit in bytes"
            type="number"
            min={0}
            hint="Uploads past it are stored with a warning. Empty means no limit."
            value={d.quotaSoftBytes}
            onChange={(e) => set("quotaSoftBytes", e.target.value)}
          />
          <TextField
            label="Storage quota, hard limit in bytes"
            type="number"
            min={0}
            hint="Uploads that would go past it are refused. Empty means no limit."
            value={d.quotaHardBytes}
            onChange={(e) => set("quotaHardBytes", e.target.value)}
          />
          {d.format === "maven" && (
            <SelectField
              label="Versions"
              value={d.versionPolicy}
              onChange={(e) => set("versionPolicy", e.target.value)}
              options={[
                ["", "Releases and snapshots"],
                ["releases", "Releases only"],
                ["snapshots", "Snapshots only"],
              ]}
            />
          )}
        </fieldset>
      )}

      {d.kind === "local" && d.format === "generic" && (
        <fieldset>
          <legend>Export targets</legend>
          <p className="hint">
            Every uploaded file is also copied to these Azure Blob containers or S3 buckets, under the same
            path.
          </p>
          {d.exportTargets.map((t, i) => (
            <ExportTargetFields
              key={i}
              t={t}
              onChange={(patch) => setTarget(i, patch)}
              onRemove={() =>
                set(
                  "exportTargets",
                  d.exportTargets.filter((_, j) => j !== i),
                )
              }
            />
          ))}
          {d.exportTargets.length < 8 && (
            <button type="button" onClick={() => set("exportTargets", [...d.exportTargets, exportDraftOf()])}>
              Add an export target
            </button>
          )}
        </fieldset>
      )}

      {d.kind === "remote" && (
        <fieldset>
          <legend>Upstream</legend>
          <TextField
            label="Upstream URL"
            type="url"
            required
            placeholder="https://registry.example.org/files/"
            value={d.url}
            onChange={(e) => set("url", e.target.value)}
          />
          <div className="grid">
            <TextField
              label="Username"
              autoComplete="off"
              value={d.username}
              onChange={(e) => set("username", e.target.value)}
            />
            <TextField
              label="Password or token"
              type="password"
              autoComplete="new-password"
              hint={
                existing?.remote?.passwordSet
                  ? "A password is stored. Leave empty to keep it."
                  : "Stored encrypted; never shown again."
              }
              value={d.password}
              onChange={(e) => set("password", e.target.value)}
            />
          </div>
          {existing?.remote?.passwordSet && (
            <Check
              label="Remove the stored password"
              checked={d.clearPassword}
              onChange={(e) => set("clearPassword", e.target.checked)}
            />
          )}
          <Check
            label="Offline: serve only what is cached"
            checked={d.offline}
            onChange={(e) => set("offline", e.target.checked)}
          />
          <div className="grid">
            <TextField
              label="Metadata cache time"
              placeholder="10m0s"
              hint="A duration such as 10m or 1h."
              value={d.metadataTTL}
              onChange={(e) => set("metadataTTL", e.target.value)}
            />
            <TextField
              label="Upstream timeout"
              placeholder="30s"
              value={d.timeout}
              onChange={(e) => set("timeout", e.target.value)}
            />
          </div>
          <div className="grid">
            <Field
              label="Include paths"
              hint="One pattern per line, e.g. releases/**. Empty includes everything."
            >
              {(p) => <textarea {...p} value={d.include} onChange={(e) => set("include", e.target.value)} />}
            </Field>
            <Field label="Exclude paths" hint="One pattern per line.">
              {(p) => <textarea {...p} value={d.exclude} onChange={(e) => set("exclude", e.target.value)} />}
            </Field>
          </div>
        </fieldset>
      )}

      {d.kind === "virtual" && (
        <fieldset>
          <legend>Members, searched in order</legend>
          {candidates.length === 0 && <p className="muted">No other {d.format} repositories exist yet.</p>}
          <ol className="plain">
            {d.members.map((m, i) => (
              <li key={m} className="toolbar">
                <span>
                  {i + 1}. {m}
                </span>
                <button
                  type="button"
                  disabled={i === 0}
                  aria-label={`Move ${m} up`}
                  onClick={() => {
                    const ms = [...d.members];
                    [ms[i - 1], ms[i]] = [ms[i] as string, ms[i - 1] as string];
                    set("members", ms);
                  }}
                >
                  Up
                </button>
                <button
                  type="button"
                  aria-label={`Remove ${m}`}
                  onClick={() =>
                    set(
                      "members",
                      d.members.filter((x) => x !== m),
                    )
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ol>
          {candidates.some((c) => !d.members.includes(c.name)) && (
            <SelectField
              label="Add a member"
              value=""
              onChange={(e) => e.target.value && set("members", [...d.members, e.target.value])}
              options={[
                ["", "Choose a repository…"],
                ...candidates
                  .filter((c) => !d.members.includes(c.name))
                  .map((c): [string, string] => [c.name, `${c.name} (${c.kind})`]),
              ]}
            />
          )}
          <SelectField
            label="Uploads go to"
            value={d.defaultDeploy}
            onChange={(e) => set("defaultDeploy", e.target.value)}
            options={[
              ["", "Nowhere (read-only)"],
              ...candidates
                .filter((c) => c.kind === "local" && d.members.includes(c.name))
                .map((c) => c.name),
            ]}
          />
        </fieldset>
      )}

      <fieldset>
        <legend>Vulnerability policy</legend>
        <p className="hint">Anything left unset follows the server-wide policy.</p>
        {d.kind !== "virtual" && d.format in distributions && (
          <TextField
            label="Distribution"
            placeholder={distributions[d.format]?.split(" ")[0]}
            hint={`The release this repository's packages are for, e.g. ${distributions[d.format]}. The vulnerability gate needs it to check them${d.format === "apk" ? " (apk packages under a release branch such as v3.18/ are checked without it)" : ""}.`}
            value={d.distribution}
            onChange={(e) => set("distribution", e.target.value)}
          />
        )}
        <div className="grid">
          <SelectField
            label="Mode"
            value={d.vulnMode}
            onChange={(e) => set("vulnMode", e.target.value)}
            options={[
              ["", "Server default"],
              ["block", "Block downloads that fail the policy"],
              ["report-only", "Report only"],
              ["off", "Off"],
            ]}
          />
          <SelectField
            label="Count only fixed vulnerabilities"
            value={d.vulnFixedOnly}
            onChange={(e) => set("vulnFixedOnly", e.target.value as RepoDraft["vulnFixedOnly"])}
            options={[
              ["", "Default"],
              ["true", "Yes"],
              ["false", "No"],
            ]}
          />
          <TextField
            label="Minimum package age"
            placeholder="72h"
            hint="Block versions published more recently than this."
            value={d.vulnMinAge}
            onChange={(e) => set("vulnMinAge", e.target.value)}
          />
        </div>
        <Check
          label="Override the counted severities"
          checked={d.vulnSeverities !== null}
          onChange={(e) => set("vulnSeverities", e.target.checked ? ["critical", "high"] : null)}
        />
        {d.vulnSeverities !== null && (
          <fieldset>
            <legend>Severities that count</legend>
            {severities.map((s) => (
              <Check
                key={s}
                label={s}
                checked={d.vulnSeverities?.includes(s) ?? false}
                onChange={(e) =>
                  set(
                    "vulnSeverities",
                    e.target.checked
                      ? [...(d.vulnSeverities ?? []), s]
                      : (d.vulnSeverities ?? []).filter((x) => x !== s),
                  )
                }
              />
            ))}
          </fieldset>
        )}
        <div className="grid">
          <TextField
            label="Allowed licenses"
            hint="SPDX ids, comma separated."
            value={d.allowLicenses}
            onChange={(e) => set("allowLicenses", e.target.value)}
          />
          <TextField
            label="Denied licenses"
            value={d.denyLicenses}
            onChange={(e) => set("denyLicenses", e.target.value)}
          />
        </div>
      </fieldset>
      <div className="actions">
        <button type="submit" className="primary" disabled={save.busy}>
          {existing ? "Save settings" : "Create repository"}
        </button>
      </div>
    </form>
  );
  return existing ? form : <Page title="Create repository">{form}</Page>;
}

function ExportTargetFields({
  t,
  onChange,
  onRemove,
}: {
  t: ExportDraft;
  onChange: (patch: Partial<ExportDraft>) => void;
  onRemove: () => void;
}) {
  const label = t.name || "new target";
  const stored = t.secretSet
    ? "One is stored; leave empty to keep it."
    : "Stored encrypted; never shown again.";
  return (
    <fieldset>
      <legend>Export target {label}</legend>
      <div className="grid">
        <TextField
          label="Target name"
          required
          pattern="[a-z0-9][a-z0-9\-]{0,62}"
          hint="Lower-case letters, digits and '-'."
          value={t.name}
          onChange={(e) => onChange({ name: e.target.value })}
        />
        <SelectField
          label="Type"
          value={t.type}
          onChange={(e) =>
            onChange({ type: e.target.value as ExportDraft["type"], secret: "", secretSet: false })
          }
          options={[
            ["s3", "Amazon S3 or S3-compatible"],
            ["azure", "Azure Blob Storage"],
          ]}
        />
      </div>
      {t.type === "azure" ? (
        <div className="grid">
          <TextField
            label="Storage account"
            required
            value={t.account}
            onChange={(e) => onChange({ account: e.target.value })}
          />
          <TextField
            label="Container"
            required
            value={t.container}
            onChange={(e) => onChange({ container: e.target.value })}
          />
          <SelectField
            label="Sign in with"
            value={t.azureAuth}
            onChange={(e) =>
              onChange({
                azureAuth: e.target.value as ExportDraft["azureAuth"],
                secret: "",
                secretSet: false,
              })
            }
            options={[
              ["identity", "The nodes' Azure identity"],
              ["key", "An account key"],
              ["sas", "A SAS token"],
            ]}
          />
          {t.azureAuth !== "identity" && (
            <TextField
              label={t.azureAuth === "key" ? "Account key" : "SAS token"}
              type="password"
              autoComplete="new-password"
              required={!t.secretSet}
              hint={stored}
              value={t.secret}
              onChange={(e) => onChange({ secret: e.target.value })}
            />
          )}
        </div>
      ) : (
        <>
          <div className="grid">
            <TextField
              label="Bucket"
              required
              value={t.bucket}
              onChange={(e) => onChange({ bucket: e.target.value })}
            />
            <TextField
              label="Region"
              placeholder="eu-west-1"
              value={t.region}
              onChange={(e) => onChange({ region: e.target.value })}
            />
          </div>
          <div className="grid">
            <TextField
              label="Access key ID"
              autoComplete="off"
              hint="Empty uses the nodes' AWS identity."
              value={t.accessKeyID}
              onChange={(e) => onChange({ accessKeyID: e.target.value })}
            />
            <TextField
              label="Secret access key"
              type="password"
              autoComplete="new-password"
              hint={stored}
              value={t.secret}
              onChange={(e) => onChange({ secret: e.target.value })}
            />
            <TextField
              label="Role to assume (ARN)"
              placeholder="arn:aws:iam::123456789012:role/export"
              value={t.roleARN}
              onChange={(e) => onChange({ roleARN: e.target.value })}
            />
            <TextField
              label="External ID"
              value={t.externalID}
              onChange={(e) => onChange({ externalID: e.target.value })}
            />
          </div>
        </>
      )}
      <div className="grid">
        <TextField
          label="Prefix"
          placeholder="releases/"
          value={t.prefix}
          onChange={(e) => onChange({ prefix: e.target.value })}
        />
        <TextField
          label="Endpoint"
          type="url"
          hint={
            t.type === "azure"
              ? "Default: https://<account>.blob.core.windows.net"
              : "For S3-compatible stores."
          }
          value={t.endpoint}
          onChange={(e) => onChange({ endpoint: e.target.value })}
        />
      </div>
      <Check
        label="Also delete the copy when a file is deleted"
        checked={t.deletes}
        onChange={(e) => onChange({ deletes: e.target.checked })}
      />
      <button type="button" className="danger" aria-label={`Remove target ${label}`} onClick={onRemove}>
        Remove target
      </button>
    </fieldset>
  );
}
