// SPDX-License-Identifier: Apache-2.0
// Keyless CI trust rules (docs/configuration.md#keyless-ci), for administrators: a CI job whose OIDC token matches a
// rule exchanges it for a short-lived key of the rule's service account. Lists the rules; creates, edits and deletes
// them. The view is in the address (?edit=new, ?edit=<name>), so each one can be linked and Back works.

import { useEffect, useRef, useState, type FormEvent, type RefObject } from "react";
import { ApiError, api, apiPath } from "../api";
import { Badge } from "../chips";
import { Check, Field, Loading, Notice, Page, TextField, confirmed } from "../components";
import { DataTable, type Column } from "../DataTable";
import { list, relative } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { TrustRule, User } from "../types";

const pageBase = "/ci-trust";

/** Rule names, as the server checks them (internal/iam nameRE). */
const namePattern = /^[a-z0-9][a-z0-9._-]{0,127}$/;

/** Shortest and longest lifetimes of the keys a rule issues, in seconds (internal/iam MaxCITokenLifetime). */
export const minLifetime = 60;
export const maxLifetime = 12 * 3600;

/** Parses a Go duration of hours, minutes and seconds ("1h30m", "90m", "1h0m0s") into seconds; NaN if it is not one. */
export function durationSeconds(s: string): number {
  const m = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(s.trim());
  if (!m || !s.trim()) return NaN;
  return Number(m[1] ?? 0) * 3600 + Number(m[2] ?? 0) * 60 + Number(m[3] ?? 0);
}

/** Shows a duration from the API ("1h0m0s") without its zero parts ("1h"). */
export function durationText(v: string): string {
  const out = v.replace(/(\d+[hm])0s$/, "$1").replace(/(\d+h)0m$/, "$1");
  return out || v;
}

/** One claim pattern per line, as claim=pattern. */
export function claimsText(claims: Record<string, string>): string {
  return Object.entries(claims)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

/** Parses claimsText's format; returns the claims, or the first line that is not claim=pattern. */
export function parseClaims(text: string): { claims: Record<string, string>; bad?: string } {
  const claims: Record<string, string> = {};
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const i = line.indexOf("=");
    const k = i > 0 ? line.slice(0, i).trim() : "";
    const v = i > 0 ? line.slice(i + 1).trim() : "";
    if (!k || !v) return { claims, bad: line };
    claims[k] = v;
  }
  return { claims };
}

export interface TrustDraft {
  name: string;
  issuer: string;
  audience: string;
  claims: string;
  serviceAccount: string;
  repositories: string;
  readOnly: boolean;
  tokenLifetime: string;
}

export type TrustField =
  "name" | "issuer" | "audience" | "claims" | "serviceAccount" | "repositories" | "tokenLifetime";
/** Errors by field; "form" for one that belongs to no field. */
export type TrustErrors = Partial<Record<TrustField | "form", string>>;

export function trustDraft(r?: TrustRule): TrustDraft {
  return {
    name: r?.name ?? "",
    issuer: r?.issuer ?? "",
    audience: r?.audience ?? "",
    claims: r ? claimsText(r.claims) : "",
    serviceAccount: r?.serviceAccount ?? "",
    repositories: r?.repositories.join(", ") ?? "",
    readOnly: r?.readOnly ?? false,
    tokenLifetime: r ? durationText(r.tokenLifetime) : "1h",
  };
}

/** The checks the portal can make before sending; the server checks the rest (that the service account exists). */
export function validateTrustRule(d: TrustDraft, existing?: TrustRule): TrustErrors {
  const errors: TrustErrors = {};
  if (!existing && !namePattern.test(d.name))
    errors.name =
      "Use 1-128 characters: lowercase letters, digits, '.', '_' and '-', starting with a letter or digit.";
  const issuer = d.issuer.trim();
  let scheme = "";
  try {
    scheme = new URL(issuer).protocol;
  } catch {
    scheme = "";
  }
  if (scheme !== "https:")
    errors.issuer =
      "Enter the CI's OIDC issuer, an https URL such as https://token.actions.githubusercontent.com.";
  if (!d.audience.trim()) errors.audience = "Enter the audience the CI's tokens carry.";
  const { claims, bad } = parseClaims(d.claims);
  if (bad !== undefined) errors.claims = `Write each claim as claim=pattern, not "${bad}".`;
  else if (Object.keys(claims).length === 0)
    errors.claims = "Add at least one claim pattern, so that not every job of the issuer is trusted.";
  if (!d.serviceAccount) errors.serviceAccount = "Choose the service account whose key a job gets.";
  const secs = durationSeconds(d.tokenLifetime);
  if (Number.isNaN(secs) || secs < minLifetime || secs > maxLifetime)
    errors.tokenLifetime = "Enter a lifetime from 1m to 12h, such as 30m or 1h.";
  return errors;
}

/** The request body: TrustRule in api/openapi.yaml. */
export function trustRuleInput(d: TrustDraft): Omit<TrustRule, "createdAt" | "updatedAt"> {
  return {
    name: d.name.trim(),
    issuer: d.issuer.trim(),
    audience: d.audience.trim(),
    claims: parseClaims(d.claims).claims,
    serviceAccount: d.serviceAccount,
    repositories: list(d.repositories),
    readOnly: d.readOnly,
    tokenLifetime: d.tokenLifetime.trim(),
  };
}

/** Maps the server's 400 message (internal/iam trust.go) to the field it is about, without its "invalid: " prefix. */
export function trustErrorOf(message: string): TrustErrors {
  const m = message.replace(/^(invalid|bad request): /, "");
  const sentence = m.charAt(0).toUpperCase() + m.slice(1) + ".";
  if (m.startsWith("trust rule name")) return { name: sentence };
  if (m.startsWith("issuer")) return { issuer: sentence };
  if (m.startsWith("audience")) return { audience: sentence };
  if (m.startsWith("at least one claim")) return { claims: sentence };
  if (m.startsWith("serviceAccount")) return { serviceAccount: "Service account" + m.slice(14) + "." };
  if (m.startsWith("tokenLifetime") || m.includes("invalid duration"))
    return { tokenLifetime: "Enter a lifetime from 1m to 12h, such as 30m or 1h." };
  return { form: sentence };
}

interface Result {
  text: string;
  /** Counts results, so the same message twice still moves focus. */
  n: number;
}

export function CITrust() {
  useTitle("CI trust");
  const { query } = useLocation();
  const editing = query.get("edit");
  const view = editing ? `edit:${editing}` : "list";
  const rules = useAsync(() => api.get<{ rules: TrustRule[] }>("/ci-trust").then((r) => r.rules), []);
  const accounts = useAsync(
    () =>
      api
        .get<{ users: User[] }>("/users")
        .then((r) => r.users.filter((u) => u.kind === "service").map((u) => u.username)),
    [],
  );
  const [result, setResult] = useState<Result>();
  const say = (text: string) => setResult((r) => ({ text, n: (r?.n ?? 0) + 1 }));
  const resultBox = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  // Focus follows the view: the result of what just happened, else the new view's heading.
  const firstView = useRef(true);
  useEffect(() => {
    if (firstView.current) {
      firstView.current = false;
      return;
    }
    heading.current?.focus();
  }, [view]);
  useEffect(() => {
    if (result) resultBox.current?.focus();
  }, [result]);

  const remove = useAction(async (r: TrustRule) => {
    if (!confirmed(`Delete the trust rule ${r.name}? CI jobs that use it can no longer get keys.`)) return;
    await api.del(apiPath`/ci-trust/${r.name}`);
    say(`Deleted the trust rule ${r.name}.`);
    rules.reload();
  });
  const leave = () => setResult(undefined);
  const toList = () => navigate(pageBase);

  let body;
  if (editing) {
    const existing = editing === "new" ? undefined : rules.data?.find((r) => r.name === editing);
    body =
      editing !== "new" && !existing ? (
        rules.error ? (
          <Notice kind="error">{rules.error.message}</Notice>
        ) : rules.data ? (
          <Notice kind="error">There is no trust rule {editing}.</Notice>
        ) : (
          <Loading />
        )
      ) : (
        <TrustForm
          key={editing}
          existing={existing}
          accounts={accounts.data}
          accountsError={accounts.error?.message}
          heading={heading}
          onCancel={toList}
          onSaved={(r) => {
            rules.reload();
            toList();
            say(existing ? `Saved the trust rule ${r.name}.` : `Created the trust rule ${r.name}.`);
          }}
        />
      );
  } else {
    const columns: Column<TrustRule>[] = [
      {
        key: "name",
        header: "Name",
        sort: (r) => r.name,
        cell: (r) => <span className="mono">{r.name}</span>,
      },
      {
        key: "issuer",
        header: "Issuer",
        wrap: true,
        sort: (r) => r.issuer,
        cell: (r) => (
          <>
            <span className="mono">{r.issuer}</span>
            <div className="muted">audience {r.audience}</div>
          </>
        ),
      },
      {
        key: "claims",
        header: "Claims",
        wrap: true,
        cell: (r) => (
          <ul className="plain">
            {Object.entries(r.claims).map(([k, v]) => (
              <li key={k} className="mono">
                {k} = {v}
              </li>
            ))}
          </ul>
        ),
      },
      {
        key: "account",
        header: "Service account",
        sort: (r) => r.serviceAccount,
        cell: (r) => r.serviceAccount,
      },
      {
        key: "key",
        header: "Key",
        cell: (r) => (
          <>
            {r.repositories.length ? r.repositories.join(", ") : "all repositories"}
            {r.readOnly && (
              <>
                {" "}
                <Badge icon="eye">read-only</Badge>
              </>
            )}
            <div className="muted">for {durationText(r.tokenLifetime)}</div>
          </>
        ),
      },
      {
        key: "updated",
        header: "Changed",
        optional: true,
        date: true,
        sort: (r) => r.updatedAt,
        cell: (r) => relative(r.updatedAt),
      },
      {
        key: "actions",
        header: "Actions",
        hideHeader: true,
        cell: (r) => (
          <div className="actions">
            <Link
              className="button"
              to={`${pageBase}?edit=${encodeURIComponent(r.name)}`}
              onClick={leave}
              aria-label={`Edit ${r.name}`}
            >
              Edit
            </Link>
            <button
              type="button"
              className="danger"
              disabled={remove.busy}
              onClick={() => void remove.run(r)}
              aria-label={`Delete ${r.name}`}
            >
              Delete
            </button>
          </div>
        ),
      },
    ];
    body = (
      <>
        <div className="page-head">
          <h2 ref={heading} tabIndex={-1}>
            Trust rules
          </h2>
          <div className="actions">
            <Link className="button primary" to={`${pageBase}?edit=new`} onClick={leave}>
              Add trust rule
            </Link>
          </div>
        </div>
        <p>
          A CI job whose OIDC token comes from a rule&apos;s issuer and audience, and matches all its claim
          patterns, exchanges the token for a short-lived API key of the rule&apos;s service account (
          <span className="mono">POST /api/v1/auth/ci/token</span>), so pipelines store no secret.
        </p>
        <Notice kind="error">{remove.error}</Notice>
        <DataTable
          caption="Trust rules"
          rows={rules.data}
          error={rules.error}
          onRetry={rules.reload}
          rowKey={(r) => r.name}
          noun={["trust rule", "trust rules"]}
          empty="No trust rules yet. CI jobs cannot exchange OIDC tokens for keys."
          initialSort={{ key: "name" }}
          columns={columns}
        />
      </>
    );
  }

  return (
    <Page title="CI trust">
      {/* Focused after a change, so screen readers read what happened. */}
      <div ref={resultBox} tabIndex={-1} className="result-box">
        {result && view === "list" && <Notice kind="success">{result.text}</Notice>}
      </div>
      {body}
    </Page>
  );
}

function TrustForm({
  existing,
  accounts,
  accountsError,
  heading,
  onSaved,
  onCancel,
}: {
  existing?: TrustRule;
  /** Service account names; undefined while loading. */
  accounts?: string[];
  accountsError?: string;
  heading: RefObject<HTMLHeadingElement | null>;
  onSaved: (r: TrustRule) => void;
  onCancel: () => void;
}) {
  const [d, setD] = useState(() => trustDraft(existing));
  const [errors, setErrors] = useState<TrustErrors>({});
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const set = (p: Partial<TrustDraft>) => setD((x) => ({ ...x, ...p }));

  // After a failed submit, focus the first field in error, so its message is read.
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (attempt) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [attempt]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const found = validateTrustRule(d, existing);
    setErrors(found);
    if (Object.keys(found).length) {
      setAttempt((n) => n + 1);
      return;
    }
    setBusy(true);
    try {
      const name = existing?.name ?? d.name.trim();
      // PUT creates or replaces: check first that a new rule does not take an existing rule's name.
      if (!existing) {
        const taken = await api.get<TrustRule>(apiPath`/ci-trust/${name}`).then(
          () => true,
          (err: unknown) => {
            if (err instanceof ApiError && err.status === 404) return false;
            throw err;
          },
        );
        if (taken) {
          setErrors({
            name: `There is a trust rule ${name} already. Choose another name, or edit that rule.`,
          });
          setAttempt((n) => n + 1);
          setBusy(false);
          return;
        }
      }
      onSaved(await api.put<TrustRule>(apiPath`/ci-trust/${name}`, { ...trustRuleInput(d), name }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrors(err instanceof ApiError && err.status === 400 ? trustErrorOf(msg) : { form: msg });
      setAttempt((n) => n + 1);
      setBusy(false);
    }
  };

  // Keep a rule's service account selectable even if it is not in the list (for example, while it loads).
  const options = [...(accounts ?? [])];
  if (d.serviceAccount && !options.includes(d.serviceAccount)) options.unshift(d.serviceAccount);

  return (
    <form ref={form} onSubmit={(e) => void submit(e)} noValidate>
      <h2 ref={heading} tabIndex={-1}>
        {existing ? `Edit trust rule ${existing.name}` : "Add a trust rule"}
      </h2>
      <Notice kind="error">{errors.form}</Notice>
      {!existing && (
        <TextField
          label="Name"
          required
          autoComplete="off"
          spellCheck={false}
          placeholder="example-repo-main"
          hint="Lowercase letters, digits, '.', '_' and '-'. It cannot change later."
          error={errors.name}
          value={d.name}
          onChange={(e) => set({ name: e.target.value })}
        />
      )}
      <div className="grid">
        <TextField
          label="Issuer"
          type="url"
          required
          autoComplete="off"
          spellCheck={false}
          placeholder="https://token.actions.githubusercontent.com"
          hint="The CI's OIDC issuer, an https URL. Stashyard checks tokens against the keys it publishes."
          error={errors.issuer}
          value={d.issuer}
          onChange={(e) => set({ issuer: e.target.value })}
        />
        <TextField
          label="Audience"
          required
          autoComplete="off"
          spellCheck={false}
          placeholder="https://registry.example.org"
          hint="The aud claim the CI puts in tokens for Stashyard."
          error={errors.audience}
          value={d.audience}
          onChange={(e) => set({ audience: e.target.value })}
        />
      </div>
      <Field
        label="Claim patterns"
        hint={
          <>
            One per line, as claim=pattern; every one must match. Patterns use * and ** as in path patterns,
            e.g. <span className="mono">repository=example-org/example-repo</span> and{" "}
            <span className="mono">ref=refs/heads/main</span>.
          </>
        }
        error={errors.claims}
      >
        {(p) => (
          <textarea
            {...p}
            className="mono"
            required
            spellCheck={false}
            rows={4}
            value={d.claims}
            onChange={(e) => set({ claims: e.target.value })}
          />
        )}
      </Field>
      <div className="grid">
        <Field
          label="Service account"
          hint={
            accountsError
              ? `Cannot list service accounts: ${accountsError}`
              : accounts && accounts.length === 0
                ? "There are no service accounts yet: add one on the Users page."
                : "A job that matches gets a key of this account, with its permissions."
          }
          error={errors.serviceAccount}
        >
          {(p) => (
            <select
              {...p}
              required
              value={d.serviceAccount}
              onChange={(e) => set({ serviceAccount: e.target.value })}
            >
              <option value="">Choose a service account…</option>
              {options.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          )}
        </Field>
        <TextField
          label="Key lifetime"
          required
          autoComplete="off"
          spellCheck={false}
          placeholder="1h"
          hint="From 1m to 12h, such as 30m or 1h."
          error={errors.tokenLifetime}
          value={d.tokenLifetime}
          onChange={(e) => set({ tokenLifetime: e.target.value })}
        />
      </div>
      <TextField
        label="Limit the key to repositories"
        autoComplete="off"
        spellCheck={false}
        hint="Comma separated names or patterns; empty means all the service account can access."
        error={errors.repositories}
        value={d.repositories}
        onChange={(e) => set({ repositories: e.target.value })}
      />
      <Check
        label="Read-only key"
        checked={d.readOnly}
        onChange={(e) => set({ readOnly: e.target.checked })}
      />
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>
          {existing ? "Save trust rule" : "Create trust rule"}
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
