// SPDX-License-Identifier: Apache-2.0
// Webhooks (docs/how-to/webhooks.md): a repository's on its Webhooks tab, for those who may manage it, and the
// global ones under System, for administrators. Lists them with their last delivery; creates, edits and deletes
// them; shows each one's delivery log with redelivery. A secret Stashyard generates is shown once, in a dialog, and
// dropped from memory when the dialog closes. The view is in the address (?edit=new, ?edit=<id>, ?deliveries=<id>),
// so each one can be linked and Back works.

import { useEffect, useId, useRef, useState, type FormEvent, type RefObject } from "react";
import { ApiError, api, apiPath, qs } from "../api";
import { StateChip, StatusDot } from "../chips";
import { Check, Field, Loading, Notice, TextField, confirmed } from "../components";
import { DataTable, type Column } from "../DataTable";
import { date, relative } from "../format";
import { useAction, useAsync } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { CreatedWebhook, Webhook, WebhookDelivery } from "../types";

/** Every event a webhook can receive (docs/configuration.md#webhooks), with when it is sent. */
export const webhookEvents: [event: string, when: string][] = [
  ["artifact.uploaded", "A file is stored at a new path of a local repository, or restored from the trash."],
  ["artifact.overwritten", "New content replaces a file of a local repository."],
  ["artifact.deleted", "A file of a local repository is deleted, by a user or by cleanup."],
  ["download.blocked", "The vulnerability gate refuses a download."],
  ["release.created", "A release of a virtual repository is created."],
  ["user.disabled", "A user is disabled."],
];

/** Events that belong to no repository: only global webhooks receive them. */
const globalOnly = new Set(["user.disabled"]);

export const minSecret = 16;
export const maxSecret = 256;

export interface WebhookDraft {
  url: string;
  /** Every event ("*"), including ones added later. */
  all: boolean;
  events: string[];
  enabled: boolean;
  description: string;
  /** A new secret; empty keeps the current one (or, on create, has Stashyard generate one). */
  secret: string;
}

export type WebhookField = "url" | "events" | "description" | "secret";
/** Errors by field; "form" for one that belongs to no field. */
export type WebhookErrors = Partial<Record<WebhookField | "form", string>>;

export function webhookDraft(w?: Webhook): WebhookDraft {
  return {
    url: w?.url ?? "",
    all: w ? w.events.includes("*") : false,
    events: w ? w.events.filter((e) => e !== "*") : [],
    enabled: w?.enabled ?? true,
    description: w?.description ?? "",
    secret: "",
  };
}

/** Changing a webhook's URL needs a new secret: the server refuses the update otherwise. */
export function secretRequired(d: WebhookDraft, existing?: Webhook): boolean {
  return !!existing && d.url.trim() !== existing.url;
}

const secretRequiredText =
  "Changing the URL needs a new secret, so deliveries signed with the old one never go to a URL someone else " +
  "chose. Enter one or generate one, and give it to the receiver.";

/** Lengths as the server counts them: in UTF-8 bytes. */
export function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/** The checks the portal can make before sending; the server checks the rest (addresses, allowed networks). */
export function validateWebhook(d: WebhookDraft, existing?: Webhook): WebhookErrors {
  const errors: WebhookErrors = {};
  const url = d.url.trim();
  if (!url) errors.url = "Enter the receiver's URL.";
  else {
    let scheme = "";
    try {
      scheme = new URL(url).protocol;
    } catch {
      scheme = "";
    }
    if (scheme !== "https:" && scheme !== "http:")
      errors.url = "Enter an https URL, such as https://ci.example.org/hooks/stashyard.";
  }
  if (!d.all && d.events.length === 0) errors.events = "Choose at least one event, or all events.";
  if (utf8Length(d.description) > 500) errors.description = "Keep the description to 500 characters.";
  if (d.secret) {
    const n = utf8Length(d.secret);
    if (n < minSecret || n > maxSecret)
      errors.secret = `The secret must be ${minSecret}-${maxSecret} characters.`;
  } else if (secretRequired(d, existing)) errors.secret = secretRequiredText;
  return errors;
}

/** The request body: WebhookInput in api/openapi.yaml. An empty secret is left out. */
export function webhookInput(d: WebhookDraft): Record<string, unknown> {
  const body: Record<string, unknown> = {
    url: d.url.trim(),
    events: d.all ? ["*"] : d.events,
    enabled: d.enabled,
    description: d.description,
  };
  if (d.secret) body.secret = d.secret;
  return body;
}

/** Maps the server's 400 message (internal/webhook) to the field it is about, without the "bad request: " prefix. */
export function webhookErrorOf(message: string): WebhookErrors {
  const m = message.replace(/^bad request: /, "");
  if (m.startsWith("changing the url needs a new secret")) return { secret: secretRequiredText };
  if (m.startsWith("secret")) return { secret: capitalize(m) + "." };
  if (m.startsWith("url") || m.startsWith("address not allowed")) return { url: capitalize(m) + "." };
  if (m.startsWith("events") || m.startsWith("unknown event") || m.startsWith("event "))
    return { events: capitalize(m) + "." };
  if (m.startsWith("description")) return { description: capitalize(m) + "." };
  return { form: capitalize(m) };
}

/** Starts a server message as a sentence; its "url" is written "URL". */
function capitalize(s: string): string {
  if (s.startsWith("url ")) return "URL " + s.slice(4);
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** A random secret: 32 bytes as hex, as the server generates them. */
export function generateSecret(): string {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function eventsText(events: string[]): string {
  return events.includes("*") ? "all events" : events.join(", ");
}

interface Result {
  text: string;
  /** Counts results, so the same message twice still moves focus. */
  n: number;
}

/**
 * The webhooks of a repository, or the global webhooks when repository is not given. Global webhooks receive every
 * repository's events; the global list leaves out repository webhooks, which are managed on their repository.
 */
export function WebhooksPanel({ repository }: { repository?: string }) {
  const apiBase = repository ? apiPath`/repositories/${repository}/webhooks` : "/webhooks";
  const pageBase = repository ? `/repositories/${repository}/webhooks` : "/system/webhooks";
  const global = !repository;
  const { query } = useLocation();
  const editing = query.get("edit");
  const deliveriesOf = query.get("deliveries");
  const view = editing ? `edit:${editing}` : deliveriesOf ? `deliveries:${deliveriesOf}` : "list";

  const hooks = useAsync(
    () =>
      api
        .get<{ webhooks: Webhook[] }>(apiBase)
        .then((r) => (global ? r.webhooks.filter((w) => !w.repository) : r.webhooks)),
    [apiBase, global],
  );
  // A generated secret, until its dialog closes: the only copy the portal keeps.
  const [created, setCreated] = useState<{ url: string; secret: string }>();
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
    if (!created) heading.current?.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);
  useEffect(() => {
    if (result) resultBox.current?.focus();
  }, [result]);

  const remove = useAction(async (w: Webhook) => {
    if (
      !confirmed(`Delete the webhook to ${w.url}? Its delivery log and pending deliveries are deleted too.`)
    )
      return;
    await api.del(`${apiBase}/${w.id}`);
    say(`Deleted the webhook to ${w.url}.`);
    hooks.reload();
  });

  const toList = () => navigate(pageBase);
  // Leaving the list drops the last result, so it is not shown again on the way back.
  const leave = () => setResult(undefined);
  const intro = global ? (
    <p>
      Global webhooks receive the events of every repository, and user events. Repository webhooks are managed
      on each repository&apos;s Webhooks tab.
    </p>
  ) : (
    <p>
      Webhooks send this repository&apos;s events to other systems as signed JSON POST requests. The receiver
      checks each request&apos;s signature with the webhook&apos;s secret.
    </p>
  );

  let body;
  if (editing) {
    const existing = editing === "new" ? undefined : hooks.data?.find((w) => String(w.id) === editing);
    body =
      editing !== "new" && !existing ? (
        hooks.error ? (
          <Notice kind="error">{hooks.error.message}</Notice>
        ) : hooks.data ? (
          <Notice kind="error">There is no webhook {editing}.</Notice>
        ) : (
          <Loading />
        )
      ) : (
        <WebhookForm
          key={editing}
          existing={existing}
          global={global}
          apiBase={apiBase}
          heading={heading}
          onCancel={toList}
          onSaved={(w, secret, rotated) => {
            hooks.reload();
            toList();
            if (secret) setCreated({ url: w.url, secret });
            else if (rotated)
              say(
                `Saved the webhook to ${w.url}. Deliveries are now signed with the new secret: make sure the receiver uses it.`,
              );
            else say(existing ? `Saved the webhook to ${w.url}.` : `Created the webhook to ${w.url}.`);
          }}
        />
      );
  } else if (deliveriesOf) {
    const hook = hooks.data?.find((w) => String(w.id) === deliveriesOf);
    body = hook ? (
      <Deliveries key={hook.id} hook={hook} apiBase={apiBase} pageBase={pageBase} heading={heading} />
    ) : hooks.error ? (
      <Notice kind="error">{hooks.error.message}</Notice>
    ) : hooks.data ? (
      <Notice kind="error">There is no webhook {deliveriesOf}.</Notice>
    ) : (
      <Loading />
    );
  } else {
    const columns: Column<Webhook>[] = [
      {
        key: "url",
        header: "URL",
        wrap: true,
        sort: (w) => w.url,
        cell: (w) => (
          <>
            <span className="mono">{w.url}</span>
            {w.description && <div className="muted">{w.description}</div>}
          </>
        ),
      },
      {
        key: "events",
        header: "Events",
        sort: (w) => eventsText(w.events),
        cell: (w) => eventsText(w.events),
      },
      {
        key: "active",
        header: "Active",
        sort: (w) => (w.enabled ? 1 : 0),
        cell: (w) =>
          w.enabled ? (
            <StatusDot tone="success">active</StatusDot>
          ) : (
            <StatusDot tone="neutral">paused</StatusDot>
          ),
      },
      {
        key: "last",
        header: "Last delivery",
        cell: (w) => {
          const d = w.lastDelivery;
          if (!d) return <span className="muted">none yet</span>;
          return (
            <>
              <StateChip state={d.state} />
              {d.responseStatus !== undefined && <> HTTP {d.responseStatus}</>}
              <div className="muted">{relative(d.at)}</div>
            </>
          );
        },
      },
      {
        key: "actions",
        header: "Actions",
        hideHeader: true,
        cell: (w) => (
          <div className="actions">
            <Link
              className="button"
              to={`${pageBase}?deliveries=${w.id}`}
              onClick={leave}
              aria-label={`Deliveries of ${w.url}`}
            >
              Deliveries
            </Link>
            <Link
              className="button"
              to={`${pageBase}?edit=${w.id}`}
              onClick={leave}
              aria-label={`Edit ${w.url}`}
            >
              Edit
            </Link>
            <button
              type="button"
              className="danger"
              disabled={remove.busy}
              onClick={() => void remove.run(w)}
              aria-label={`Delete ${w.url}`}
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
            {global ? "Global webhooks" : "Webhooks"}
          </h2>
          <div className="actions">
            <Link className="button primary" to={`${pageBase}?edit=new`} onClick={leave}>
              Add webhook
            </Link>
          </div>
        </div>
        {intro}
        <Notice kind="error">{remove.error}</Notice>
        <DataTable
          caption={global ? "Global webhooks" : "Webhooks"}
          rows={hooks.data}
          error={hooks.error}
          onRetry={hooks.reload}
          rowKey={(w) => w.id}
          noun={["webhook", "webhooks"]}
          empty="No webhooks yet."
          columns={columns}
        />
      </>
    );
  }

  return (
    <>
      {/* Focused after a change, so screen readers read what happened. */}
      <div ref={resultBox} tabIndex={-1} className="result-box">
        {result && view === "list" && <Notice kind="success">{result.text}</Notice>}
      </div>
      {body}
      {created && (
        <SecretDialog
          url={created.url}
          secret={created.secret}
          onClose={() => {
            setCreated(undefined);
            say(`Created the webhook to ${created.url}.`);
          }}
        />
      )}
    </>
  );
}

function WebhookForm({
  existing,
  global,
  apiBase,
  heading,
  onSaved,
  onCancel,
}: {
  existing?: Webhook;
  global: boolean;
  apiBase: string;
  heading: RefObject<HTMLHeadingElement | null>;
  /** secret: the one Stashyard generated on create; rotated: an edit set a new secret. */
  onSaved: (w: Webhook, secret?: string, rotated?: boolean) => void;
  onCancel: () => void;
}) {
  const [d, setD] = useState(() => webhookDraft(existing));
  const [errors, setErrors] = useState<WebhookErrors>({});
  const [busy, setBusy] = useState(false);
  // The secret is hidden as it is typed, shown on request and when generated (to copy it to the receiver).
  const [showSecret, setShowSecret] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const eventsErr = useId();
  const set = (p: Partial<WebhookDraft>) => setD((x) => ({ ...x, ...p }));
  const events = webhookEvents.filter(([e]) => global || !globalOnly.has(e));
  const needSecret = secretRequired(d, existing);

  // After a failed submit, focus the first field in error, so its message is read.
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (attempt)
      form.current?.querySelector<HTMLElement>('[aria-invalid="true"], .events-invalid input')?.focus();
  }, [attempt]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const found = validateWebhook(d, existing);
    setErrors(found);
    if (Object.keys(found).length) {
      setAttempt((n) => n + 1);
      return;
    }
    setBusy(true);
    try {
      if (existing)
        onSaved(await api.put<Webhook>(`${apiBase}/${existing.id}`, webhookInput(d)), undefined, !!d.secret);
      else {
        const w = await api.post<CreatedWebhook>(apiBase, webhookInput(d));
        const { secret, ...hook } = w;
        onSaved(hook, secret);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setErrors(err instanceof ApiError && err.status === 400 ? webhookErrorOf(msg) : { form: msg });
      setAttempt((n) => n + 1);
      setBusy(false);
    }
  };

  let secretHint: string;
  if (!existing)
    secretHint = `${minSecret}-${maxSecret} characters. Leave empty and Stashyard generates one and shows it to you once.`;
  else if (needSecret)
    secretHint = `Required, because the URL changed: ${minSecret}-${maxSecret} characters. Give the receiver the new secret.`;
  else secretHint = "Leave empty to keep the current secret, or enter a new one to rotate it.";

  return (
    <form ref={form} onSubmit={(e) => void submit(e)} noValidate>
      <h2 ref={heading} tabIndex={-1}>
        {existing ? "Edit webhook" : global ? "Add a global webhook" : "Add a webhook"}
      </h2>
      <Notice kind="error">{errors.form}</Notice>
      <TextField
        label="URL"
        type="url"
        required
        autoComplete="off"
        spellCheck={false}
        placeholder="https://ci.example.org/hooks/stashyard"
        hint="https, on an address Stashyard may reach. http:// and internal addresses only work for networks an administrator allowed."
        error={errors.url}
        value={d.url}
        onChange={(e) => set({ url: e.target.value })}
      />
      <fieldset
        className={errors.events ? "events-invalid" : undefined}
        aria-describedby={errors.events ? eventsErr : undefined}
      >
        <legend>Events</legend>
        <Check
          label="All events, including ones added later"
          checked={d.all}
          onChange={(e) => set({ all: e.target.checked })}
        />
        {events.map(([event, when]) => (
          <Check
            key={event}
            label={<span className="mono">{event}</span>}
            hint={when}
            disabled={d.all}
            checked={d.all || d.events.includes(event)}
            onChange={(e) =>
              set({ events: e.target.checked ? [...d.events, event] : d.events.filter((x) => x !== event) })
            }
          />
        ))}
        {errors.events && (
          <p id={eventsErr} className="field-error">
            {errors.events}
          </p>
        )}
      </fieldset>
      <TextField
        label="Description"
        maxLength={500}
        error={errors.description}
        value={d.description}
        onChange={(e) => set({ description: e.target.value })}
      />
      <Check
        label="Active"
        hint="A paused webhook keeps its events and delivers them once it is active again."
        checked={d.enabled}
        onChange={(e) => set({ enabled: e.target.checked })}
      />
      <Field label={needSecret ? "Secret (required)" : "Secret"} hint={secretHint} error={errors.secret}>
        {(p) => (
          <input
            {...p}
            className="mono"
            type={showSecret ? "text" : "password"}
            required={needSecret}
            autoComplete="new-password"
            spellCheck={false}
            value={d.secret}
            onChange={(e) => set({ secret: e.target.value })}
          />
        )}
      </Field>
      <div className="actions">
        <button
          type="button"
          onClick={() => {
            set({ secret: generateSecret() });
            setShowSecret(true);
          }}
        >
          Generate a secret
        </button>
        <button type="button" aria-pressed={showSecret} onClick={() => setShowSecret((v) => !v)}>
          Show secret
        </button>
      </div>
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>
          {existing ? "Save webhook" : "Create webhook"}
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Shows a generated secret once, in a modal dialog. Closing it drops the secret. */
export function SecretDialog({ url, secret, onClose }: { url: string; secret: string; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState(false);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal?.();
    input.current?.focus();
    input.current?.select();
  }, []);
  const close = () => {
    const d = ref.current;
    if (d?.open && d.close)
      d.close(); // fires the close event, which calls onClose
    else onClose();
  };
  return (
    <dialog
      ref={ref}
      className="modal"
      aria-labelledby={id + "-title"}
      aria-describedby={id + "-note"}
      onClose={onClose}
    >
      <h2 id={id + "-title"}>Copy the webhook&apos;s secret</h2>
      <p id={id + "-note"}>
        Stashyard generated a signing secret for <span className="mono">{url}</span>.{" "}
        <strong>You won&apos;t see it again:</strong> copy it now into the receiver, which uses it to check
        each delivery&apos;s signature. If it is lost, edit the webhook and set a new one.
      </p>
      <Field label="Signing secret">
        {(p) => <input {...p} ref={input} className="mono" readOnly value={secret} />}
      </Field>
      <div className="actions">
        <button
          type="button"
          onClick={() =>
            void navigator.clipboard?.writeText(secret).then(
              () => setCopied(true),
              () => setCopied(false),
            )
          }
        >
          Copy secret
        </button>
        <button type="button" className="primary" onClick={close}>
          Done
        </button>
      </div>
      <p className="visually-hidden" role="status">
        {copied ? "Copied the secret." : ""}
      </p>
    </dialog>
  );
}

/** The newest deliveries the server returns per page. */
export const deliveryPage = 50;

function Deliveries({
  hook,
  apiBase,
  pageBase,
  heading,
}: {
  hook: Webhook;
  apiBase: string;
  pageBase: string;
  heading: RefObject<HTMLHeadingElement | null>;
}) {
  // The "before" cursor of each page after the first: the server pages newest first by delivery id.
  const [cursors, setCursors] = useState<number[]>([]);
  const before = cursors.at(-1);
  const list = useAsync(
    () =>
      api.get<{ deliveries: WebhookDelivery[] }>(
        `${apiBase}/${hook.id}/deliveries` + qs({ limit: deliveryPage, before }),
      ),
    [apiBase, hook.id, before],
  );
  const [queued, setQueued] = useState<string>();
  const redeliver = useAction(async (d: WebhookDelivery) => {
    const r = await api.post<{ id: number }>(`${apiBase}/${hook.id}/deliveries/${d.id}/redeliver`);
    setQueued(`Queued delivery ${d.id} again, as delivery ${r.id}.`);
    setCursors([]);
    list.reload();
  });
  const rows = list.data?.deliveries;
  const oldest = rows?.at(-1)?.id;

  return (
    <>
      <h2 ref={heading} tabIndex={-1}>
        Deliveries
      </h2>
      <p>
        To <span className="mono">{hook.url}</span>, newest first. Finished deliveries can be sent again, with
        the same payload and a new delivery id. <Link to={pageBase}>Back to the webhooks</Link>
      </p>
      <Notice kind="error">{redeliver.error}</Notice>
      {queued && <Notice kind="success">{queued}</Notice>}
      <div className="toolbar">
        <button type="button" onClick={() => list.reload()}>
          Refresh
        </button>
      </div>
      {/* The server pages the log, so its columns are not sortable: sorting one page would mislead. */}
      <DataTable
        caption={`Deliveries to ${hook.url}`}
        rows={rows}
        error={list.error}
        onRetry={list.reload}
        rowKey={(d) => d.id}
        noun={["delivery on this page", "deliveries on this page"]}
        empty={cursors.length ? "No older deliveries." : "No deliveries yet."}
        columns={[
          {
            key: "time",
            header: "Time",
            cell: (d) => (
              <>
                {date(d.createdAt)}
                <div className="muted">{relative(d.createdAt)}</div>
              </>
            ),
          },
          {
            key: "event",
            header: "Event",
            mono: true,
            cell: (d) => (
              <>
                {d.event}
                {d.redeliveryOf !== undefined && <div className="muted">redelivery of {d.redeliveryOf}</div>}
              </>
            ),
          },
          { key: "state", header: "Status", cell: (d) => <StateChip state={d.state} /> },
          { key: "attempts", header: "Attempts", num: true, cell: (d) => d.attempts },
          {
            key: "response",
            header: "Response",
            optional: true,
            cell: (d) =>
              d.responseStatus !== undefined ? (
                <>
                  HTTP {d.responseStatus}
                  {d.durationMs !== undefined && <div className="muted">{d.durationMs} ms</div>}
                </>
              ) : (
                <span className="muted">none</span>
              ),
          },
          {
            key: "error",
            header: "Last error",
            wrap: true,
            cell: (d) =>
              d.lastError ||
              (d.state === "pending" && d.nextAttemptAt ? (
                <span className="muted">next attempt {relative(d.nextAttemptAt)}</span>
              ) : (
                ""
              )),
          },
          {
            key: "actions",
            header: "Actions",
            hideHeader: true,
            cell: (d) =>
              d.state === "succeeded" || d.state === "failed" ? (
                <button
                  type="button"
                  disabled={redeliver.busy}
                  onClick={() => void redeliver.run(d)}
                  aria-label={`Redeliver delivery ${d.id}`}
                >
                  Redeliver
                </button>
              ) : null,
          },
        ]}
      />
      <div className="actions">
        {cursors.length > 0 && (
          <button type="button" onClick={() => setCursors((c) => c.slice(0, -1))}>
            Newer
          </button>
        )}
        {rows?.length === deliveryPage && oldest !== undefined && (
          <button type="button" onClick={() => setCursors((c) => [...c, oldest])}>
            Older
          </button>
        )}
      </div>
    </>
  );
}
