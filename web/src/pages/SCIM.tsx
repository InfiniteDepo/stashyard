// SPDX-License-Identifier: Apache-2.0
// SCIM provisioning tokens (docs/how-to/scim.md), for administrators: an identity provider's SCIM client uses one to
// create, disable and delete the users and groups of one OIDC or SAML provider at /scim/v2. Lists the tokens;
// creates, rotates and deletes them. A new token's secret is shown once.

import { useEffect, useRef, useState } from "react";
import { api, apiPath } from "../api";
import { Notice, Page, SelectField, TextField, confirmed } from "../components";
import { DataTable, type Column } from "../DataTable";
import { relative } from "../format";
import { Form, Submit } from "../form";
import { useAction, useAsync, useTitle } from "../hooks";
import type { Provider, SCIMToken } from "../types";

/** The SCIM base URL to give the identity provider. */
export function scimURL(origin: string): string {
  return `${origin.replace(/\/+$/, "")}/scim/v2`;
}

/** The providers a SCIM token can be bound to: OIDC and SAML ones (not GitHub). */
export function scimProviders(ps: Provider[]): Provider[] {
  return ps.filter((p) => p.type === "oidc" || p.type === "saml");
}

export function SCIM() {
  useTitle("SCIM provisioning");
  const tokens = useAsync(() => api.get<{ tokens: SCIMToken[] }>("/scim/tokens").then((r) => r.tokens), []);
  const providers = useAsync(
    () => api.get<{ providers: Provider[] }>("/auth/providers").then((r) => scimProviders(r.providers)),
    [],
  );
  const [provider, setProvider] = useState("");
  const [name, setName] = useState("");
  const [secret, setSecret] = useState<{ label: string; secret: string }>();
  const chosen = provider || providers.data?.[0]?.name || "";

  const show = (t: SCIMToken & { secret: string }) =>
    setSecret({ label: `${t.name} (${t.provider})`, secret: t.secret });
  const create = async () => {
    show(await api.post<SCIMToken & { secret: string }>("/scim/tokens", { provider: chosen, name }));
    setName("");
    tokens.reload();
  };
  // A new secret shows at the top of the page: bring it into view, from the form or a row's Rotate button.
  const secretBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (secret) secretBox.current?.scrollIntoView?.({ block: "start" });
  }, [secret]);
  const rotate = useAction(async (t: SCIMToken) => {
    show(await api.post<SCIMToken & { secret: string }>(apiPath`/scim/tokens/${t.id}/rotate`));
    tokens.reload();
  });
  const remove = useAction(async (t: SCIMToken) => {
    if (!confirmed(`Delete the SCIM token ${t.name}? Provisioning with it stops at once.`)) return;
    await api.del(apiPath`/scim/tokens/${t.id}`);
    tokens.reload();
  });

  const columns: Column<SCIMToken>[] = [
    { key: "name", header: "Name", sort: (t) => t.name, cell: (t) => t.name },
    { key: "provider", header: "Provider", sort: (t) => t.provider, mono: true, cell: (t) => t.provider },
    { key: "hint", header: "Secret", mono: true, cell: (t) => t.hint },
    {
      key: "used",
      header: "Last used",
      date: true,
      sort: (t) => t.lastUsedAt,
      cell: (t) => (t.lastUsedAt ? relative(t.lastUsedAt) : "never"),
    },
    {
      key: "created",
      header: "Created",
      optional: true,
      date: true,
      sort: (t) => t.createdAt,
      cell: (t) => `${relative(t.createdAt)} by ${t.createdBy}`,
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (t) => (
        <div className="actions">
          <button
            type="button"
            disabled={rotate.busy}
            onClick={() => void rotate.run(t)}
            aria-label={`Rotate ${t.name}`}
          >
            Rotate
          </button>
          <button
            type="button"
            className="danger"
            disabled={remove.busy}
            onClick={() => void remove.run(t)}
            aria-label={`Delete ${t.name}`}
          >
            Delete
          </button>
        </div>
      ),
    },
  ];

  return (
    <Page title="SCIM provisioning">
      <p>
        Identity providers such as Entra ID and Okta create, disable and delete users and groups through SCIM
        at <span className="mono">{scimURL(window.location.origin)}</span>, with a token bound to one OIDC or
        SAML provider. Rotating a token creates a new one and keeps the old one working until you delete it.
      </p>
      <Notice kind="error">{rotate.error || remove.error}</Notice>
      <div ref={secretBox}>
        {secret && (
          <Notice kind="success">
            <p>
              Copy the secret of <strong>{secret.label}</strong> now: it is not shown again.
            </p>
            <pre>
              <code>{secret.secret}</code>
            </pre>
            <button type="button" onClick={() => void navigator.clipboard?.writeText(secret.secret)}>
              Copy secret
            </button>
          </Notice>
        )}
      </div>
      <DataTable
        caption="SCIM tokens"
        rows={tokens.data}
        error={tokens.error}
        onRetry={tokens.reload}
        rowKey={(t) => String(t.id)}
        noun={["token", "tokens"]}
        empty="No SCIM tokens. Tokens in the node configuration (auth.scim.tokens) are not listed."
        initialSort={{ key: "name" }}
        columns={columns}
      />
      <h2>Create a token</h2>
      {providers.data && providers.data.length === 0 ? (
        <Notice kind="info">
          Configure an OIDC or SAML provider (auth.oidc, auth.saml) first: a SCIM token provisions its users.
        </Notice>
      ) : (
        <Form onSubmit={create} aria-label="Create a SCIM token">
          <div className="grid">
            <SelectField
              label="Provider"
              name="provider"
              required
              value={chosen}
              onChange={(e) => setProvider(e.target.value)}
              options={(providers.data ?? []).map((p): [string, string] => [
                p.name,
                `${p.displayName} (${p.name})`,
              ])}
            />
            <TextField
              label="Name"
              hint="What uses it, e.g. entra-provisioning; default: the provider's name."
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="actions">
            <Submit busyLabel="Creating…">Create token</Submit>
          </div>
        </Form>
      )}
    </Page>
  );
}
