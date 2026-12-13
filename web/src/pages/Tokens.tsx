// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { apiPath, api } from "../api";
import { useSession } from "../auth";
import { Badge } from "../chips";
import { Await, Check, Empty, Notice, Page, SelectField, Table, TextField, confirmed } from "../components";
import { date, list, relative } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import type { Token } from "../types";

function TokenTable({
  tokens,
  onRevoke,
  onRotate,
  owner,
}: {
  tokens: Token[];
  onRevoke: (t: Token) => void;
  onRotate?: (t: Token) => void;
  owner?: boolean;
}) {
  if (tokens.length === 0) return <Empty>No API keys.</Empty>;
  return (
    <Table caption="API keys">
      <thead>
        <tr>
          <th>Name</th>
          {owner && <th>Owner</th>}
          <th>Scope</th>
          <th>Expires</th>
          <th>Last used</th>
          <th>
            <span className="visually-hidden">Actions</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {tokens.map((t) => (
          <tr key={t.id}>
            <td>
              {t.name} <span className="muted">…{t.hint}</span>
            </td>
            {owner && <td>{t.owner}</td>}
            <td>
              {t.repositories.length ? t.repositories.join(", ") : "all repositories"}
              {t.readOnly && (
                <>
                  {" "}
                  <Badge icon="eye">read-only</Badge>
                </>
              )}
            </td>
            <td>{t.expiresAt ? date(t.expiresAt) : "never"}</td>
            <td>
              {relative(t.lastUsedAt)}
              {t.lastUsedIP && <div className="muted">{t.lastUsedIP}</div>}
            </td>
            <td>
              <div className="actions">
                {onRotate && (
                  <button type="button" onClick={() => onRotate(t)}>
                    Rotate<span className="visually-hidden"> {t.name}</span>
                  </button>
                )}
                <button type="button" className="danger" onClick={() => onRevoke(t)}>
                  Revoke<span className="visually-hidden"> {t.name}</span>
                </button>
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

export function Tokens() {
  useTitle("API keys");
  const { me } = useSession();
  const mine = useAsync(() => api.get<{ tokens: Token[] }>("/tokens"), []);
  const all = useAsync(
    () => (me.admin ? api.get<{ tokens: Token[] }>("/admin/tokens") : Promise.resolve({ tokens: [] })),
    [me.admin],
  );
  const [name, setName] = useState("");
  const [repos, setRepos] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [expiry, setExpiry] = useState("default");
  const [secret, setSecret] = useState<{ name: string; secret: string }>();
  const reload = () => {
    mine.reload();
    all.reload();
  };
  const create = useAction(async () => {
    const body: Record<string, unknown> = { name, repositories: list(repos), readOnly };
    if (expiry === "never") body.neverExpires = true;
    else if (expiry !== "default") body.expiresIn = `${Number(expiry) * 24}h`;
    const t = await api.post<Token>("/tokens", body);
    setSecret({ name: t.name, secret: t.secret ?? "" });
    setName("");
    reload();
  });
  const revoke = useAction(async (t: Token) => {
    if (!confirmed(`Revoke API key ${t.name}? Clients using it stop working.`)) return;
    await api.del(apiPath`/tokens/${t.id}`);
    reload();
  });
  const rotate = useAction(async (t: Token) => {
    if (!confirmed(`Rotate ${t.name}? The old secret stops working.`)) return;
    const n = await api.post<Token>(apiPath`/tokens/${t.id}/rotate`);
    setSecret({ name: n.name, secret: n.secret ?? "" });
    reload();
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void create.run();
  };
  return (
    <Page title="API keys">
      <p>
        Use an API key as the password with your username, or as a bearer token, in build tools and scripts.
      </p>
      <Notice kind="error">{create.error || revoke.error || rotate.error}</Notice>
      {secret && (
        <Notice kind="success">
          <p>
            Copy the secret of <strong>{secret.name}</strong> now: it is not shown again.
          </p>
          <pre>
            <code>{secret.secret}</code>
          </pre>
          <button type="button" onClick={() => void navigator.clipboard?.writeText(secret.secret)}>
            Copy secret
          </button>
        </Notice>
      )}
      <h2>Your keys</h2>
      <Await state={mine}>
        {(d) => (
          <TokenTable
            tokens={d.tokens}
            onRevoke={(t) => void revoke.run(t)}
            onRotate={(t) => void rotate.run(t)}
          />
        )}
      </Await>
      <h2>Create a key</h2>
      <form onSubmit={submit}>
        <div className="grid">
          <TextField
            label="Name"
            required
            hint="What uses it, e.g. ci-builds."
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <TextField
            label="Limit to repositories"
            hint="Comma separated; empty means all you can access."
            value={repos}
            onChange={(e) => setRepos(e.target.value)}
          />
          <SelectField
            label="Expires"
            value={expiry}
            onChange={(e) => setExpiry(e.target.value)}
            options={[
              ["default", "Server default"],
              ["7", "In 7 days"],
              ["30", "In 30 days"],
              ["90", "In 90 days"],
              ["365", "In a year"],
              ["never", "Never (if allowed)"],
            ]}
          />
        </div>
        <Check label="Read-only" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
        <div className="actions">
          <button type="submit" className="primary" disabled={create.busy}>
            Create key
          </button>
        </div>
      </form>
      {me.admin && (
        <>
          <h2>All keys</h2>
          <Await state={all}>
            {(d) => <TokenTable tokens={d.tokens} owner onRevoke={(t) => void revoke.run(t)} />}
          </Await>
        </>
      )}
    </Page>
  );
}
