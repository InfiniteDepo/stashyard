// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef, useState } from "react";
import { apiPath, api, qs } from "../api";
import { useSession } from "../auth";
import { Badge } from "../chips";
import { Await, Check, Notice, Page, SelectField, TextField, confirmed } from "../components";
import { DataTable, type Column } from "../DataTable";
import { date, list, relative } from "../format";
import { Form, Submit } from "../form";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, useLocation } from "../router";
import type { Token } from "../types";

function TokenTable({
  tokens,
  onRevoke,
  onRotate,
  owner,
  caption = "API keys",
}: {
  tokens: Token[];
  onRevoke: (t: Token) => void;
  onRotate?: (t: Token) => void;
  owner?: boolean;
  caption?: string;
}) {
  const columns: Column<Token>[] = [
    {
      key: "name",
      header: "Name",
      sort: (t) => t.name,
      cell: (t) => (
        <>
          {t.name} <span className="muted mono">…{t.hint}</span>
        </>
      ),
    },
  ];
  if (owner) columns.push({ key: "owner", header: "Owner", sort: (t) => t.owner, cell: (t) => t.owner });
  columns.push(
    {
      key: "scope",
      header: "Scope",
      cell: (t) => (
        <>
          {t.repositories.length ? t.repositories.join(", ") : "all repositories"}
          {t.readOnly && (
            <>
              {" "}
              <Badge icon="eye">read-only</Badge>
            </>
          )}
        </>
      ),
    },
    {
      key: "expires",
      header: "Expires",
      date: true,
      sort: (t) => t.expiresAt,
      cell: (t) => (t.expiresAt ? date(t.expiresAt) : "never"),
    },
    {
      key: "used",
      header: "Last used",
      optional: true,
      date: true,
      sort: (t) => t.lastUsedAt,
      cell: (t) => (
        <>
          {relative(t.lastUsedAt)}
          {t.lastUsedIP && <div className="muted mono">{t.lastUsedIP}</div>}
        </>
      ),
    },
    {
      key: "actions",
      header: "Actions",
      hideHeader: true,
      cell: (t) => (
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
      ),
    },
  );
  return (
    <DataTable
      caption={caption}
      rows={tokens}
      rowKey={(t) => t.id}
      noun={["API key", "API keys"]}
      empty="No API keys."
      columns={columns}
    />
  );
}

/**
 * Your API keys, or with ?serviceAccount=<name> the keys of a service account you manage (as a member of its owner
 * group, or an admin). A new or rotated key's secret is shown once.
 */
export function Tokens() {
  const { query } = useLocation();
  const account = query.get("serviceAccount") ?? "";
  // A new page per account, so a secret shown for one is never shown on another's page.
  return <TokensPage key={account} account={account} />;
}

function TokensPage({ account }: { account: string }) {
  useTitle(account ? `API keys of ${account}` : "API keys");
  const { me } = useSession();
  const mine = useAsync(
    () => api.get<{ tokens: Token[] }>("/tokens" + qs({ serviceAccount: account })),
    [account],
  );
  const all = useAsync(
    () =>
      me.admin && !account ? api.get<{ tokens: Token[] }>("/admin/tokens") : Promise.resolve({ tokens: [] }),
    [me.admin, account],
  );
  const accounts = me.serviceAccounts ?? [];
  const [name, setName] = useState("");
  const [repos, setRepos] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [expiry, setExpiry] = useState("default");
  const [secret, setSecret] = useState<{ name: string; secret: string }>();
  const reload = () => {
    mine.reload();
    all.reload();
  };
  const create = async () => {
    const body: Record<string, unknown> = { name, repositories: list(repos), readOnly };
    if (account) body.serviceAccount = account;
    if (expiry === "never") body.neverExpires = true;
    else if (expiry !== "default") body.expiresIn = `${Number(expiry) * 24}h`;
    const t = await api.post<Token>("/tokens", body);
    setSecret({ name: t.name, secret: t.secret ?? "" });
    setName("");
    reload();
  };
  // A new secret shows at the top of the page: bring it into view, from the form or a row's Rotate button.
  const secretBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (secret) secretBox.current?.scrollIntoView?.({ block: "start" });
  }, [secret]);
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
  return (
    <Page title={account ? `API keys of ${account}` : "API keys"}>
      {account ? (
        <p>
          Keys of the service account <strong>{account}</strong>. Members of its owner group manage them; each
          key has the account&apos;s permissions, narrowed by its scope. Use one as the password with the
          username <span className="mono">{account}</span>, or as a bearer token, in CI and on servers.{" "}
          <Link to="/tokens">Back to your keys</Link>.
        </p>
      ) : (
        <p>
          Use an API key as the password with your username, or as a bearer token, in build tools and scripts.
        </p>
      )}
      <Notice kind="error">{revoke.error || rotate.error}</Notice>
      <div ref={secretBox}>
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
      </div>
      <h2>{account ? "Keys" : "Your keys"}</h2>
      <Await state={mine}>
        {(d) => (
          <TokenTable
            tokens={d.tokens}
            caption={account ? `API keys of ${account}` : "Your API keys"}
            onRevoke={(t) => void revoke.run(t)}
            onRotate={(t) => void rotate.run(t)}
          />
        )}
      </Await>
      {/* Someone outside the owner group sees why in the error above, and no form. */}
      {!(account && mine.error) && (
        <>
          <h2>{account ? `Create a key for ${account}` : "Create a key"}</h2>
          <Form onSubmit={create} aria-label="Create a key">
            <div className="grid">
              <TextField
                label="Name"
                name="name"
                required
                autoComplete="off"
                hint="What uses it, e.g. ci-builds."
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <TextField
                label="Limit to repositories"
                hint={
                  account
                    ? "Comma separated; empty means all the service account can access."
                    : "Comma separated; empty means all you can access."
                }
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
              <Submit busyLabel="Creating…">Create key</Submit>
            </div>
          </Form>
        </>
      )}
      {!account && accounts.length > 0 && (
        <>
          <h2>Service accounts</h2>
          <p>
            {me.admin
              ? "As an admin you manage the keys of every service account."
              : "You manage the keys of these service accounts, as a member of their owner group."}
          </p>
          <ul>
            {accounts.map((a) => (
              <li key={a}>
                <Link to={`/tokens?serviceAccount=${encodeURIComponent(a)}`}>API keys of {a}</Link>
              </li>
            ))}
          </ul>
        </>
      )}
      {me.admin && !account && (
        <>
          <h2>All keys</h2>
          <Await state={all}>
            {(d) => (
              <TokenTable
                tokens={d.tokens}
                owner
                caption="All API keys"
                onRevoke={(t) => void revoke.run(t)}
              />
            )}
          </Await>
        </>
      )}
    </Page>
  );
}
