// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { apiPath, api } from "../api";
import { Badge } from "../chips";
import { Await, Check, Empty, Notice, Page, SelectField, Table, TextField, confirmed } from "../components";
import { DataTable } from "../DataTable";
import { date, relative } from "../format";
import { ActionError, Form, Submit, SubmitStatus } from "../form";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, navigate } from "../router";
import type { Group, User } from "../types";

export function Users() {
  useTitle("Users");
  const users = useAsync(() => api.get<{ users: User[] }>("/users"), []);
  const groups = useAsync(() => api.get<{ groups: Group[] }>("/groups"), []);
  const [n, setN] = useState({
    username: "",
    displayName: "",
    email: "",
    password: "",
    admin: false,
    kind: "user",
    ownerGroup: "",
  });
  const create = async () => {
    const body: Record<string, unknown> = { ...n };
    if (n.kind === "service") delete body.password;
    else delete body.ownerGroup;
    await api.post("/users", body);
    navigate(`/users/${n.username}`);
  };
  return (
    <Page title="Users">
      <DataTable
        caption="Users"
        rows={users.data?.users}
        error={users.error}
        onRetry={users.reload}
        rowKey={(u) => u.username}
        noun={["user", "users"]}
        initialSort={{ key: "username" }}
        columns={[
          {
            key: "username",
            header: "Username",
            sort: (u) => u.username,
            cell: (u) => (
              <>
                <Link to={`/users/${u.username}`}>{u.username}</Link>{" "}
                {u.admin && (
                  <Badge tone="accent" icon="shield">
                    admin
                  </Badge>
                )}{" "}
                {u.disabled && (
                  <Badge tone="danger" icon="lock">
                    disabled
                  </Badge>
                )}{" "}
                {u.kind === "service" && (
                  <Badge tone="info" icon="bot">
                    service
                  </Badge>
                )}
              </>
            ),
          },
          { key: "name", header: "Name", sort: (u) => u.displayName, cell: (u) => u.displayName },
          { key: "source", header: "Source", sort: (u) => u.source, cell: (u) => u.source },
          {
            key: "groups",
            header: "Groups",
            hideWhenEmpty: true,
            sort: (u) => u.groups.join(", "),
            cell: (u) => u.groups.join(", "),
          },
          {
            key: "login",
            header: "Last sign-in",
            optional: true,
            date: true,
            sort: (u) => u.lastLoginAt,
            cell: (u) => relative(u.lastLoginAt),
          },
        ]}
      />
      <h2>Add a user</h2>
      <Form onSubmit={create} aria-label="Add a user">
        <div className="grid">
          <SelectField
            label="Account type"
            value={n.kind}
            onChange={(e) => setN({ ...n, kind: e.target.value })}
            options={[
              ["user", "Person"],
              ["service", "Service account (API keys only)"],
            ]}
          />
          <TextField
            label="Username"
            name="username"
            required
            autoComplete="off"
            spellCheck={false}
            value={n.username}
            onChange={(e) => setN({ ...n, username: e.target.value })}
          />
          <TextField
            label="Display name"
            value={n.displayName}
            onChange={(e) => setN({ ...n, displayName: e.target.value })}
          />
          <TextField
            label="Email"
            type="email"
            value={n.email}
            onChange={(e) => setN({ ...n, email: e.target.value })}
          />
          {n.kind === "user" ? (
            <TextField
              label="Initial password"
              name="password"
              type="password"
              autoComplete="new-password"
              minLength={12}
              hint="At least 12 characters. Leave empty for single sign-on only."
              value={n.password}
              onChange={(e) => setN({ ...n, password: e.target.value })}
            />
          ) : (
            <SelectField
              label="Owner group"
              name="ownerGroup"
              hint="Members of this group manage the account's API keys."
              value={n.ownerGroup}
              required
              requiredMessage="Owner group is required for a service account: its members manage the account's API keys."
              onChange={(e) => setN({ ...n, ownerGroup: e.target.value })}
              options={[["", "Choose a group…"], ...(groups.data?.groups ?? []).map((g) => g.name)]}
            />
          )}
        </div>
        {n.kind === "user" && (
          <Check
            label="Administrator"
            checked={n.admin}
            onChange={(e) => setN({ ...n, admin: e.target.checked })}
          />
        )}
        <div className="actions">
          <Submit busyLabel="Adding…">Add user</Submit>
        </div>
      </Form>
    </Page>
  );
}

interface PermissionView {
  repositories: {
    repository: string;
    actions: string[];
    reasons: { target: string; via: string; paths?: string[] }[];
  }[];
}

export function UserPage({ name }: { name: string }) {
  useTitle(name);
  const user = useAsync(() => api.get<User>(apiPath`/users/${name}`), [name]);
  const perms = useAsync(() => api.get<PermissionView>(apiPath`/users/${name}/permissions`), [name]);
  return <Await state={user}>{(u) => <UserView u={u} perms={perms.data} reload={user.reload} />}</Await>;
}

function UserView({ u, perms, reload }: { u: User; perms?: PermissionView; reload: () => void }) {
  const [displayName, setDisplayName] = useState(u.displayName);
  const [email, setEmail] = useState(u.email);
  const [admin, setAdmin] = useState(u.admin);
  const [disabled, setDisabled] = useState(u.disabled);
  const [password, setPassword] = useState("");
  const [saved, setSaved] = useState(false);
  const [pwSet, setPwSet] = useState(false);
  const [warnings, setWarnings] = useState<string[]>([]);
  const save = async () => {
    setSaved(false);
    const r = await api.patch<User & { warnings?: string[] }>(apiPath`/users/${u.username}`, {
      displayName,
      email,
      admin,
      disabled,
    });
    setWarnings(r.warnings ?? []);
    setDisabled(r.disabled);
    setSaved(true);
    reload();
  };
  const setPw = async () => {
    setPwSet(false);
    await api.put(apiPath`/users/${u.username}/password`, { password });
    setPassword("");
    setPwSet(true);
  };
  const remove = useAction(async () => {
    await api.del(apiPath`/users/${u.username}`);
    navigate("/users");
  });
  return (
    <Page title={u.username}>
      {warnings.map((w) => (
        <Notice key={w}>{w}</Notice>
      ))}
      {u.scim && <SCIMStatus scim={u.scim} disabled={u.disabled} />}
      <p>
        {u.kind === "service" ? (
          <>
            Service account owned by{" "}
            <Link to={`/groups/${encodeURIComponent(u.ownerGroup ?? "")}`}>{u.ownerGroup}</Link>: members of
            the group manage its{" "}
            <Link to={`/tokens?serviceAccount=${encodeURIComponent(u.username)}`}>API keys</Link>.
          </>
        ) : (
          `Signs in with ${u.source}.`
        )}{" "}
        Groups:{" "}
        {u.groups.length
          ? u.groups.map((g, i) => (
              <span key={g}>
                {i > 0 && ", "}
                <Link to={`/groups/${g}`}>{g}</Link>
              </span>
            ))
          : "none"}
        .
      </p>
      <Form onSubmit={save} aria-label={`Edit ${u.username}`}>
        <div className="grid">
          <TextField
            label="Display name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
          />
          <TextField label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <Check label="Administrator" checked={admin} onChange={(e) => setAdmin(e.target.checked)} />
        <Check
          label="Disabled"
          hint="Disabled users cannot sign in and their API keys stop working."
          checked={disabled}
          onChange={(e) => setDisabled(e.target.checked)}
        />
        <div className="actions">
          <Submit>Save</Submit>
          <SubmitStatus>{saved && "Saved."}</SubmitStatus>
        </div>
      </Form>
      {u.source === "local" && u.kind !== "service" && (
        <>
          <h2>Set password</h2>
          <Form className="toolbar" onSubmit={setPw} aria-label="Set password">
            <TextField
              label="New password"
              type="password"
              autoComplete="new-password"
              required
              minLength={12}
              value={password}
              onChange={(e) => {
                setPwSet(false);
                setPassword(e.target.value);
              }}
            />
            <Submit className="" busyLabel="Setting…">
              Set password
            </Submit>
            <SubmitStatus>{pwSet && "Password set."}</SubmitStatus>
          </Form>
        </>
      )}
      <h2>Effective permissions</h2>
      {!perms ? null : perms.repositories.length === 0 ? (
        <Empty>No access to any repository.</Empty>
      ) : (
        <Table caption={`Permissions of ${u.username}`}>
          <thead>
            <tr>
              <th>Repository</th>
              <th>Actions</th>
              <th>Granted by</th>
            </tr>
          </thead>
          <tbody>
            {perms.repositories.map((r) => (
              <tr key={r.repository}>
                <td>{r.repository}</td>
                <td>{r.actions.join(", ")}</td>
                <td>
                  {(r.reasons ?? [])
                    .map((x) => `${x.target} (${x.via}${x.paths ? ": " + x.paths.join(", ") : ""})`)
                    .join("; ") || (u.admin ? "administrator" : "anonymous read")}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <h2>Delete user</h2>
      <button
        type="button"
        className="danger"
        disabled={remove.busy}
        onClick={() => confirmed(`Delete user ${u.username}?`) && void remove.run()}
      >
        Delete {u.username}
      </button>
      <ActionError>{remove.error}</ActionError>
    </Page>
  );
}

/** What the identity provider's SCIM client did to the user, and what enabling them does. */
export function SCIMStatus({ scim, disabled }: { scim: NonNullable<User["scim"]>; disabled: boolean }) {
  return (
    <>
      <p>
        Provisioned by the identity provider {scim.provider} (SCIM) as {scim.userName}.
        {scim.deletedAt
          ? ` Deleted by the identity provider ${relative(scim.deletedAt)}: their API keys were revoked.`
          : scim.disabledAt && disabled
            ? ` Disabled by the identity provider ${relative(scim.disabledAt)}: enabling them here, or the identity provider setting them active again, enables them.`
            : ""}
      </p>
      {scim.inactiveRequestedAt && disabled && (
        <Notice>
          The identity provider deactivated this user (SCIM active=false) on {date(scim.inactiveRequestedAt)},
          while they were disabled here. Enabling them applies that deactivation instead: they stay disabled,
          now by the identity provider, until it sets them active again. Enable them a second time to override
          it. The only enabled administrator is always enabled.
        </Notice>
      )}
    </>
  );
}
