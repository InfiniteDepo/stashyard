// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { apiPath, api } from "../api";
import { Await, Field, Notice, Page, TextField, confirmed } from "../components";
import { DataTable } from "../DataTable";
import { list } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, navigate } from "../router";
import type { Group } from "../types";

export function Groups() {
  useTitle("Groups");
  const groups = useAsync(() => api.get<{ groups: Group[] }>("/groups"), []);
  const [name, setName] = useState("");
  const create = useAction(async () => {
    await api.post("/groups", { name, description: "", externalNames: [], members: [] });
    navigate(`/groups/${name}`);
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void create.run();
  };
  return (
    <Page title="Groups">
      <DataTable
        caption="Groups"
        rows={groups.data?.groups}
        error={groups.error}
        onRetry={groups.reload}
        rowKey={(g) => g.name}
        noun={["group", "groups"]}
        empty="No groups yet."
        initialSort={{ key: "name" }}
        columns={[
          {
            key: "name",
            header: "Name",
            sort: (g) => g.name,
            cell: (g) => (
              <>
                <Link to={`/groups/${g.name}`}>{g.name}</Link>
                {g.description && <div className="muted">{g.description}</div>}
              </>
            ),
          },
          {
            key: "members",
            header: "Members",
            num: true,
            sort: (g) => g.members.length + (g.ssoMembers?.length ?? 0),
            cell: (g) => g.members.length + (g.ssoMembers?.length ?? 0),
          },
          {
            key: "sso",
            header: "From single sign-on",
            hideWhenEmpty: true,
            sort: (g) => g.externalNames.join(", "),
            cell: (g) => g.externalNames.join(", "),
          },
        ]}
      />
      <h2>Add a group</h2>
      <Notice kind="error">{create.error}</Notice>
      <form className="toolbar" onSubmit={submit}>
        <TextField label="Group name" required value={name} onChange={(e) => setName(e.target.value)} />
        <button type="submit" className="primary" disabled={create.busy}>
          Add group
        </button>
      </form>
    </Page>
  );
}

export function GroupPage({ name }: { name: string }) {
  useTitle(name);
  const g = useAsync(() => api.get<Group>(apiPath`/groups/${name}`), [name]);
  return <Await state={g}>{(x) => <GroupForm g={x} reload={g.reload} />}</Await>;
}

function GroupForm({ g, reload }: { g: Group; reload: () => void }) {
  const [description, setDescription] = useState(g.description);
  const [members, setMembers] = useState(g.members.join("\n"));
  const [external, setExternal] = useState(g.externalNames.join("\n"));
  const [lifetime, setLifetime] = useState(lifetimeText(g.tokenMaxLifetime));
  const [defLifetime, setDefLifetime] = useState(lifetimeText(g.tokenDefaultLifetime));
  const [msg, setMsg] = useState<string>();
  const save = useAction(async () => {
    const body: Partial<Group> = {
      name: g.name,
      description,
      members: list(members),
      externalNames: list(external),
    };
    if (lifetime.trim()) body.tokenMaxLifetime = lifetime.trim();
    if (defLifetime.trim()) body.tokenDefaultLifetime = defLifetime.trim();
    await api.put(apiPath`/groups/${g.name}`, body);
    setMsg("Saved.");
    reload();
  });
  const remove = useAction(async () => {
    await api.del(apiPath`/groups/${g.name}`);
    navigate("/groups");
  });
  return (
    <Page title={g.name}>
      <Notice kind="error">{save.error || remove.error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
      >
        <TextField label="Description" value={description} onChange={(e) => setDescription(e.target.value)} />
        <div className="grid">
          <Field label="Members" hint="Usernames, one per line.">
            {(p) => <textarea {...p} value={members} onChange={(e) => setMembers(e.target.value)} />}
          </Field>
          <Field
            label="Single sign-on group names"
            hint="Group names or ids in OIDC, SAML or LDAP claims that map to this group."
          >
            {(p) => <textarea {...p} value={external} onChange={(e) => setExternal(e.target.value)} />}
          </Field>
        </div>
        <div className="grid">
          <TextField
            label="Maximum API key lifetime for members"
            placeholder="90d"
            hint="Days (90d) or a duration (2160h). Empty uses the server-wide maximum. A member of several groups gets the largest."
            value={lifetime}
            onChange={(e) => setLifetime(e.target.value)}
          />
          <TextField
            label="Default API key lifetime for members"
            placeholder="30d"
            hint="For keys created without an expiry. Empty uses the server-wide default. Never more than the member's maximum."
            value={defLifetime}
            onChange={(e) => setDefLifetime(e.target.value)}
          />
        </div>
        {g.ssoMembers && g.ssoMembers.length > 0 && (
          <p>Members from single sign-on: {g.ssoMembers.join(", ")}.</p>
        )}
        <div className="actions">
          <button type="submit" className="primary" disabled={save.busy}>
            Save
          </button>
        </div>
      </form>
      <h2>Delete group</h2>
      <button
        type="button"
        className="danger"
        disabled={remove.busy}
        onClick={() => confirmed(`Delete group ${g.name}?`) && void remove.run()}
      >
        Delete {g.name}
      </button>
    </Page>
  );
}

/** Shows a lifetime from the API ("720h0m0s") in days when it is a whole number of days ("30d"). */
export function lifetimeText(v?: string): string {
  if (!v) return "";
  const m = /^(\d+)h0m0s$/.exec(v);
  if (m && Number(m[1]) % 24 === 0) return `${Number(m[1]) / 24}d`;
  return v;
}
