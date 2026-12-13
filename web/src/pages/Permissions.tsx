// SPDX-License-Identifier: Apache-2.0

import { useState, type FormEvent } from "react";
import { apiPath, api } from "../api";
import { Await, Field, Notice, Page, SelectField, TextField, confirmed } from "../components";
import { DataTable } from "../DataTable";
import { list } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, navigate } from "../router";
import { actions, type Action, type Grant, type PermissionTarget } from "../types";

export function Permissions() {
  useTitle("Permissions");
  const targets = useAsync(() => api.get<{ permissions: PermissionTarget[] }>("/permissions"), []);
  return (
    <Page
      title="Permission targets"
      actions={
        <Link className="button primary" to="/permissions/new">
          Add permission target
        </Link>
      }
    >
      <p>
        A permission target grants users and groups actions on repositories, optionally limited to some paths.
        Manage implies every action; any action implies read.
      </p>
      <DataTable
        caption="Permission targets"
        rows={targets.data?.permissions}
        error={targets.error}
        onRetry={targets.reload}
        rowKey={(t) => t.name}
        noun={["permission target", "permission targets"]}
        empty="No permission targets yet."
        initialSort={{ key: "name" }}
        columns={[
          {
            key: "name",
            header: "Name",
            sort: (t) => t.name,
            cell: (t) => <Link to={`/permissions/${t.name}`}>{t.name}</Link>,
          },
          {
            key: "repositories",
            header: "Repositories",
            sort: (t) => t.repositories.join(", "),
            cell: (t) => t.repositories.join(", "),
          },
          { key: "paths", header: "Paths", cell: (t) => t.paths?.join(", ") || "all" },
          {
            key: "grants",
            header: "Grants",
            cell: (t) =>
              t.grants.map((g) => `${g.user ?? "group " + g.group}: ${g.actions.join(", ")}`).join("; "),
          },
        ]}
      />
    </Page>
  );
}

export function PermissionPage({ name }: { name: string }) {
  useTitle(name === "new" ? "Add permission target" : name);
  const t = useAsync(
    () =>
      name === "new"
        ? Promise.resolve<PermissionTarget>({ name: "", repositories: [], paths: [], grants: [] })
        : api.get<PermissionTarget>(apiPath`/permissions/${name}`),
    [name],
  );
  return <Await state={t}>{(x) => <TargetForm t={x} isNew={name === "new"} reload={t.reload} />}</Await>;
}

interface GrantDraft {
  type: "user" | "group";
  who: string;
  actions: Action[];
}

function TargetForm({ t, isNew, reload }: { t: PermissionTarget; isNew: boolean; reload: () => void }) {
  const [name, setName] = useState(t.name);
  const [repos, setRepos] = useState(t.repositories.join(", "));
  const [paths, setPaths] = useState((t.paths ?? []).join("\n"));
  const [grants, setGrants] = useState<GrantDraft[]>(
    t.grants.map((g) => ({
      type: g.user ? "user" : "group",
      who: g.user ?? g.group ?? "",
      actions: g.actions,
    })),
  );
  const [msg, setMsg] = useState<string>();
  const body = (): PermissionTarget => ({
    name,
    repositories: list(repos),
    paths: list(paths),
    grants: grants
      .filter((g) => g.who.trim())
      .map((g): Grant =>
        g.type === "user"
          ? { user: g.who.trim(), actions: g.actions }
          : { group: g.who.trim(), actions: g.actions },
      ),
  });
  const save = useAction(async () => {
    if (isNew) {
      await api.post("/permissions", body());
      navigate(`/permissions/${name}`);
    } else {
      await api.put(apiPath`/permissions/${t.name}`, body());
      setMsg("Saved.");
      reload();
    }
  });
  const remove = useAction(async () => {
    await api.del(apiPath`/permissions/${t.name}`);
    navigate("/permissions");
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void save.run();
  };
  const setGrant = (i: number, g: GrantDraft) => setGrants(grants.map((x, j) => (j === i ? g : x)));
  return (
    <Page title={isNew ? "Add permission target" : t.name}>
      <Notice kind="error">{save.error || remove.error}</Notice>
      {msg && <Notice kind="success">{msg}</Notice>}
      <form onSubmit={submit}>
        <div className="grid">
          <TextField
            label="Name"
            required
            disabled={!isNew}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <TextField
            label="Repositories"
            required
            hint="Names or patterns, comma separated: * for all, libs-* for a prefix."
            value={repos}
            onChange={(e) => setRepos(e.target.value)}
          />
        </div>
        <Field label="Paths" hint="Optional, one pattern per line (team-a/**). Empty means every path.">
          {(p) => <textarea {...p} value={paths} onChange={(e) => setPaths(e.target.value)} />}
        </Field>
        <h2>Grants</h2>
        {grants.map((g, i) => (
          <fieldset key={i}>
            <legend>Grant {i + 1}</legend>
            <div className="grid">
              <SelectField
                label="To a"
                value={g.type}
                onChange={(e) => setGrant(i, { ...g, type: e.target.value as GrantDraft["type"] })}
                options={["user", "group"]}
              />
              <TextField
                label={g.type === "user" ? "Username" : "Group name"}
                required
                value={g.who}
                onChange={(e) => setGrant(i, { ...g, who: e.target.value })}
              />
            </div>
            <fieldset>
              <legend>Actions</legend>
              <div className="actions">
                {actions.map((a) => (
                  <label key={a} className="check">
                    <input
                      type="checkbox"
                      checked={g.actions.includes(a)}
                      onChange={(e) =>
                        setGrant(i, {
                          ...g,
                          actions: e.target.checked ? [...g.actions, a] : g.actions.filter((x) => x !== a),
                        })
                      }
                    />
                    {a === "deploy" ? "deploy (upload)" : a}
                  </label>
                ))}
              </div>
            </fieldset>
            <button type="button" onClick={() => setGrants(grants.filter((_, j) => j !== i))}>
              Remove grant {i + 1}
            </button>
          </fieldset>
        ))}
        <p>
          <button
            type="button"
            onClick={() => setGrants([...grants, { type: "user", who: "", actions: ["read"] }])}
          >
            Add grant
          </button>
        </p>
        <div className="actions">
          <button type="submit" className="primary" disabled={save.busy}>
            {isNew ? "Add permission target" : "Save"}
          </button>
        </div>
      </form>
      {!isNew && (
        <>
          <h2>Delete permission target</h2>
          <button
            type="button"
            className="danger"
            disabled={remove.busy}
            onClick={() => confirmed(`Delete ${t.name}?`) && void remove.run()}
          >
            Delete {t.name}
          </button>
        </>
      )}
    </Page>
  );
}
