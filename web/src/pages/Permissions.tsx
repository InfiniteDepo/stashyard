// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { apiPath, api } from "../api";
import { Await, Field, Page, SelectField, TextField, confirmed } from "../components";
import { DataTable } from "../DataTable";
import { list } from "../format";
import { ActionError, Form, InlineError, Submit, SubmitStatus, type FormErrors } from "../form";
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
        A permission target grants users and groups actions on repositories, optionally limited to some paths,
        and on builds by name: read, deploy (record), annotate (promote), delete and manage. Manage implies
        every action; any action implies read.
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
          {
            key: "paths",
            header: "Paths",
            cell: (t) => (t.repositories.length ? t.paths?.join(", ") || "all" : ""),
          },
          { key: "builds", header: "Builds", cell: (t) => t.builds?.join(", ") ?? "" },
          {
            key: "grants",
            header: "Grants",
            cell: (t) => t.grants.map((g) => `${grantee(g)}: ${g.actions.join(", ")}`).join("; "),
          },
        ]}
      />
    </Page>
  );
}

function grantee(g: Grant): string {
  if (g.everyone) return "everyone signed in";
  return g.user ?? "group " + g.group;
}

export function PermissionPage({ name }: { name: string }) {
  useTitle(name === "new" ? "Add permission target" : name);
  const t = useAsync(
    () =>
      name === "new"
        ? Promise.resolve<PermissionTarget>({ name: "", repositories: [], paths: [], builds: [], grants: [] })
        : api.get<PermissionTarget>(apiPath`/permissions/${name}`),
    [name],
  );
  return <Await state={t}>{(x) => <TargetForm t={x} isNew={name === "new"} reload={t.reload} />}</Await>;
}

interface GrantDraft {
  type: "user" | "group" | "everyone";
  who: string;
  actions: Action[];
}

function TargetForm({ t, isNew, reload }: { t: PermissionTarget; isNew: boolean; reload: () => void }) {
  const [name, setName] = useState(t.name);
  const [repos, setRepos] = useState(t.repositories.join(", "));
  const [paths, setPaths] = useState((t.paths ?? []).join("\n"));
  const [buildNames, setBuildNames] = useState((t.builds ?? []).join(", "));
  const [grants, setGrants] = useState<GrantDraft[]>(
    t.grants.map((g) => ({
      type: g.everyone ? "everyone" : g.user ? "user" : "group",
      who: g.user ?? g.group ?? "",
      actions: g.actions,
    })),
  );
  const [saved, setSaved] = useState(false);
  const body = (): PermissionTarget => ({
    name,
    repositories: list(repos),
    paths: list(paths),
    builds: list(buildNames),
    grants: grants
      .filter((g) => g.type === "everyone" || g.who.trim())
      .map((g): Grant => {
        if (g.type === "everyone") return { everyone: true, actions: g.actions };
        return g.type === "user"
          ? { user: g.who.trim(), actions: g.actions }
          : { group: g.who.trim(), actions: g.actions };
      }),
  });
  const save = async () => {
    setSaved(false);
    if (isNew) {
      await api.post("/permissions", body());
      navigate(`/permissions/${name}`);
    } else {
      await api.put(apiPath`/permissions/${t.name}`, body());
      setSaved(true);
      reload();
    }
  };
  const validate = (): FormErrors =>
    Object.fromEntries(
      grants.map((g, i) => [
        `grant-${i}-actions`,
        g.actions.length === 0 ? `Grant ${i + 1} has no actions: choose at least one.` : undefined,
      ]),
    );
  const remove = useAction(async () => {
    await api.del(apiPath`/permissions/${t.name}`);
    navigate("/permissions");
  });
  const setGrant = (i: number, g: GrantDraft) => setGrants(grants.map((x, j) => (j === i ? g : x)));
  return (
    <Page title={isNew ? "Add permission target" : t.name}>
      <Form
        onSubmit={save}
        validate={validate}
        aria-label={isNew ? "Add permission target" : `Edit ${t.name}`}
      >
        <div className="grid">
          <TextField
            label="Name"
            name="name"
            required
            autoComplete="off"
            disabled={!isNew}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <TextField
            label="Repositories"
            name="repositories"
            hint="Names or patterns, comma separated: * for all, libs-* for a prefix. Empty for builds only."
            value={repos}
            onChange={(e) => setRepos(e.target.value)}
          />
          <TextField
            label="Builds"
            name="builds"
            hint="Build names or patterns, comma separated: ** for all, app-* for a prefix. Optional."
            value={buildNames}
            onChange={(e) => setBuildNames(e.target.value)}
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
                options={["user", "group", "everyone"]}
              />
              {g.type !== "everyone" && (
                <TextField
                  label={g.type === "user" ? "Username" : "Group name"}
                  required
                  value={g.who}
                  onChange={(e) => setGrant(i, { ...g, who: e.target.value })}
                />
              )}
            </div>
            <fieldset>
              <legend>Actions</legend>
              <div className="actions">
                {actions.map((a, k) => (
                  <label key={a} className="check">
                    <input
                      type="checkbox"
                      name={k === 0 ? `grant-${i}-actions` : undefined}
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
              <InlineError name={`grant-${i}-actions`} />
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
          <Submit>{isNew ? "Add permission target" : "Save"}</Submit>
          <SubmitStatus>{saved && "Saved."}</SubmitStatus>
        </div>
      </Form>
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
          <ActionError>{remove.error}</ActionError>
        </>
      )}
    </Page>
  );
}
