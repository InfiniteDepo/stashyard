// SPDX-License-Identifier: Apache-2.0

import { Fragment, useState, type FormEvent } from "react";
import { api, apiPath, qs } from "../api";
import { Empty, Notice, Table } from "../components";
import { useAction } from "../hooks";
import { Link } from "../router";
import type { Artifact } from "../types";

/** The most properties one artifact may have, and the key format (as the server checks them). */
export const maxProperties = 64;
export const propertyKey = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

type Row = { key: string; value: string };

/** Problems with edited rows, by row index; "" for the set as a whole. */
export function propertyErrors(rows: Row[]): Partial<Record<number | "", string>> {
  const errs: Partial<Record<number | "", string>> = {};
  const seen = new Set<string>();
  rows.forEach((r, i) => {
    if (!propertyKey.test(r.key))
      errs[i] = "Keys are 1-128 letters, digits, '.', '_', ':' and '-', starting with a letter or digit.";
    else if (seen.has(r.key)) errs[i] = `${r.key} is listed twice.`;
    else if (new TextEncoder().encode(r.value).length > 1024) errs[i] = "Values are at most 1024 bytes.";
    seen.add(r.key);
  });
  if (rows.length > maxProperties) errs[""] = `An artifact has at most ${maxProperties} properties.`;
  return errs;
}

/** An artifact's properties, editable by users with annotate on its path. In a virtual repository they are shown
 * but edited in the member repository that stores the artifact. */
export function Properties({
  repo,
  path,
  artifact,
  editable,
  onSaved,
}: {
  repo: string;
  path: string;
  artifact: Artifact;
  editable: boolean;
  onSaved: () => void;
}) {
  const props = artifact.properties ?? {};
  const keys = Object.keys(props).sort();
  const [rows, setRows] = useState<Row[] | null>(null);
  const errs: Partial<Record<number | "", string>> = rows ? propertyErrors(rows) : {};
  const save = useAction(async (next: Row[]) => {
    const body: Record<string, string> = {};
    next.forEach((r) => (body[r.key] = r.value));
    await api.put(apiPath`/repositories/${repo}/properties` + qs({ path }), { properties: body });
    setRows(null);
    onSaved();
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (rows && Object.keys(errs).length === 0) void save.run(rows);
  };
  const set = (i: number, field: keyof Row, v: string) =>
    setRows((rs) => rs && rs.map((r, j) => (j === i ? { ...r, [field]: v } : r)));

  if (!rows)
    return (
      <>
        {keys.length === 0 ? (
          <Empty>No properties.</Empty>
        ) : (
          <dl className="props">
            {keys.map((k) => (
              <Fragment key={k}>
                <dt>{k}</dt>
                <dd>
                  <Link
                    to={"/search" + qs({ property: `${k}=${props[k]}` })}
                    title="Find artifacts with this property"
                  >
                    {props[k] || <em>(empty)</em>}
                  </Link>
                </dd>
              </Fragment>
            ))}
          </dl>
        )}
        {editable && (
          <div className="actions">
            <button
              type="button"
              onClick={() => setRows(keys.map((k) => ({ key: k, value: props[k] ?? "" })))}
            >
              Edit properties
            </button>
          </div>
        )}
      </>
    );
  return (
    <form onSubmit={submit} aria-label="Edit properties">
      <Notice kind="error">{save.error || errs[""]}</Notice>
      <Table caption="Properties">
        <thead>
          <tr>
            <th>Key</th>
            <th>Value</th>
            <th>
              <span className="visually-hidden">Remove</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td>
                <input
                  aria-label={`Key ${i + 1}`}
                  value={r.key}
                  required
                  maxLength={128}
                  aria-invalid={errs[i] ? true : undefined}
                  onChange={(e) => set(i, "key", e.target.value)}
                />
                {errs[i] && <small className="field-error">{errs[i]}</small>}
              </td>
              <td>
                <input
                  aria-label={`Value ${i + 1}`}
                  value={r.value}
                  onChange={(e) => set(i, "value", e.target.value)}
                />
              </td>
              <td>
                <button
                  type="button"
                  aria-label={`Remove ${r.key || "property " + (i + 1)}`}
                  onClick={() => setRows(rows.filter((_, j) => j !== i))}
                >
                  Remove
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
      <div className="actions">
        <button
          type="button"
          disabled={rows.length >= maxProperties}
          onClick={() => setRows([...rows, { key: "", value: "" }])}
        >
          Add property
        </button>
        <button type="submit" className="primary" disabled={save.busy || Object.keys(errs).length > 0}>
          Save
        </button>
        <button type="button" onClick={() => setRows(null)}>
          Cancel
        </button>
      </div>
    </form>
  );
}
