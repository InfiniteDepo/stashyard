// SPDX-License-Identifier: Apache-2.0

import { Fragment, useState } from "react";
import { api, apiPath, qs } from "../api";
import { Empty, Table } from "../components";
import { Form, InlineError, Submit, useFieldError, type FormErrors } from "../form";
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
  const save = async () => {
    const body: Record<string, string> = {};
    (rows ?? []).forEach((r) => (body[r.key] = r.value));
    await api.put(apiPath`/repositories/${repo}/properties` + qs({ path }), { properties: body });
    setRows(null);
    onSaved();
  };
  // The server's rules, keyed by the row's key input (key-0, key-1 …); "" is about the whole list.
  const validate = (): FormErrors =>
    Object.fromEntries(
      Object.entries(rows ? propertyErrors(rows) : {}).map(([i, m]) => [i === "" ? "" : `key-${i}`, m]),
    );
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
    <Form onSubmit={save} validate={validate} aria-label="Edit properties">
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
                <KeyInput i={i} value={r.key} onChange={(v) => set(i, "key", v)} />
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
        <Submit>Save</Submit>
        <button type="button" onClick={() => setRows(null)}>
          Cancel
        </button>
      </div>
    </Form>
  );
}

/** A property's key, with its error from the form. */
function KeyInput({ i, value, onChange }: { i: number; value: string; onChange: (v: string) => void }) {
  const name = `key-${i}`;
  const error = useFieldError(name);
  return (
    <>
      <input
        name={name}
        aria-label={`Key ${i + 1}`}
        value={value}
        required
        data-required-message={`Key ${i + 1} is required.`}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? name + "-err" : undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      <InlineError name={name} id={name + "-err"} />
    </>
  );
}
