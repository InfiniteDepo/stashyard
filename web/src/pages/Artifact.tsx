// SPDX-License-Identifier: Apache-2.0

import { apiPath, api, artifactURL, qs, request } from "../api";
import { Badge, SeverityChip } from "../chips";
import { Await, Empty, Notice, Page, Table, confirmed } from "../components";
import { bytes, date, purlScopes, relative } from "../format";
import { useAction, useAsync, useTitle } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { Artifact, Decision, Repository } from "../types";
import { crumbs } from "./Browse";
import { Properties } from "./Properties";
import { maliciousIds, requestLink } from "./Security";

export function ArtifactPage({ name }: { name: string }) {
  const { query } = useLocation();
  const path = query.get("path") ?? "";
  useTitle(path);
  const rp = useAsync(() => api.get<Repository>(apiPath`/repositories/${name}`), [name]);
  const art = useAsync(
    () => api.get<Artifact>(apiPath`/repositories/${name}/artifact` + qs({ path })),
    [name, path],
  );
  const scan = useAsync(
    () => api.get<Decision>(apiPath`/repositories/${name}/vulnerabilities/check` + qs({ path })),
    [name, path],
  );
  const hold = useAction(async (on: boolean) => {
    await request(on ? "PUT" : "DELETE", apiPath`/repositories/${name}/legal-hold` + qs({ path }));
    art.reload();
  });
  const remove = useAction(async (format: string) => {
    const res = await fetch(artifactURL(format, name, path), {
      method: "DELETE",
      headers: { "X-Stashyard-Request": "1" },
      credentials: "same-origin",
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(body.error ?? `${res.status} ${res.statusText}`);
    }
    const folder = path.includes("/") ? path.slice(0, path.lastIndexOf("/") + 1) : "";
    navigate(`/repositories/${name}${folder ? "?path=" + encodeURIComponent(folder) : ""}`);
  });

  const folder = path.includes("/") ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  return (
    <Page title={path.split("/").pop() || path}>
      <nav aria-label="Folder" className="breadcrumbs">
        <ol>
          <li>
            <Link to={`/repositories/${name}`}>{name}</Link>
          </li>
          {crumbs(folder).map((c) => (
            <li key={c.path}>
              <Link to={`/repositories/${name}?path=${encodeURIComponent(c.path)}`}>{c.name}</Link>
            </li>
          ))}
        </ol>
      </nav>
      <Await state={art}>
        {(a) => (
          <>
            <Notice kind="error">{hold.error || remove.error}</Notice>
            {a.legalHold && (
              <Notice>
                This artifact is under <strong>legal hold</strong>: it cannot be deleted, overwritten or
                cleaned up.
              </Notice>
            )}
            <div className="actions">
              {rp.data && (
                <a className="button primary" href={artifactURL(rp.data.format, name, path)} download>
                  Download
                </a>
              )}
              <button type="button" disabled={hold.busy} onClick={() => void hold.run(!a.legalHold)}>
                {a.legalHold ? "Release legal hold" : "Place legal hold"}
              </button>
              {rp.data && !a.legalHold && (
                <button
                  type="button"
                  className="danger"
                  disabled={remove.busy}
                  onClick={() =>
                    confirmed(`Delete ${path}?`) && void remove.run(rp.data?.format ?? "generic")
                  }
                >
                  Delete
                </button>
              )}
            </div>
            <h2>Details</h2>
            <dl className="props">
              <dt>Path</dt>
              <dd>
                <code>{a.path}</code>
              </dd>
              <dt>Size</dt>
              <dd>{bytes(a.size)}</dd>
              <dt>Digest</dt>
              <dd>
                <code>{a.digest}</code>
              </dd>
              <dt>Content type</dt>
              <dd>{a.contentType}</dd>
              {a.purl && (
                <>
                  <dt>Package</dt>
                  <dd>
                    <code>{a.purl}</code>
                  </dd>
                  {/* A virtual repository's SBOM covers only what it stores itself: link from the member. */}
                  {rp.data && rp.data.kind !== "virtual" && (
                    <>
                      <dt>SBOM</dt>
                      <dd>
                        <SBOMLinks repo={name} purl={a.purl} />
                      </dd>
                    </>
                  )}
                </>
              )}
              {a.licenses && (
                <>
                  <dt>Licenses</dt>
                  <dd>{a.licenses.join(", ")}</dd>
                </>
              )}
              <dt>Uploaded</dt>
              <dd>
                {date(a.createdAt)}
                {a.uploadedBy ? ` by ${a.uploadedBy}` : ""}
              </dd>
              <dt>Last changed</dt>
              <dd>{date(a.updatedAt)}</dd>
              {a.publishedAt && (
                <>
                  <dt>Published upstream</dt>
                  <dd>{date(a.publishedAt)}</dd>
                </>
              )}
              <dt>Downloads</dt>
              <dd>
                {a.downloadCount.toLocaleString()}, last {relative(a.lastDownloadedAt)}
              </dd>
            </dl>
            <h2>Properties</h2>
            <Properties
              repo={name}
              path={path}
              artifact={a}
              editable={!!rp.data && rp.data.kind !== "virtual"}
              onSaved={art.reload}
            />
            {a.metadata && Object.keys(a.metadata).length > 0 && (
              <>
                <h2>Metadata</h2>
                <pre>
                  <code>{JSON.stringify(a.metadata, null, 2)}</code>
                </pre>
              </>
            )}
          </>
        )}
      </Await>
      <h2>Scan results</h2>
      <Await state={scan}>
        {(d) => (
          <>
            <p>
              {d.blocked ? (
                <Badge tone="danger" icon="shield-exclamation-point">
                  blocked
                </Badge>
              ) : d.failed ? (
                <Badge tone="warning" icon="triangle-exclamation-point">
                  fails the policy
                </Badge>
              ) : (
                <Badge tone="success" icon="shield-check">
                  passes the policy
                </Badge>
              )}{" "}
              Policy mode: {d.mode}.{" "}
              {(d.failed || (d.findings?.length ?? 0) > 0) && (
                <Link to={requestLink(name, d, art.data?.digest)}>Request an exception</Link>
              )}
            </p>
            {(d.violations ?? []).map((v) => (
              <Notice key={v.rule} kind={v.exception ? "info" : "error"}>
                {v.rule}: {v.message}
                {v.exception ? ` (accepted by exception ${v.exception})` : ""}
              </Notice>
            ))}
            {!d.findings || d.findings.length === 0 ? (
              <Empty>No known vulnerabilities.</Empty>
            ) : (
              <Table caption="Vulnerabilities">
                <thead>
                  <tr>
                    <th>Advisory</th>
                    <th>Severity</th>
                    <th>Fixed in</th>
                    <th>Counts</th>
                  </tr>
                </thead>
                <tbody>
                  {d.findings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <strong>{f.id}</strong>
                        {f.summary && <div>{f.summary}</div>}
                        {f.aliases && <div className="muted">{f.aliases.join(", ")}</div>}
                        {f.sources && f.sources.length > 0 && (
                          <div className="muted">
                            Source:{" "}
                            {f.sources.map((s, i) => (
                              <span key={s.url + s.name}>
                                {i > 0 && ", "}
                                <a href={s.url} target="_blank" rel="noopener noreferrer">
                                  {s.name}
                                </a>
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <SeverityChip severity={f.severity} />
                        {f.severitySource && <div className="muted">rated by {f.severitySource}</div>}
                        {f.malicious && (
                          <>
                            {" "}
                            <Badge
                              tone="danger"
                              icon="shield-exclamation-point"
                              title="A known malicious package: only an administrator can accept it"
                            >
                              malicious {maliciousIds(f).join(", ")}
                            </Badge>
                          </>
                        )}
                      </td>
                      <td>{f.fixed?.join(", ") || "no fix known"}</td>
                      <td>
                        {f.counted ? "yes" : f.exception ? `accepted (exception ${f.exception})` : "no"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </>
        )}
      </Await>
    </Page>
  );
}

/** Links to the SBOM of an artifact's package version and of every version of the package. */
function SBOMLinks({ repo, purl }: { repo: string; purl: string }) {
  const { pkg, version } = purlScopes(purl);
  const href = (p: string, format: string) =>
    apiPath`/repositories/${repo}/sbom` + qs({ package: p, format });
  const scopes: [string, string][] = version
    ? [
        ["this version", version],
        ["all versions", pkg],
      ]
    : [["this package", pkg]];
  return (
    <ul className="inline">
      {scopes.map(([label, p]) => (
        <li key={label}>
          {label}: <a href={"/api/v1" + href(p, "cyclonedx")}>CycloneDX</a> ·{" "}
          <a href={"/api/v1" + href(p, "spdx")}>SPDX</a>
        </li>
      ))}
    </ul>
  );
}
