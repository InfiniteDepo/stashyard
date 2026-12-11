// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { apiPath, api, qs } from "../api";
import { Await, Badge, Check, Empty, Table } from "../components";
import { relative } from "../format";
import { useAsync } from "../hooks";
import { Link } from "../router";
import type { ReportRow, Repository } from "../types";

export function severityKind(s: string | undefined): string {
  return s === "critical" || s === "high" ? "danger" : s === "medium" ? "warn" : "neutral";
}

export function RepoSecurity({ rp }: { rp: Repository }) {
  const [failedOnly, setFailedOnly] = useState(false);
  const report = useAsync(
    () =>
      api.get<{ policy: { mode: string; severities: string[] }; artifacts: ReportRow[]; next?: string }>(
        apiPath`/repositories/${rp.name}/vulnerabilities` +
          qs({ status: failedOnly ? "failed" : "", limit: 500 }),
      ),
    [rp.name, failedOnly],
  );
  const sbom = `/api/v1/repositories/${rp.name}/sbom`;
  return (
    <>
      <p>
        Download an SBOM of this repository: <a href={`${sbom}?format=cyclonedx`}>CycloneDX</a> ·{" "}
        <a href={`${sbom}?format=spdx`}>SPDX</a> ·{" "}
        <a href={`/api/v1/repositories/${rp.name}/vulnerabilities?format=csv`}>vulnerability report (CSV)</a>
      </p>
      <Check
        label="Only artifacts that fail the policy"
        checked={failedOnly}
        onChange={(e) => setFailedOnly(e.target.checked)}
      />
      <Await state={report}>
        {(d) => (
          <>
            <p>
              Policy: <strong>{d.policy.mode}</strong>, counting{" "}
              {d.policy.severities.join(", ") || "no severities"}.
            </p>
            {d.artifacts.length === 0 ? (
              <Empty>No artifacts with package coordinates{failedOnly ? " fail the policy" : ""}.</Empty>
            ) : (
              <Table caption="Vulnerability report">
                <thead>
                  <tr>
                    <th>Artifact</th>
                    <th>Status</th>
                    <th>Highest severity</th>
                    <th className="num">Findings</th>
                    <th>Evaluated</th>
                  </tr>
                </thead>
                <tbody>
                  {d.artifacts.map((a) => (
                    <tr key={a.path}>
                      <td className="path">
                        <Link to={`/repositories/${rp.name}/artifact?path=${encodeURIComponent(a.path)}`}>
                          {a.path}
                        </Link>
                        <div className="muted">{a.purl}</div>
                      </td>
                      <td>
                        <Badge
                          kind={a.status === "failed" ? "danger" : a.status === "passed" ? "ok" : "neutral"}
                        >
                          {a.status}
                        </Badge>
                      </td>
                      <td>
                        {a.maxSeverity ? (
                          <Badge kind={severityKind(a.maxSeverity)}>{a.maxSeverity}</Badge>
                        ) : (
                          "–"
                        )}
                      </td>
                      <td className="num">{a.findings?.length ?? 0}</td>
                      <td>{relative(a.evaluatedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </>
        )}
      </Await>
    </>
  );
}
