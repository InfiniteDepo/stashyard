// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { Decision, Repository } from "../types";
import { crumbs } from "./Browse";
import { policyDraft, policyOf, type RuleDraft } from "./Cleanup";
import { draftOf, exportTargetOf, repositoryOf } from "./RepositoryForm";
import { bodyOf, draftFrom, maliciousIds, requestLink } from "./Security";

describe("cleanup policy form", () => {
  it("round-trips a policy", () => {
    const p = {
      enabled: true,
      schedule: { at: "03:00", every: "1d" },
      rules: [
        { name: "releases", paths: ["releases/**"], action: "keep" as const },
        {
          name: "snapshots",
          paths: ["snapshots/**"],
          action: "cleanup" as const,
          olderThan: "30d",
          keepLatest: 3,
        },
      ],
      default: { action: "cleanup" as const, notDownloadedFor: "180d" },
      trash: { enabled: true, retention: "7d" },
    };
    expect(policyOf(policyDraft(p))).toEqual(p);
  });
  it("drops criteria from keep rules and keeps sizes as given", () => {
    const rule: RuleDraft = {
      name: "",
      paths: "a/**\nb/**",
      action: "cleanup",
      olderThan: "",
      notDownloadedFor: "",
      keepLatest: "",
      maxSize: "10GiB",
      prereleaseOnly: false,
      allowDeleteLatest: false,
    };
    const d = { ...policyDraft(), rules: [rule, { ...rule, action: "keep" as const, olderThan: "1d" }] };
    const p = policyOf(d);
    expect(p.rules?.[0]).toEqual({ action: "cleanup", paths: ["a/**", "b/**"], maxSize: "10GiB" });
    expect(p.rules?.[1]).toEqual({ action: "keep", paths: ["a/**", "b/**"] });
    expect(p.default).toBeUndefined();
    expect(p.trash).toBeUndefined();
  });
});

describe("repository form", () => {
  const remote: Repository = {
    name: "cache",
    format: "generic",
    kind: "remote",
    anonymousRead: false,
    remote: { url: "https://files.example.org/", passwordSet: true, offline: false, include: ["a/**"] },
    cleanup: { enabled: true, default: { action: "cleanup", notDownloadedFor: "90d" } },
  };
  it("keeps the stored password and the cleanup policy unless changed", () => {
    const r = repositoryOf(draftOf(remote), remote);
    expect(r.remote).toEqual({ url: "https://files.example.org/", offline: false, include: ["a/**"] });
    expect(r.cleanup).toEqual(remote.cleanup);
    expect(r.vulnerabilities).toBeUndefined();
  });
  it("sets or clears the password", () => {
    expect(repositoryOf({ ...draftOf(remote), password: "s3cret" }, remote).remote?.password).toBe("s3cret");
    expect(repositoryOf({ ...draftOf(remote), clearPassword: true }, remote).remote?.password).toBe("");
  });
  it("keeps a Maven repository's version policy", () => {
    const maven: Repository = {
      name: "releases",
      format: "maven",
      kind: "local",
      anonymousRead: false,
      local: { allowOverwrite: false, versionPolicy: "releases" },
    };
    expect(repositoryOf(draftOf(maven), maven).local).toEqual({
      allowOverwrite: false,
      versionPolicy: "releases",
    });
  });
  it("edits the byte quota and keeps the artifact-count limits", () => {
    const files: Repository = {
      name: "files",
      format: "generic",
      kind: "local",
      anonymousRead: false,
      local: { allowOverwrite: false, quota: { softBytes: 10, hardBytes: 20, hardArtifacts: 5 } },
    };
    const d = draftOf(files);
    expect([d.quotaSoftBytes, d.quotaHardBytes]).toEqual(["10", "20"]);
    expect(repositoryOf({ ...d, quotaSoftBytes: "", quotaHardBytes: "30" }, files).local?.quota).toEqual({
      hardBytes: 30,
      hardArtifacts: 5,
    });
    expect(repositoryOf({ ...draftOf(), quotaHardBytes: "" }).local?.quota).toBeUndefined();
  });
  it("keeps the distribution of distribution package repositories only", () => {
    const apt: Repository = {
      name: "debian-cache",
      format: "apt",
      kind: "remote",
      anonymousRead: false,
      remote: { url: "https://deb.example.org/debian", offline: false, distribution: "debian:12" },
    };
    expect(repositoryOf(draftOf(apt), apt).remote).toEqual({
      url: "https://deb.example.org/debian",
      offline: false,
      distribution: "debian:12",
    });
    const rpm: Repository = { name: "rocky", format: "rpm", kind: "local", anonymousRead: false };
    expect(repositoryOf({ ...draftOf(rpm), distribution: " rocky:9 " }, rpm).local).toEqual({
      allowOverwrite: false,
      distribution: "rocky:9",
    });
    const npm: Repository = { name: "js", format: "npm", kind: "local", anonymousRead: false };
    expect(repositoryOf({ ...draftOf(npm), distribution: "debian:12" }, npm).local).toEqual({
      allowOverwrite: false,
    });
  });
  it("keeps export targets and their stored secrets unless changed", () => {
    const files: Repository = {
      name: "files",
      format: "generic",
      kind: "local",
      anonymousRead: false,
      local: {
        allowOverwrite: true,
        exportTargets: [
          {
            name: "mirror",
            type: "s3",
            bucket: "example-bucket",
            region: "eu-west-1",
            deletes: true,
            credentials: { accessKeyID: "AKIDEXAMPLE", secretAccessKeySet: true },
          },
          {
            name: "archive",
            type: "azure",
            account: "exampleacct",
            container: "files",
            prefix: "stashyard/",
            deletes: false,
            credentials: { sasTokenSet: true },
          },
        ],
      },
    };
    const d = draftOf(files);
    expect(repositoryOf(d, files).local?.exportTargets).toEqual([
      {
        name: "mirror",
        type: "s3",
        bucket: "example-bucket",
        region: "eu-west-1",
        deletes: true,
        credentials: { accessKeyID: "AKIDEXAMPLE" },
      },
      {
        name: "archive",
        type: "azure",
        account: "exampleacct",
        container: "files",
        prefix: "stashyard/",
        deletes: false,
        credentials: { accountKey: "" },
      },
    ]);
    // A new secret is sent; switching an Azure target to its identity clears the stored ones.
    const [s3, az] = d.exportTargets;
    if (!s3 || !az) throw new Error("export targets missing from the draft");
    expect(exportTargetOf({ ...s3, secret: "new-secret" }).credentials?.secretAccessKey).toBe("new-secret");
    expect(exportTargetOf({ ...s3, accessKeyID: "" }).credentials).toEqual({ secretAccessKey: "" });
    expect(exportTargetOf({ ...az, azureAuth: "identity" }).credentials).toEqual({
      accountKey: "",
      sasToken: "",
    });
    expect(exportTargetOf({ ...az, azureAuth: "key", secret: "a2V5" }).credentials).toEqual({
      accountKey: "a2V5",
      sasToken: "",
    });
    // Only generic repositories have export targets.
    expect(repositoryOf({ ...d, format: "npm" }).local?.exportTargets).toBeUndefined();
  });
  it("builds a vulnerability override only from what is set", () => {
    const d = {
      ...draftOf(),
      name: "libs",
      vulnMode: "report-only",
      vulnSeverities: [],
      allowLicenses: "MIT, Apache-2.0",
    };
    expect(repositoryOf(d).vulnerabilities).toEqual({
      mode: "report-only",
      severities: [],
      licenses: { allow: ["MIT", "Apache-2.0"] },
    });
  });
});

describe("helpers", () => {
  it("builds breadcrumbs", () => {
    expect(crumbs("a/b/")).toEqual([
      { name: "a", path: "a/" },
      { name: "b", path: "a/b/" },
    ]);
    expect(crumbs("")).toEqual([]);
  });
});

describe("exception request form", () => {
  it("links a blocked package to a pre-filled request", () => {
    const d: Decision = {
      repository: "js",
      mode: "block",
      package: { purl: "pkg:npm/%40scope/left-pad@1.0.0?arch=x", version: "1.0.0" },
      findings: [
        { id: "CVE-1", severity: "critical", counted: true },
        { id: "CVE-2", severity: "low", counted: false },
      ],
      violations: [{ rule: "license", message: "denied" }],
      failed: true,
      blocked: true,
    };
    const link = requestLink("js", d, "sha256:abc");
    const q = new URLSearchParams(link.split("?")[1]);
    expect(link.startsWith("/security/requests?")).toBe(true);
    expect(Object.fromEntries(q)).toEqual({
      repository: "js",
      package: "pkg:npm/%40scope/left-pad",
      versions: "1.0.0",
      advisories: "CVE-1",
      rules: "license",
    });
    const draft = draftFrom(q);
    expect(draft.package).toBe("pkg:npm/%40scope/left-pad");
    expect(draft.expiresAt).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it("uses the digest when there is no package, and builds the request body", () => {
    const d: Decision = {
      repository: "r",
      mode: "block",
      findings: null,
      violations: null,
      failed: true,
      blocked: true,
    };
    expect(requestLink("r", d, "sha256:abc")).toBe("/security/requests?repository=r&digest=sha256%3Aabc");
    const mal = {
      ...d,
      findings: [{ id: "MAL-2026-1", severity: "unknown", counted: true, malicious: true }],
    };
    expect(new URLSearchParams(requestLink("r", mal).split("?")[1]).get("rules")).toBe("malicious");
    // A report merged under a GitHub malware advisory: the request names the MAL ids, which the exception needs.
    const aliased = {
      ...d,
      findings: [
        {
          id: "GHSA-aaaa-bbbb-cccc",
          aliases: ["MAL-2026-1", "MAL-2026-2"],
          severity: "critical",
          counted: true,
          malicious: true,
        },
        { id: "CVE-1", severity: "high", counted: true },
      ],
    };
    const q = new URLSearchParams(requestLink("r", aliased).split("?")[1]);
    expect(q.get("advisories")).toBe("MAL-2026-1, MAL-2026-2, CVE-1");
    expect(q.get("rules")).toBe("malicious");
    expect(maliciousIds({ id: "MAL-2026-3", severity: "unknown" })).toEqual(["MAL-2026-3"]);
    const body = bodyOf({
      ...draftFrom(new URLSearchParams("repository=r&digest=sha256:abc&advisories=A, B")),
      reason: " why ",
      expiresAt: "2030-01-02",
    });
    expect(body).toEqual({
      repository: "r",
      digest: "sha256:abc",
      advisories: ["A", "B"],
      rules: [],
      reason: "why",
      expiresAt: "2030-01-02T23:59:59.000Z",
    });
  });
});
