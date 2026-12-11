// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { Repository } from "../types";
import { crumbs } from "./Browse";
import { policyDraft, policyOf, type RuleDraft } from "./Cleanup";
import { draftOf, repositoryOf } from "./RepositoryForm";
import { snippets } from "./SetMeUp";
import { uploadPath } from "./Upload";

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
  it("joins upload paths", () => {
    expect(uploadPath("", "x.tgz")).toBe("x.tgz");
    expect(uploadPath("/releases/1.0/", "x.tgz")).toBe("releases/1.0/x.tgz");
  });
  it("shows upload snippets only where uploads work", () => {
    const local: Repository = { name: "libs", format: "generic", kind: "local", anonymousRead: false };
    const s = snippets(local, "https://registry.example.org");
    expect(s.map((x) => x.title)).toContain("Upload a file");
    expect(s[0]?.code).toContain("https://registry.example.org/generic/libs/");
    expect(snippets({ ...local, kind: "remote" }, "https://registry.example.org")).toHaveLength(1);
  });
});
