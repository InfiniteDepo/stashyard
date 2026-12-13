// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkFile, checkFolder, formatDescriptor, uploadRequest, type UploadPlan } from "./uploads";

afterEach(() => vi.restoreAllMocks());

// Plans as the server sends them (GET /api/v1/formats/{name}); internal/formats/all pins every format's plan.
const plans: Record<string, UploadPlan> = {
  generic: {
    kind: "path",
    accept: [],
    folder: { label: "Folder", hint: "Where in the repository the files go." },
  },
  maven: {
    kind: "path",
    accept: [],
    folder: { label: "Folder", hint: "Group, artifact and version.", required: true },
  },
  apk: {
    kind: "path",
    accept: [".apk"],
    folder: {
      label: "Branch and repository",
      hint: "Where the package is listed.",
      placeholder: "v3.20/main",
      required: true,
      segments: 2,
    },
  },
  apt: {
    kind: "path",
    accept: [".deb"],
    folder: { label: "Distribution and component", hint: "", required: true, segments: 2 },
    prefix: "upload",
  },
  cran: { kind: "path", accept: [".tar.gz"], prefix: "src/contrib" },
  conda: { kind: "path", accept: [".conda", ".tar.bz2"] },
  helm: { kind: "post", accept: [".tgz"], endpoint: "api/charts" },
  rubygems: { kind: "post", accept: [".gem"], endpoint: "api/v1/gems" },
  npm: { kind: "client", accept: [], tool: "npm publish", why: "a publish sends metadata" },
};
function plan(f: string): UploadPlan {
  const p = plans[f];
  if (!p) throw new Error(`no plan for ${f}`);
  return p;
}

describe("upload plans", () => {
  it("fetches a format's descriptor from the server", async () => {
    const fetch = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(
        new Response(JSON.stringify({ name: "apt", upload: plans.apt, ecosystems: ["Debian", "Ubuntu"] })),
      );
    const d = await formatDescriptor("apt");
    expect(String(fetch.mock.calls[0]?.[0])).toBe("/api/v1/formats/apt");
    expect(d.upload).toEqual(plans.apt);
    expect(d.ecosystems).toEqual(["Debian", "Ubuntu"]);
  });

  it("joins folders into paths", () => {
    expect(uploadRequest(plan("generic"), "generic", "libs", "/releases/1.0/", "x.tgz")).toEqual({
      method: "PUT",
      url: "/generic/libs/releases/1.0/x.tgz",
      path: "releases/1.0/x.tgz",
    });
    expect(uploadRequest(plan("generic"), "generic", "libs", "", "a b.txt").url).toBe(
      "/generic/libs/a%20b.txt",
    );
    expect(uploadRequest(plan("apt"), "apt", "debs", "stable/main", "hello.deb").url).toBe(
      "/apt/debs/upload/stable/main/hello.deb",
    );
    expect(uploadRequest(plan("cran"), "cran", "r", "ignored", "hello_1.0.tar.gz").url).toBe(
      "/cran/r/src/contrib/hello_1.0.tar.gz",
    );
    expect(uploadRequest(plan("conda"), "conda", "c", "x", "hello-1.0-0.conda").url).toBe(
      "/conda/c/hello-1.0-0.conda",
    );
  });

  it("posts to publish endpoints", () => {
    expect(uploadRequest(plan("helm"), "helm", "charts", "", "hello-1.0.0.tgz")).toEqual({
      method: "POST",
      url: "/helm/charts/api/charts",
    });
    expect(uploadRequest(plan("rubygems"), "rubygems", "gems", "", "hello-1.0.0.gem").url).toBe(
      "/rubygems/gems/api/v1/gems",
    );
  });

  it("checks files and folders", () => {
    expect(checkFile(plan("apk"), "tool-1.0-r0.apk")).toBeNull();
    expect(checkFile(plan("apk"), "tool.deb")).toMatch(/not a \.apk file/);
    expect(checkFile(plan("generic"), "anything.bin")).toBeNull();
    expect(checkFile(plan("npm"), "anything.tgz")).toBeNull();
    expect(checkFolder(plan("apk"), "")).toMatch(/required/);
    expect(checkFolder(plan("apk"), "v3.20")).toMatch(/2 folders/);
    expect(checkFolder(plan("apk"), "v3.20/main")).toBeNull();
    expect(checkFolder(plan("generic"), "a/../b")).toMatch(/cannot contain/);
    expect(checkFolder(plan("maven"), "org/example/lib/1.0")).toBeNull();
    expect(checkFolder(plan("npm"), "")).toBeNull();
  });
});
