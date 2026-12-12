// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { checkFile, checkFolder, uploadPlan, uploadRequest } from "./uploads";

const formats = [
  "ansible",
  "apk",
  "apt",
  "cargo",
  "cocoapods",
  "composer",
  "conan",
  "conda",
  "cran",
  "docker",
  "generic",
  "gitlfs",
  "go",
  "helm",
  "huggingface",
  "maven",
  "npm",
  "nuget",
  "pub",
  "pypi",
  "rpm",
  "rubygems",
  "swift",
  "terraform",
  "vagrant",
];

describe("upload plans", () => {
  it("names a client for every format the portal does not upload", () => {
    for (const f of formats) {
      const p = uploadPlan(f);
      if (p.kind === "client") expect(p.tool).not.toBe("the format's client");
    }
    for (const f of ["npm", "docker", "pypi", "nuget"]) expect(uploadPlan(f).kind).toBe("client");
  });

  it("joins folders into paths", () => {
    expect(uploadRequest(uploadPlan("generic"), "generic", "libs", "/releases/1.0/", "x.tgz")).toEqual({
      method: "PUT",
      url: "/generic/libs/releases/1.0/x.tgz",
      path: "releases/1.0/x.tgz",
    });
    expect(uploadRequest(uploadPlan("generic"), "generic", "libs", "", "a b.txt").url).toBe(
      "/generic/libs/a%20b.txt",
    );
    expect(uploadRequest(uploadPlan("apt"), "apt", "debs", "stable/main", "hello.deb").url).toBe(
      "/apt/debs/upload/stable/main/hello.deb",
    );
    expect(uploadRequest(uploadPlan("cran"), "cran", "r", "ignored", "hello_1.0.tar.gz").url).toBe(
      "/cran/r/src/contrib/hello_1.0.tar.gz",
    );
    expect(uploadRequest(uploadPlan("conda"), "conda", "c", "x", "hello-1.0-0.conda").url).toBe(
      "/conda/c/hello-1.0-0.conda",
    );
  });

  it("posts to publish endpoints", () => {
    expect(uploadRequest(uploadPlan("helm"), "helm", "charts", "", "hello-1.0.0.tgz")).toEqual({
      method: "POST",
      url: "/helm/charts/api/charts",
    });
    expect(uploadRequest(uploadPlan("rubygems"), "rubygems", "gems", "", "hello-1.0.0.gem").url).toBe(
      "/rubygems/gems/api/v1/gems",
    );
  });

  it("checks files and folders", () => {
    expect(checkFile(uploadPlan("apk"), "tool-1.0-r0.apk")).toBeNull();
    expect(checkFile(uploadPlan("apk"), "tool.deb")).toMatch(/not a \.apk file/);
    expect(checkFile(uploadPlan("generic"), "anything.bin")).toBeNull();
    expect(checkFolder(uploadPlan("apk"), "")).toMatch(/required/);
    expect(checkFolder(uploadPlan("apk"), "v3.20")).toMatch(/2 folders/);
    expect(checkFolder(uploadPlan("apk"), "v3.20/main")).toBeNull();
    expect(checkFolder(uploadPlan("generic"), "a/../b")).toMatch(/cannot contain/);
    expect(checkFolder(uploadPlan("maven"), "org/example/lib/1.0")).toBeNull();
  });
});
