// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import type { Decision, Repository } from "../types";
import { crumbs } from "./Browse";
import { policyDraft, policyOf, type RuleDraft } from "./Cleanup";
import { draftOf, exportTargetOf, repositoryOf } from "./RepositoryForm";
import { bodyOf, draftFrom, requestLink } from "./Security";
import { snippets } from "../snippets";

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
  it("shows upload snippets only where uploads work", () => {
    const local: Repository = { name: "libs", format: "generic", kind: "local", anonymousRead: false };
    const s = snippets(local, "https://registry.example.org");
    expect(s.map((x) => x.title)).toContain("Upload a file");
    expect(s[0]?.code).toContain("https://registry.example.org/generic/libs/");
    expect(snippets({ ...local, kind: "remote" }, "https://registry.example.org")).toHaveLength(1);
  });
  it("configures pip, uv and twine", () => {
    const virt: Repository = { name: "python", format: "pypi", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org:8443")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("index-url = https://registry.example.org:8443/pypi/python/simple/");
    expect(all).toContain("machine registry.example.org login");
    expect(all).toContain("twine upload --repository-url https://registry.example.org:8443/pypi/python/");
    const cache: Repository = { name: "pypi-org", format: "pypi", kind: "remote", anonymousRead: true };
    expect(
      snippets(cache, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("twine");
  });
  it("configures the go command", () => {
    const virt: Repository = { name: "gomods", format: "go", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org:8443")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("go env -w GOPROXY=https://registry.example.org:8443/go/gomods");
    expect(all).toContain("machine registry.example.org login");
    expect(all).not.toContain("curl");
    const local: Repository = { name: "go-local", format: "go", kind: "local", anonymousRead: false };
    expect(
      snippets(local, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).toContain(
      "-T module.zip https://registry.example.org/go/go-local/example.org/private/mod/@v/v1.0.0.zip",
    );
  });
  it("configures helm", () => {
    const virt: Repository = { name: "charts", format: "helm", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("helm repo add stashyard https://registry.example.org/helm/charts");
    expect(all).toContain("https://registry.example.org/helm/charts/api/charts");
    const cache: Repository = { name: "jetstack", format: "helm", kind: "remote", anonymousRead: true };
    expect(
      snippets(cache, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("api/charts");
  });
  it("configures rpm", () => {
    const virt: Repository = { name: "rpms", format: "rpm", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("https://registry.example.org/rpm/rpms/repodata/repomd.xml.key");
    expect(all).toContain("baseurl=https://registry.example.org/rpm/rpms/");
    expect(all).toContain("username=$USER");
    expect(all).toContain("repo_gpgcheck=1");
    expect(all).toContain("https://registry.example.org/rpm/rpms/el9/my-package-1.0-1.x86_64.rpm");
    const cache: Repository = { name: "rocky", format: "rpm", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("repomd.xml.key");
    expect(remote).not.toContain("username=");
    expect(remote).toContain("gpgcheck=1");
  });

  it("configures composer", () => {
    const virt: Repository = { name: "php", format: "composer", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain('{"type": "composer", "url": "https://registry.example.org/composer/php"}');
    expect(all).toContain('{"packagist.org": false}');
    expect(all).toContain("composer config --global http-basic.registry.example.org");
    expect(all).toContain("composer audit");
    expect(all).toContain("https://registry.example.org/composer/php/my-package-1.0.0.zip");
    const cache: Repository = { name: "packagist", format: "composer", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("http-basic");
    expect(remote).not.toContain("my-package-1.0.0.zip");
  });

  it("configures conan", () => {
    const virt: Repository = { name: "conans", format: "conan", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("conan remote add stash https://registry.example.org/conan/conans");
    expect(all).toContain('conan remote login stash "$USER" -p "$API_KEY"');
    expect(all).toContain('conan upload "hello/1.0" -r stash -c');
    const cache: Repository = { name: "center", format: "conan", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("remote login");
    expect(remote).not.toContain("conan upload");
  });

  it("configures huggingface", () => {
    const virt: Repository = { name: "hfs", format: "huggingface", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("export HF_ENDPOINT=https://registry.example.org/huggingface/hfs");
    expect(all).toContain('export HF_TOKEN="$API_KEY"');
    expect(all).toContain("HF_HUB_DISABLE_XET=1 hf upload my-org/my-model ./my-model .");
    const cache: Repository = {
      name: "hf-remote",
      format: "huggingface",
      kind: "remote",
      anonymousRead: true,
    };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("HF_TOKEN");
    expect(remote).not.toContain("hf upload");
  });

  it("configures ansible", () => {
    const virt: Repository = { name: "ansibles", format: "ansible", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("url = https://registry.example.org/ansible/ansibles/");
    expect(all).toContain("token = <your API key>");
    expect(all).toContain("ansible-galaxy collection publish");
    const cache: Repository = {
      name: "ansible-remote",
      format: "ansible",
      kind: "remote",
      anonymousRead: true,
    };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("token =");
    expect(remote).not.toContain("collection publish");
  });

  it("configures vagrant", () => {
    const virt: Repository = { name: "vagrants", format: "vagrant", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("export VAGRANT_SERVER_URL=https://registry.example.org/vagrant/vagrants");
    expect(all).toContain("VAGRANT_CLOUD_TOKEN=<your API key>");
    expect(all).toContain("vagrant cloud publish");
    const cache: Repository = {
      name: "vagrant-remote",
      format: "vagrant",
      kind: "remote",
      anonymousRead: true,
    };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).toContain("vagrant box add");
    expect(remote).not.toContain("VAGRANT_CLOUD_TOKEN");
    expect(remote).not.toContain("cloud publish");
  });

  it("configures gitlfs", () => {
    const virt: Repository = { name: "lfs", format: "gitlfs", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("git config -f .lfsconfig lfs.url https://registry.example.org/gitlfs/lfs");
    expect(all).toContain("protocol=https\\nhost=registry.example.org\\n");
    expect(all).toContain("git lfs lock model.bin");
    const cache: Repository = { name: "lfs-remote", format: "gitlfs", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("git credential");
    expect(remote).not.toContain("git lfs lock");
    expect(remote).toContain("git lfs pull");
  });

  it("configures cran", () => {
    const virt: Repository = { name: "crans", format: "cran", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain(
      'options(repos = c(stashyard = "https://$USER:$API_KEY@registry.example.org/cran/crans"))',
    );
    expect(all).toContain(
      'curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.tar.gz https://registry.example.org/cran/crans/src/contrib/mypackage_1.0.0.tar.gz',
    );
    const cache: Repository = { name: "cran-remote", format: "cran", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).toContain(
      'options(repos = c(stashyard = "https://registry.example.org/cran/cran-remote"))',
    );
    expect(remote).not.toContain("curl");
  });

  it("configures swift", () => {
    const virt: Repository = { name: "swifts", format: "swift", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain(
      'swift package-registry login https://registry.example.org/swift/swifts --token "$API_KEY"',
    );
    expect(all).toContain("swift package-registry set https://registry.example.org/swift/swifts");
    expect(all).toContain(
      "swift package-registry publish mona.LinkedList 1.0.0 --url https://registry.example.org/swift/swifts",
    );
    const cache: Repository = { name: "github", format: "swift", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("login");
    expect(remote).not.toContain("publish");
  });

  it("configures pub", () => {
    const virt: Repository = { name: "pubs", format: "pub", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain('echo "$API_KEY" | dart pub token add https://registry.example.org/pub/pubs');
    expect(all).toContain("export PUB_HOSTED_URL=https://registry.example.org/pub/pubs");
    expect(all).toContain("publish_to: https://registry.example.org/pub/pubs");
    const cache: Repository = { name: "pubdev", format: "pub", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("token add");
    expect(remote).not.toContain("publish_to");
  });

  it("configures cocoapods", () => {
    const virt: Repository = { name: "pods", format: "cocoapods", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("machine registry.example.org login");
    expect(all).toContain("source 'https://registry.example.org/cocoapods/pods/'");
    expect(all).toContain("https://registry.example.org/cocoapods/pods/pods/MyPod/1.0.0/MyPod-1.0.0.tar.gz");
    const cache: Repository = { name: "trunk", format: "cocoapods", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain(".netrc");
    expect(remote).not.toContain("MyPod-1.0.0.tar.gz");
  });

  it("configures terraform", () => {
    const virt: Repository = { name: "tf", format: "terraform", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain('credentials "registry.example.org"');
    expect(all).toContain("machine registry.example.org login $USER");
    expect(all).toContain('source  = "registry.example.org/tf__example-org/app/aws"');
    expect(all).toContain('url = "https://registry.example.org/terraform/tf/providers/"');
    expect(all).toContain(
      "https://registry.example.org/terraform/tf/modules/example-org/app/aws/1.0.0.tar.gz",
    );
    expect(all).toContain(
      "https://registry.example.org/terraform/tf/providers/registry.example.org/example-org/widget/terraform-provider-widget_1.0.0_linux_amd64.zip",
    );
    const cache: Repository = { name: "hashicorp", format: "terraform", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("credentials");
    expect(remote).not.toContain("1.0.0.tar.gz");
  });

  it("configures conda", () => {
    const virt: Repository = { name: "condas", format: "conda", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain(
      "conda config --add channels https://$USER:$API_KEY@registry.example.org/conda/condas",
    );
    expect(all).toContain("https://registry.example.org/conda/condas/my-package-1.0-0.conda");
    const cache: Repository = { name: "conda-forge", format: "conda", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).toContain("-c https://registry.example.org/conda/conda-forge");
    expect(remote).not.toContain("$API_KEY");
  });

  it("configures apk", () => {
    const virt: Repository = { name: "alpine", format: "apk", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain(
      "-o /etc/apk/keys/stashyard-alpine.rsa.pub https://registry.example.org/apk/alpine/keys/stashyard-alpine.rsa.pub",
    );
    expect(all).toContain("https://$USER:$API_KEY@registry.example.org/apk/alpine/v3.20/main");
    expect(all).toContain("https://registry.example.org/apk/alpine/v3.20/main/my-package-1.0-r0.apk");
    const cache: Repository = { name: "alpine-cache", format: "apk", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("/keys/");
    expect(remote).not.toContain("curl -f -u");
    expect(remote).toContain('echo "https://registry.example.org/apk/alpine-cache/v3.20/main"');
  });

  it("configures apt", () => {
    const virt: Repository = { name: "debian", format: "apt", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("https://registry.example.org/apt/debian/key.gpg");
    expect(all).toContain(
      "[signed-by=/etc/apt/keyrings/stashyard.gpg] https://registry.example.org/apt/debian bookworm main",
    );
    expect(all).toContain("machine registry.example.org/apt/debian/");
    expect(all).toContain(
      "https://registry.example.org/apt/debian/upload/bookworm/main/my-package_1.0_amd64.deb",
    );
    const cache: Repository = { name: "debian-cache", format: "apt", kind: "remote", anonymousRead: true };
    const remote = snippets(cache, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(remote).not.toContain("key.gpg");
    expect(remote).not.toContain("upload");
  });
  it("configures cargo", () => {
    const virt: Repository = { name: "crates", format: "cargo", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain('index = "sparse+https://registry.example.org/cargo/crates/index/"');
    expect(all).toContain('replace-with = "stashyard"');
    expect(all).toContain("cargo publish --registry stashyard");
    const cache: Repository = { name: "crates-io", format: "cargo", kind: "remote", anonymousRead: true };
    expect(
      snippets(cache, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("publish");
  });
  it("configures dotnet", () => {
    const virt: Repository = { name: "nugets", format: "nuget", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("dotnet nuget add source https://registry.example.org/nuget/nugets/v3/index.json");
    expect(all).toContain("dotnet nuget push MyLib.1.0.0.nupkg --source stashyard");
    const cache: Repository = { name: "nuget-org", format: "nuget", kind: "remote", anonymousRead: true };
    expect(
      snippets(cache, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("push");
  });
  it("configures Bundler and gem", () => {
    const virt: Repository = { name: "gems", format: "rubygems", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain('source "https://registry.example.org/rubygems/gems/"');
    expect(all).toContain(
      "gem sources --clear-all --add https://$USER:$API_KEY@registry.example.org/rubygems/gems/",
    );
    expect(all).toContain("gem push --host https://registry.example.org/rubygems/gems my_gem");
    const cache: Repository = {
      name: "rubygems-org",
      format: "rubygems",
      kind: "remote",
      anonymousRead: true,
    };
    expect(
      snippets(cache, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("gem push");
  });
  it("configures Maven and Gradle", () => {
    const virt: Repository = { name: "maven", format: "maven", kind: "virtual", anonymousRead: false };
    const all = snippets(virt, "https://registry.example.org")
      .map((x) => x.code)
      .join("\n");
    expect(all).toContain("<url>https://registry.example.org/maven/maven/</url>");
    expect(all).toContain("<mirrorOf>*</mirrorOf>");
    expect(all).toContain('url = uri("https://registry.example.org/maven/maven/")');
    expect(all).toContain("<distributionManagement>");
    const cache: Repository = { name: "central", format: "maven", kind: "remote", anonymousRead: true };
    const codes = snippets(cache, "https://registry.example.org").map((x) => x.code);
    expect(codes.join("\n")).not.toContain("distributionManagement");
    expect(codes.join("\n")).not.toContain("credentials");
  });
  it("configures npm with the registry URL and an API key", () => {
    const pkgs: Repository = { name: "npm-local", format: "npm", kind: "local", anonymousRead: false };
    const s = snippets(pkgs, "https://registry.example.org");
    expect(s[0]?.code).toBe(
      "registry=https://registry.example.org/npm/npm-local/\n" +
        "//registry.example.org/npm/npm-local/:_authToken=${STASHYARD_API_KEY}\n",
    );
    expect(s.map((x) => x.code).join("\n")).toContain("npm publish");
    expect(
      snippets({ ...pkgs, kind: "remote" }, "https://registry.example.org")
        .map((x) => x.code)
        .join("\n"),
    ).not.toContain("npm publish");
  });
  it("uses registry names for container images", () => {
    const images: Repository = { name: "containers", format: "docker", kind: "local", anonymousRead: false };
    const s = snippets(images, "https://registry.example.org");
    expect(s[0]?.code).toBe("docker login registry.example.org");
    expect(s.map((x) => x.code).join("\n")).toContain(
      "docker push registry.example.org/containers/team/app:1.0",
    );
    expect(s.map((x) => x.title)).not.toContain("Allow this plain-HTTP registry (Docker daemon.json)");
    const remote = snippets({ ...images, kind: "remote" }, "http://192.0.2.10:8080");
    expect(remote.map((x) => x.code).join("\n")).not.toContain("docker push");
    expect(remote.at(-1)?.code).toContain('"192.0.2.10:8080"');
    expect(snippets(images, "http://localhost:8080").map((x) => x.title)).not.toContain(
      "Allow this plain-HTTP registry (Docker daemon.json)",
    );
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
