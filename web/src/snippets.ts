// SPDX-License-Identifier: Apache-2.0
// Client configuration snippets for each format, shown on a repository's Set me up page. The registry client tests
// run them with the real clients (test/clients/snippets.sh, through scripts/export-snippets.ts), so keep them plain
// TypeScript: Node runs this file as it is.

import type { Repository } from "./types";

export interface Snippet {
  title: string;
  code: string;
}

/** Returns the address clients use for a repository: a URL, or for container images a registry name. */
export function clientURL(rp: Repository, origin: string): string {
  if (rp.format === "docker") return `${origin.replace(/^https?:\/\//, "")}/${rp.name}`;
  return `${origin}/${rp.format}/${rp.name}`;
}

/** Returns the client snippets for a repository; origin is the server URL users reach. */
export function snippets(rp: Repository, origin: string): Snippet[] {
  const url = clientURL(rp, origin);
  const auth = rp.anonymousRead ? "" : ` -u "$USER:$API_KEY"`;
  const insecure = origin.startsWith("http:");
  switch (rp.format) {
    case "docker": {
      const host = origin.replace(/^https?:\/\//, "");
      // Docker Hub's official images live under library/ upstream; a remote of it maps short names too.
      const image = rp.kind === "remote" ? "library/alpine:3" : "team/app:1.0";
      const out: Snippet[] = [
        { title: "Log in with your username and an API key", code: `docker login ${host}` },
        { title: "Pull an image", code: `docker pull ${url}/${image}` },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Push an image",
          code: `docker tag app:1.0 ${url}/team/app:1.0\ndocker push ${url}/team/app:1.0`,
        });
        out.push({
          title: "Push and pull a Helm chart",
          code:
            `helm registry login ${host}\n` +
            `helm push mychart-0.1.0.tgz oci://${url}/charts\n` +
            `helm pull oci://${url}/charts/mychart --version 0.1.0`,
        });
      }
      if (origin.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1)(:|$)/.test(origin)) {
        out.push({
          title: "Allow this plain-HTTP registry (Docker daemon.json)",
          code: JSON.stringify({ "insecure-registries": [host] }, null, 2),
        });
      }
      return out;
    }
    case "npm": {
      const registry = `${url}/`;
      const authLine = `//${registry.replace(/^https?:\/\//, "")}:_authToken=\${STASHYARD_API_KEY}`;
      const out: Snippet[] = [
        {
          title: "Use it for every package (.npmrc)",
          code: `registry=${registry}\n${authLine}\n`,
        },
        {
          title: "Or only for one scope (.npmrc)",
          code: `@example-org:registry=${registry}\n${authLine}\n`,
        },
        { title: "Install packages", code: "npm install" },
      ];
      if (rp.kind !== "remote") {
        out.push({ title: "Publish a package", code: `npm publish --registry ${registry}` });
      }
      return out;
    }
    case "maven": {
      const id = rp.name;
      const creds = (indent: string) =>
        [
          `${indent}credentials {`,
          `${indent}    username = providers.environmentVariable("STASHYARD_USER").get()`,
          `${indent}    password = providers.environmentVariable("STASHYARD_API_KEY").get()`,
          `${indent}}`,
        ].join("\n");
      const mirror = [
        "  <mirrors>",
        "    <mirror>",
        `      <id>${id}</id>`,
        "      <mirrorOf>*</mirrorOf>",
        `      <url>${url}/</url>`,
        "    </mirror>",
        "  </mirrors>",
        "  <!-- Maven's built-in central repository never asks for snapshots; enable them. -->",
        "  <profiles>",
        "    <profile>",
        "      <id>snapshots</id>",
        "      <repositories>",
        "        <repository>",
        "          <id>central</id>",
        "          <url>https://central</url>",
        "          <snapshots><enabled>true</enabled></snapshots>",
        "        </repository>",
        "      </repositories>",
        "    </profile>",
        "  </profiles>",
        "  <activeProfiles>",
        "    <activeProfile>snapshots</activeProfile>",
        "  </activeProfiles>",
      ];
      const settings = [
        "<settings>",
        "  <servers>",
        "    <server>",
        `      <id>${id}</id>`,
        "      <username>${env.STASHYARD_USER}</username>",
        "      <password>${env.STASHYARD_API_KEY}</password>",
        "    </server>",
        "  </servers>",
        ...(rp.kind === "local" ? [] : mirror),
        "</settings>",
      ];
      const resolve = [
        "dependencyResolutionManagement {",
        "    repositories {",
        "        maven {",
        `            url = uri("${url}/")`,
        ...(rp.anonymousRead ? [] : [creds("            ")]),
        "        }",
        "    }",
        "}",
      ];
      const out: Snippet[] = [
        { title: "Maven: credentials and a mirror (~/.m2/settings.xml)", code: settings.join("\n") },
        { title: "Gradle: resolve dependencies (settings.gradle.kts)", code: resolve.join("\n") },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Maven: deploy (pom.xml), then mvn deploy",
          code: [
            "<distributionManagement>",
            "  <repository>",
            `    <id>${id}</id>`,
            `    <url>${url}/</url>`,
            "  </repository>",
            "  <snapshotRepository>",
            `    <id>${id}</id>`,
            `    <url>${url}/</url>`,
            "  </snapshotRepository>",
            "</distributionManagement>",
          ].join("\n"),
        });
        out.push({
          title: "Gradle: publish (build.gradle.kts), then gradle publish",
          code: [
            "plugins { `maven-publish` }",
            "",
            "publishing {",
            "    repositories {",
            "        maven {",
            `            url = uri("${url}/")`,
            creds("            "),
            "        }",
            "    }",
            "}",
          ].join("\n"),
        });
      }
      return out;
    }
    case "pypi": {
      const index = `${url}/simple/`;
      const out: Snippet[] = [
        {
          title: "pip: use it as the index (pip.conf, or PIP_INDEX_URL)",
          code: ["[global]", `index-url = ${index}`].join("\n"),
        },
        {
          title: "uv: use it as the default index (pyproject.toml)",
          code: [
            "[[tool.uv.index]]",
            `url = "${index}"`,
            "default = true",
            "# In uv.toml, the same without tool.uv: [[index]]",
          ].join("\n"),
        },
        {
          title: "Credentials for pip and uv (~/.netrc)",
          code: `machine ${origin.replace(/^https?:\/\//, "").replace(/[:/].*$/, "")} login $USER password $API_KEY`,
        },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload with twine",
          code: `twine upload --repository-url ${url}/ -u __token__ -p "$API_KEY" dist/*`,
        });
      }
      return out;
    }
    case "go": {
      const host = origin.replace(/^https?:\/\//, "").replace(/[:/].*$/, "");
      const out: Snippet[] = [
        {
          title: "Use it as the module proxy (checksums are verified through it too)",
          code: [`go env -w GOPROXY=${url}`, "go env -w GONOSUMDB=example.org/private/*"].join("\n"),
        },
        {
          title: "Credentials (~/.netrc; the go command sends them over https only)",
          code: `machine ${host} login $USER password $API_KEY`,
        },
      ];
      if (rp.kind === "local") {
        out.push({
          title: "Upload a module zip (built with golang.org/x/mod/zip)",
          code: `curl -f -u "$USER:$API_KEY" -T module.zip ${url}/example.org/private/mod/@v/v1.0.0.zip`,
        });
      }
      return out;
    }
    case "rubygems": {
      const out: Snippet[] = [
        {
          title: "Bundler: the Gemfile's source",
          code: `source "${url}/"`,
        },
        {
          title: "Bundler: credentials (or BUNDLE_<HOST>__<PATH> in the environment)",
          code: `bundle config set --global ${url}/ "$USER:$API_KEY"`,
        },
        {
          title: "gem: use it as the only source",
          code: `gem sources --clear-all --add ${url.replace(/^(https?:\/\/)/, "$1$USER:$API_KEY@")}/`,
        },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Push with gem (the API key is sent as is)",
          code: `GEM_HOST_API_KEY="$API_KEY" gem push --host ${url} my_gem-1.0.0.gem`,
        });
      }
      return out;
    }
    case "nuget": {
      const out: Snippet[] = [
        {
          title: "Add it as a package source (nuget.config is written for you)",
          code:
            `dotnet nuget add source ${url}/v3/index.json --name stashyard \\\n` +
            `  --username "$USER" --password "$API_KEY" --store-password-in-clear-text` +
            // NuGet refuses plain http sources unless told.
            (insecure ? " \\\n  --allow-insecure-connections" : ""),
        },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Push a package (the API key goes in X-NuGet-ApiKey)",
          code: `dotnet nuget push MyLib.1.0.0.nupkg --source stashyard --api-key "$API_KEY"`,
        });
      }
      return out;
    }
    case "cargo": {
      const out: Snippet[] = [
        {
          title: "~/.cargo/config.toml (the replacement sends crates.io dependencies through it too)",
          code: [
            "[registries.stashyard]",
            `index = "sparse+${url}/index/"`,
            "",
            "[registry]",
            'global-credential-providers = ["cargo:token"]',
            "",
            "[source.crates-io]",
            'replace-with = "stashyard"',
          ].join("\n"),
        },
        {
          title: "Log in (an API key is the token)",
          code: 'echo "$API_KEY" | cargo login --registry stashyard',
        },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: 'Publish (with publish = ["stashyard"] in Cargo.toml)',
          code: "cargo publish --registry stashyard",
        });
      }
      return out;
    }
    case "helm": {
      const out: Snippet[] = [
        {
          title: "Add the chart repository",
          code: `helm repo add stashyard ${url} --username "$USER" --password "$API_KEY"\nhelm repo update`,
        },
        { title: "Install a chart", code: "helm install my-release stashyard/my-chart" },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a packaged chart (ChartMuseum API, also used by helm cm-push)",
          code: `curl -f -u "$USER:$API_KEY" --data-binary @my-chart-1.0.0.tgz ${url}/api/charts`,
        });
      }
      return out;
    }
    case "rpm": {
      const out: Snippet[] = [];
      // A remote passes the upstream's signature through: use the upstream's key (Rocky Linux's here).
      const gpgkey =
        rp.kind === "remote"
          ? "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9"
          : "file:///etc/pki/rpm-gpg/stashyard.asc";
      if (rp.kind !== "remote") {
        out.push({
          title: "Trust the repository's signing key",
          code: `sudo curl -fsSL${auth} -o /etc/pki/rpm-gpg/stashyard.asc ${url}/repodata/repomd.xml.key`,
        });
      }
      const lines = ["[stashyard]", "name=Stashyard", `baseurl=${url}/`];
      if (!rp.anonymousRead) {
        lines.push("username=$USER", "password=$API_KEY");
      }
      lines.push(rp.kind === "remote" ? "gpgcheck=1" : "gpgcheck=0", "repo_gpgcheck=1", `gpgkey=${gpgkey}`);
      out.push(
        {
          title: "Add the repository (write your user name and API key in place of $USER and $API_KEY)",
          code: `sudo tee /etc/yum.repos.d/stashyard.repo <<'EOF'\n${lines.join("\n")}\nEOF`,
        },
        { title: "Install a package", code: "sudo dnf install my-package" },
      );
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a package (into a directory, here el9)",
          code: `curl -f -u "$USER:$API_KEY" -T my-package-1.0-1.x86_64.rpm ${url}/el9/my-package-1.0-1.x86_64.rpm`,
        });
      }
      return out;
    }
    case "composer": {
      const host = origin.replace(/^https?:\/\//, "");
      const out: Snippet[] = [
        {
          title:
            "Use the repository in composer.json (and turn Packagist off, so every package comes through it)",
          code:
            `{\n  "repositories": [\n    {"type": "composer", "url": "${url}"},\n    {"packagist.org": false}\n  ]` +
            // Composer refuses plain http unless told.
            (insecure ? `,\n  "config": {"secure-http": false}\n}` : "\n}"),
        },
      ];
      if (!rp.anonymousRead) {
        out.push({
          title: "Log in (write your user name and API key in place of $USER and $API_KEY)",
          code: `composer config --global http-basic.${host} "$USER" "$API_KEY"`,
        });
      }
      out.push(
        { title: "Install a package", code: "composer require vendor/my-package" },
        { title: "Check installed packages for advisories", code: "composer audit" },
      );
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a package (a zip with its composer.json; give ?version= if composer.json has none)",
          code: `curl -f -u "$USER:$API_KEY" -T my-package-1.0.0.zip ${url}/my-package-1.0.0.zip`,
        });
      }
      return out;
    }
    case "conda": {
      // conda takes credentials from the channel URL.
      const channel = rp.anonymousRead ? url : url.replace("://", "://$USER:$API_KEY@");
      const out: Snippet[] = [
        {
          title:
            "Use the channel first, ahead of the others (write your user name and API key in place of $USER and $API_KEY)",
          code: `conda config --add channels ${channel}\nconda config --set channel_priority strict`,
        },
        { title: "Install a package", code: `conda install --override-channels -c ${channel} my-package` },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a package (stored in the subdir its info/index.json names)",
          code: `curl -f -u "$USER:$API_KEY" -T my-package-1.0-0.conda ${url}/my-package-1.0-0.conda`,
        });
      }
      return out;
    }
    case "apk": {
      const out: Snippet[] = [];
      if (rp.kind !== "remote") {
        out.push({
          title: "Trust the repository's signing key",
          code: `sudo curl -fsSL${auth} -o /etc/apk/keys/stashyard-${rp.name}.rsa.pub ${url}/keys/stashyard-${rp.name}.rsa.pub`,
        });
      }
      // apk takes credentials from the repository URL.
      const repoURL = rp.anonymousRead ? url : url.replace("://", "://$USER:$API_KEY@");
      out.push(
        {
          title: "Add the repository (with your branch and repository for v3.20 and main)",
          code: `echo "${repoURL}/v3.20/main" | sudo tee -a /etc/apk/repositories\nsudo apk update`,
        },
        { title: "Install a package", code: "sudo apk add my-package" },
      );
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a package to a branch and repository",
          code: `curl -f -u "$USER:$API_KEY" -T my-package-1.0-r0.apk ${url}/v3.20/main/my-package-1.0-r0.apk`,
        });
      }
      return out;
    }
    case "apt": {
      const out: Snippet[] = [];
      if (rp.kind !== "remote") {
        out.push({
          title: "Trust the repository's signing key",
          code: `sudo curl -fsSL${auth} -o /etc/apt/keyrings/stashyard.gpg ${url}/key.gpg`,
        });
      }
      // A remote passes the upstream's signatures through: use the upstream's keyring (Debian's here).
      const signedBy =
        rp.kind === "remote"
          ? "/usr/share/keyrings/debian-archive-keyring.gpg"
          : "/etc/apt/keyrings/stashyard.gpg";
      // apt sends credentials over https to a bare host, and over plain http only to a machine written with http://.
      const machine = url.startsWith("https://") ? url.slice("https://".length) : url;
      const lines = [
        `echo "deb [signed-by=${signedBy}] ${url} bookworm main" | sudo tee /etc/apt/sources.list.d/stashyard.list`,
      ];
      if (!rp.anonymousRead) {
        lines.push(
          `printf "machine ${machine}/\\nlogin %s\\npassword %s\\n" "$USER" "$API_KEY" | sudo tee /etc/apt/auth.conf.d/stashyard.conf`,
        );
      }
      lines.push("sudo apt-get update");
      out.push(
        {
          title: "Add the repository (with your distribution and components for bookworm and main)",
          code: lines.join("\n"),
        },
        { title: "Install a package", code: "sudo apt-get install my-package" },
      );
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a package to a distribution and component",
          code: `curl -f -u "$USER:$API_KEY" -T my-package_1.0_amd64.deb ${url}/upload/bookworm/main/my-package_1.0_amd64.deb`,
        });
      }
      return out;
    }
    case "conan": {
      const out: Snippet[] = [
        {
          title:
            "Add the repository as a Conan remote (and turn ConanCenter off, so every recipe comes through it)",
          code: `conan remote add stash ${url}\nconan remote disable conancenter`,
        },
      ];
      if (!rp.anonymousRead) {
        out.push({
          title: "Log in (with an API key in place of $API_KEY; a password is refused)",
          code: `conan remote login stash "$USER" -p "$API_KEY"`,
        });
      }
      out.push({ title: "Install a package", code: "conan install --requires=zlib/1.3.1 -r stash" });
      if (rp.kind !== "remote") {
        out.push({ title: "Upload a recipe and its binaries", code: 'conan upload "hello/1.0" -r stash -c' });
      }
      return out;
    }
    case "huggingface": {
      const out: Snippet[] = [
        {
          title: "Point huggingface_hub (the hf CLI, transformers, datasets) at the repository",
          code: `export HF_ENDPOINT=${url}${rp.anonymousRead ? "" : '\nexport HF_TOKEN="$API_KEY"'}`,
        },
        {
          title: "Download a model or a dataset",
          code: "hf download my-org/my-model\nhf download my-org/my-dataset --repo-type dataset",
        },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a folder (large files go through Git LFS, so turn Xet uploads off)",
          code: "HF_HUB_DISABLE_XET=1 hf upload my-org/my-model ./my-model .",
        });
      }
      return out;
    }
    case "ansible": {
      const out: Snippet[] = [
        {
          title: "Point ansible-galaxy at the repository (ansible.cfg)",
          code: `[galaxy]\nserver_list = stashyard\n\n[galaxy_server.stashyard]\nurl = ${url}/${rp.anonymousRead ? "" : "\ntoken = <your API key>"}`,
        },
        { title: "Install a collection", code: "ansible-galaxy collection install community.general" },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Build and publish a collection",
          code: "ansible-galaxy collection build\nansible-galaxy collection publish my_ns-my_collection-1.0.0.tar.gz",
        });
      }
      return out;
    }
    case "vagrant": {
      const out: Snippet[] = [
        {
          title: "Point vagrant at the repository",
          code: `export VAGRANT_SERVER_URL=${url}${rp.anonymousRead ? "" : "\nexport VAGRANT_CLOUD_TOKEN=<your API key>"}`,
        },
        { title: "Add a box", code: "vagrant box add generic/alpine318 --provider virtualbox" },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Publish a box",
          code: "vagrant cloud publish my-org/my-box 1.0.0 virtualbox my-box.box --architecture amd64 --release --force",
        });
      }
      return out;
    }
    case "gitlfs": {
      const out: Snippet[] = [
        {
          title: "Point a Git repository's large files at the repository",
          code: `git config -f .lfsconfig lfs.url ${url}\ngit add .lfsconfig`,
        },
      ];
      if (!rp.anonymousRead) {
        // git lfs asks git's credential helper; store the key as the password for the server's host.
        const u = new URL(url);
        const cred = `protocol=${u.protocol.slice(0, -1)}\\nhost=${u.host}\\nusername=%s\\npassword=%s\\n\\n`;
        out.push({
          title: "Give git lfs your API key (as the password, with any user name)",
          code: `git config --global credential.helper store\nprintf '${cred}' "$USER" "$API_KEY" | git credential approve`,
        });
      }
      out.push(
        rp.kind === "remote"
          ? { title: "Fetch the objects of a checkout", code: "git lfs pull" }
          : {
              title: "Track, push and lock large files",
              code: 'git lfs track "*.bin"\ngit push\ngit lfs lock model.bin',
            },
      );
      return out;
    }
    case "cran": {
      // R takes credentials from the repository URL.
      const repos = rp.anonymousRead ? url : url.replace("://", "://$USER:$API_KEY@");
      const out: Snippet[] = [
        {
          title:
            "Use the repository (in ~/.Rprofile; write your user name and API key in place of $USER and $API_KEY)",
          code: `options(repos = c(stashyard = "${repos}"))`,
        },
        { title: "Install a package", code: 'install.packages("mypackage")' },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a source package built with R CMD build",
          code: `curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.tar.gz ${url}/src/contrib/mypackage_1.0.0.tar.gz`,
        });
      }
      return out;
    }
    case "swift": {
      const out: Snippet[] = [];
      if (!rp.anonymousRead || rp.kind !== "remote") {
        out.push({
          title:
            "Log in with an API key (SwiftPM keeps it in ~/.netrc; the registry must be reached over https)",
          // Without a keychain (Linux) login asks before it writes ~/.netrc, and saves nothing unanswered.
          code: `swift package-registry login ${url} --token "$API_KEY" --no-confirm`,
        });
      }
      out.push({
        title: "Use the repository as the registry, and depend on packages by their identifier",
        code: `swift package-registry set ${url}\n\n.package(id: "apple.swift-collections", from: "1.1.0")`,
      });
      if (rp.kind !== "remote") {
        out.push({
          title: "Publish a release from the package's directory",
          code: `swift package-registry publish mona.LinkedList 1.0.0 --url ${url}`,
        });
      }
      return out;
    }
    case "pub": {
      const out: Snippet[] = [];
      if (!rp.anonymousRead || rp.kind !== "remote") {
        out.push({
          title: "Add an API key for the repository (dart pub reads it from standard input)",
          code: `echo "$API_KEY" | dart pub token add ${url}`,
        });
      }
      out.push({
        title: "Resolve every hosted package through the repository (in place of pub.dev)",
        code: `export PUB_HOSTED_URL=${url}\ndart pub get`,
      });
      if (rp.kind !== "remote") {
        out.push({
          title: "Publish a package: name the repository in its pubspec.yaml, then publish",
          code: `publish_to: ${url}\n\ndart pub publish`,
        });
      }
      return out;
    }
    case "cocoapods": {
      const host = origin.replace(/^https?:\/\//, "").replace(/:\d+$/, "");
      const out: Snippet[] = [];
      if (!rp.anonymousRead) {
        out.push({
          title: "Store your credentials in ~/.netrc (with an API key in place of $API_KEY)",
          code: `printf 'machine ${host} login %s password %s\\n' "$USER" "$API_KEY" >> ~/.netrc\nchmod 600 ~/.netrc`,
        });
      }
      out.push({
        title: "Use the repository as the Podfile's source (in place of the CocoaPods trunk)",
        code: `source '${url}/'\n\ntarget 'App' do\n  pod 'Alamofire', '~> 5.9'\nend`,
      });
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a pod: a .tar.gz or .zip with its <Name>.podspec.json at the top",
          code: `curl -f -u "$USER:$API_KEY" -T MyPod-1.0.0.tar.gz ${url}/pods/MyPod/1.0.0/MyPod-1.0.0.tar.gz`,
        });
      }
      return out;
    }
    case "terraform": {
      // Terraform reaches registries and mirrors over https only, by host name: the module address names the host.
      const host = origin.replace(/^https?:\/\//, "");
      const out: Snippet[] = [];
      if (!rp.anonymousRead) {
        out.push(
          {
            title:
              "Log in for registry and mirror requests: in ~/.terraformrc (write your API key in place of $API_KEY)",
            code: `credentials "${host}" {\n  token = "$API_KEY"\n}`,
          },
          {
            title: "Module archives are downloaded with ~/.netrc",
            // Terraform looks the machine up by the host with its port, if the URL has one.
            code: `machine ${host} login $USER password $API_KEY`,
          },
        );
      }
      out.push(
        {
          title: "Use a module (its address is <host>/<repository>__<namespace>/<name>/<system>)",
          code: `module "app" {\n  source  = "${host}/${rp.name}__example-org/app/aws"\n  version = "1.0.0"\n}`,
        },
        {
          title: "Install every provider through the repository: in ~/.terraformrc (Terraform 1.17 or later)",
          code: `provider_installation {\n  network_mirror {\n    url = "${url}/providers/"\n  }\n}`,
        },
      );
      if (rp.kind !== "remote") {
        out.push(
          {
            title: "Upload a module (a .tar.gz or .zip of its files)",
            code: `curl -f -u "$USER:$API_KEY" -T app.tar.gz ${url}/modules/example-org/app/aws/1.0.0.tar.gz`,
          },
          {
            title: "Upload a provider build (named as Terraform names its archives)",
            code:
              `curl -f -u "$USER:$API_KEY" -T terraform-provider-widget_1.0.0_linux_amd64.zip \\\n` +
              `  ${url}/providers/${host.replace(/:\d+$/, "")}/example-org/widget/terraform-provider-widget_1.0.0_linux_amd64.zip`,
          },
        );
      }
      return out;
    }
    case "generic": {
      const out: Snippet[] = [{ title: "Download a file", code: `curl -fLO${auth} ${url}/path/to/file.tgz` }];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a file",
          code: `curl -f -u "$USER:$API_KEY" -T file.tgz ${url}/path/to/file.tgz`,
        });
        out.push({
          title: "Upload with a checksum the server verifies",
          code:
            `curl -f -u "$USER:$API_KEY" -T app-1.2.0.tgz \\\n` +
            `  -H "X-Checksum-Sha256: $(sha256sum app-1.2.0.tgz | cut -d' ' -f1)" \\\n` +
            `  ${url}/app/1.2.0/app-1.2.0.tgz`,
        });
      }
      return out;
    }
    default:
      return [{ title: "Repository URL", code: url }];
  }
}
