---
title: "npm: private registry and npmjs proxy"
description: "A private npm registry and npmjs.org proxy with Stashyard for npm, pnpm and Yarn: publish, dist-tags, npm audit, scoped packages and vulnerability blocking."
---
# npm packages

An npm registry for the npm CLI and clients that speak its registry API (pnpm, Yarn): install, `npm ci` with
lockfiles, publish (scoped and unscoped packages), dist-tags, deprecation, unpublish, `npm whoami`, `npm ping` and
`npm audit`. It is tested with the npm CLI, pnpm and Yarn (Berry).

Each repository is a registry at `/npm/<repository>/`: `https://registry.example.org/npm/npm/`.

| Kind | Behaviour |
| --- | --- |
| local | Publish and install. A published version is immutable unless `local.allowOverwrite` is `true` (or an [overwrite rule](../how-to/overwrite-rules.md) matching its tarball, `<name>/-/<name>-<version>.tgz`, allows it); publishing it again is refused with `409`, even with the same tarball, as on the npm registry. Dist-tags always move. `local.maxUploadSize` caps a tarball (default 128 MiB). |
| remote | Install through a cache of an upstream registry. Package documents (packuments) are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down (each node keeps recently used ones parsed in memory, by content, so a cache hit does not parse the document again; the cache holds up to 64 MiB of packument JSON, counted by the documents' size, and the parsed form takes more memory than that); tarballs are fetched once and checked against the upstream's `integrity` and `shasum`. |
| virtual | Install searches the members: a package's versions and dist-tags are merged, and for each version or tag the first member that has it wins. A package that a local member hosts is served from local members only: remote members' versions of the same name are left out (see below). Publish goes to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"npm-local","format":"npm","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"npmjs","format":"npm","kind":"remote",
  "remote":{"url":"https://registry.npmjs.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"npm","format":"npm","kind":"virtual",
  "virtual":{"members":["npm-local","npmjs"],"defaultDeploy":"npm-local"}}'
```

A remote of a private registry authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match package folders, a package's name followed by `/-`: write
`@example-org/**` for a scope and `left-pad/**` for one package (`left-pad` alone matches nothing).

## Use it

Point npm at the virtual repository in `.npmrc` (in the project, or `~/.npmrc`), with an API key as the token:

```ini
registry=https://registry.example.org/npm/npm/
//registry.example.org/npm/npm/:_authToken=${STASHYARD_API_KEY}
```

or only for your scope, leaving other packages on the default registry:

```ini
@example-org:registry=https://registry.example.org/npm/npm/
//registry.example.org/npm/npm/:_authToken=${STASHYARD_API_KEY}
```

Then `npm install`, `npm ci`, `npm publish`, `npm dist-tag add <pkg>@<version> <tag>`, `npm deprecate` and
`npm unpublish` work as with the public registry. Repositories with `anonymousRead` serve installs without a token.
Create API keys under **API keys** in the portal; `npm login` is not supported. The portal's **Set me up** tab shows
this configuration for each repository.

pnpm reads the same `.npmrc`. Yarn (2 and later) reads `.yarnrc.yml` instead:

```yaml
npmRegistryServer: "https://registry.example.org/npm/npm/"
npmAlwaysAuth: true
npmAuthToken: "${STASHYARD_API_KEY}"
```

Then `pnpm install`, `pnpm publish`, `yarn add`, `yarn install --immutable` and `yarn npm publish` work through the
virtual repository. Yarn 4.19 holds back versions published less than `npmMinimalAgeGate` ago, on this registry
too: set it to `0` in `.yarnrc.yml` to install a version you have just published.

Tarball links in package documents point at this server (the configured public URL), never at the upstream, so
lockfiles record `resolved` URLs on the registry and `npm ci` installs from it.

### Private packages and dependency confusion

When a local member of a virtual repository hosts a package, the virtual repository serves that package from its
local members only, whatever the member order and whatever the caller may read: versions of the same name on a remote (npmjs) are neither listed nor
downloadable through it. Someone publishing `private-lib@99.0.0` on the public registry therefore cannot get it
installed in place of your `private-lib`. Packages no local member hosts come from the remotes as usual. Use
scopes you own (`@example-org/...`) for private packages as well.

### Concurrent writes

Writes to one package (publish, dist-tags, deprecate, unpublish) are serialised across the cluster. A packument
written back by `npm deprecate` or `npm unpublish <pkg>@<version>` must carry the revision (`_rev`) the client read;
if a version was published or unpublished since, the write fails with `409` and the client can retry. Writes through
a virtual repository never unpublish versions left out of the document (npm then deletes the tarball explicitly),
and deprecation changes only the version's metadata, not its upload time, which age-based cleanup goes by.

## How packages are stored

| Path | What |
| --- | --- |
| `<name>/-/<name>-<version>.tgz` | a published or cached tarball, with its version document as metadata |
| `<name>/_npm/dist-tags.json` | a local package's dist-tags |
| `<name>/_npm/packument.json` | a remote's cached package document |

Scoped packages keep their scope as a folder: `@example-org/hello/-/hello-1.0.0.tgz`. The portal's browser shows the
tarballs; the `_npm` folders stay out of the listings. Permission targets see these paths: `@example-org/**` grants
a scope. Publishing checks the tarball's `integrity` (sha512) and `shasum` against what the client sent, streaming each tarball
to storage as the request is read. Dist-tags cannot look like versions or ranges (`1.0.0`, `v2`, `^1`), and a request
for a version resolves exact versions before tags.

## Vulnerability gate and audit

Tarballs are checked against the repository's [vulnerability policy](../vulnerabilities.md) when they are
downloaded: a blocked version fails the install with `403` and the reason. `npm audit` asks the registry's bulk
advisory endpoint, which answers from the same vulnerability data (OSV), so audit and the gate agree.

## Cleanup

[Cleanup rules](../cleanup.md) match tarball paths (`@example-org/**`, `**/-/*-0.*.tgz`). The `_npm` documents are
always kept.

## Known gaps

- The `package.json` inside a published tarball is not compared with the version document the client sent.
