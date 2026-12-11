# npm packages

An npm registry for the npm CLI and clients that speak its registry API (pnpm, Yarn): install, `npm ci` with
lockfiles, publish (scoped and unscoped packages), dist-tags, deprecation, unpublish, `npm whoami`, `npm ping` and
`npm audit`. It is tested with the npm CLI.

Each repository is a registry at `/npm/<repository>/`: `https://registry.example.org/npm/npm/`.

| Kind | Behaviour |
| --- | --- |
| local | Publish and install. A published version is immutable unless `local.allowOverwrite` is `true`; publishing it again is refused with `409`. `local.maxUploadSize` caps a tarball (default 512 MiB per publish). |
| remote | Install through a cache of an upstream registry. Package documents (packuments) are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; tarballs are fetched once and checked against the upstream's `integrity` and `shasum`. |
| virtual | Install searches the members: a package's versions and dist-tags are merged, and for each version or tag the first member that has it wins. Publish goes to the default deploy target. |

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
`remote.include` and `remote.exclude` match package names (`@example-org/**`).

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

Tarball links in package documents point at this server (the configured public URL), never at the upstream, so
lockfiles record `resolved` URLs on the registry and `npm ci` installs from it.

## How packages are stored

| Path | What |
| --- | --- |
| `<name>/-/<name>-<version>.tgz` | a published or cached tarball, with its version document as metadata |
| `<name>/_npm/dist-tags.json` | a local package's dist-tags |
| `<name>/_npm/packument.json` | a remote's cached package document |

Scoped packages keep their scope as a folder: `@example-org/hello/-/hello-1.0.0.tgz`. The portal's browser shows the
tarballs; the `_npm` folders stay out of the listings. Permission targets see these paths: `@example-org/**` grants
a scope. Publishing checks the tarball's `integrity` (sha512) and `shasum` against what the client sent.

## Vulnerability gate and audit

Tarballs are checked against the repository's [vulnerability policy](../vulnerabilities.md) when they are
downloaded: a blocked version fails the install with `403` and the reason. `npm audit` asks the registry's bulk
advisory endpoint, which answers from the same vulnerability data (OSV), so audit and the gate agree.

## Cleanup

[Cleanup rules](../cleanup.md) match tarball paths (`@example-org/**`, `**/-/*-0.*.tgz`). The `_npm` documents are
always kept.
