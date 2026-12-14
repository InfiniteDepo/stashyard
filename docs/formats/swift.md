---
title: "Swift package registry: private registry and proxy"
description: "A private Swift package registry with Stashyard (SE-0292 API v1): swift package resolve, package-registry login and publish, and caches of upstream registries."
---
# Swift packages (Swift package registry)

A Swift repository is a Swift package registry (the registry service of SE-0292, API version 1):
`swift package resolve`, `swift build`, `swift package-registry login`, `set` and `publish` work against it, as does
Xcode's registry support. It is tested with Swift 6.4.

Each repository is a registry at `/swift/<repository>`. SwiftPM reaches registries over https only, so serve the
server over https (or behind a TLS-terminating proxy). Log in with an API key, set the registry, and depend on
packages by their identifier (`<scope>.<name>`):

```sh
swift package-registry login https://registry.example.org/swift/swifts --token "$API_KEY"
swift package-registry set https://registry.example.org/swift/swifts
```

```swift
dependencies: [
    .package(id: "apple.swift-collections", from: "1.1.0"),
],
```

| Kind | Behaviour |
| --- | --- |
| local | Publish, delete and download of releases. A release is immutable unless `local.allowOverwrite` is `true`: publishing a different archive for the same version is refused with `409`, while the same archive again succeeds. `local.maxUploadSize` caps an archive. |
| remote | A cache of an upstream: another Swift package registry, or GitHub itself (see below). Release lists are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; a release's metadata and source archive are fetched once and kept, the archive checked against the upstream's checksum. |
| virtual | Merges the members' releases of a package. A package that a local member hosts is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"swift-local","format":"swift","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"swift-github","format":"swift","kind":"remote",
  "remote":{"url":"https://github.com"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"swifts","format":"swift","kind":"virtual",
  "virtual":{"members":["swift-local","swift-github"],"defaultDeploy":"swift-local"}}'
```

`remote.include` and `remote.exclude` match `<scope>/<name>/` (`apple/**`).

### GitHub as the upstream

A remote whose URL is `https://github.com` serves public GitHub repositories as packages: the scope is the owner and
the name the repository (`apple.swift-collections` is github.com/apple/swift-collections), its releases are its tags
that are semantic versions (`1.2.3` or `v1.2.3`). Tags are read from GitHub's git endpoint, and a release's archive is
the tag's zip from `codeload.github.com` (which must be in `remote.fileHosts`; it is by default), fetched once,
without credentials, and kept. Its checksum, which SwiftPM records in `Package.resolved`, is that of the cached zip.
GitHub builds these zips on request, so the first checksum is kept for good: should cleanup delete the cached zip,
a zip fetched again with other bytes is refused rather than breaking every `Package.resolved` that recorded it.
Repositories whose names are not valid package names (with a `.`, say) cannot be served.

### Another registry as the upstream

Any other URL is a Swift package registry. A private one authenticates with `remote.username` and `remote.password`
(basic auth), or `remote.password` alone (a bearer token). Withdrawn releases (those it lists with a `problem`) are left
out. A release list paged with `Link: <...>; rel="next"` is followed on the upstream's host, up to 20 pages.

## Publish

From the package's directory:

```sh
swift package-registry publish mona.LinkedList 1.0.0 --url https://registry.example.org/swift/swifts
```

`publish` builds the source archive (with `swift package archive-source`) and sends it with `package-metadata.json`
if there is one. Every entry of the archive must be in one top-level directory with `Package.swift` directly in it, as
`swift package archive-source` makes it (SwiftPM strips that directory); alternative manifests
(`Package@swift-5.9.swift`, up to 64) are served too. Signed releases are not supported. List the package's source
repository in the metadata's `repositoryURLs` so that `identifiers?url=` finds it (and SwiftPM can use the registry
in place of a git dependency with `--replace-scm-with-registry`). To remove a release:

```sh
curl -u "$USER:$API_KEY" -X DELETE https://registry.example.org/swift/swifts/mona/linkedlist/1.0.0
```

## Mixing local and remote packages

When a virtual repository has a local member that hosts a package (any version), the remote members' releases of that
package are left out, and their archives are not fetched. Likewise, when a local member has a package from a source
repository, `identifiers?url=` does not ask remote members. This holds whatever the caller may read, and through nested
virtual repositories. It stops an upstream from serving a newer release in the place of a private package
(dependency confusion).

## Storage layout

```
<scope>/<name>/<version>.zip   a release's source archive (published, or a remote's cached copy), with its manifests
_swift/...                     a remote's cached release lists, release metadata and tag lists, and GitHub archives' checksums
```

Scopes and names are case-insensitive and stored lowercase. An archive's package URL names its source repository
when the release's metadata gives one (`pkg:swift/github.com/apple/swift-collections@1.1.4`, as OSV's SwiftURL
ecosystem names packages), else its scope and name; the vulnerability gate checks the former against OSV. Cleanup rules
never delete a remote's cached documents or kept checksums, and `keepLatest` keeps each package's (each
`<scope>/<name>`'s) newest versions in semantic version order.

## Compatibility notes

- Manifests come from the source archive, so a remote fetches a release's archive the first time SwiftPM asks for
  its `Package.swift`.
- `swift package-registry login` posts to the URL it is given; the server accepts that as well as `<registry>/login`.
