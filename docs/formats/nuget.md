---
title: "NuGet: private feed and nuget.org proxy"
description: "A private NuGet v3 feed and nuget.org proxy with Stashyard for dotnet, nuget and Visual Studio: restore, search, push and delete, with vulnerability gates."
---
# NuGet packages (NuGet v3)

A NuGet v3 feed for dotnet, nuget and Visual Studio: restore through the package base address (flat container),
read registrations and search, push and delete with `dotnet nuget`. It is tested with the .NET 9 SDK.

Each repository is a package source whose service index is `/nuget/<repository>/v3/index.json`:
`dotnet nuget add source https://registry.example.org/nuget/nugets/v3/index.json` adds it, and
`dotnet nuget push --source` that source pushes to it.

| Kind | Behaviour |
| --- | --- |
| local | Push, delete and restore. A version is immutable unless `local.allowOverwrite` is `true`: pushing a different package with the same ID and version is refused with `409`, while the same package again succeeds, so a retried push works. `local.maxUploadSize` caps a package. |
| remote | Restore through a cache of an upstream NuGet v3 feed (`https://api.nuget.org/v3/index.json`, or any v3 feed). The upstream's service index and each package's version list are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; packages and manifests are fetched once and kept. |
| virtual | Restore searches the members. A package that a local member hosts is served from local members only, their versions merged; remote members' versions of the same ID are left out (see below). Any other package comes from the members that have it, versions merged, the first member to list a version serving it. Pushes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"nuget-local","format":"nuget","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"nuget-org","format":"nuget","kind":"remote",
  "remote":{"url":"https://api.nuget.org/v3/index.json"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"nugets","format":"nuget","kind":"virtual",
  "virtual":{"members":["nuget-local","nuget-org"],"defaultDeploy":"nuget-local"}}'
```

A remote's URL is the upstream's service index; a URL that does not end in `index.json` gets `/v3/index.json`
appended. A private feed authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match package folders, which are lower-case IDs (`example.*/**`).

The upstream's service index names where packages are fetched from (its `PackageBaseAddress`). That address must
be on the upstream's own host, or on a host listed in `remote.fileHosts`; another host never gets the remote's
credentials, nor is reached over plain http from an https upstream. nuget.org serves both from `api.nuget.org`.

## Use it

```sh
dotnet nuget add source https://registry.example.org/nuget/nugets/v3/index.json --name stashyard \
  --username "$USER" --password "$API_KEY" --store-password-in-clear-text
dotnet add package Newtonsoft.Json
dotnet nuget push bin/Release/MyLib.1.0.0.nupkg --source stashyard --api-key "$API_KEY"
dotnet nuget delete MyLib 1.0.0 --source stashyard --api-key "$API_KEY" --non-interactive
```

Or in `nuget.config`, with `<clear />` so that restores go only through Stashyard:

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="stashyard" value="https://registry.example.org/nuget/nugets/v3/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <stashyard>
      <add key="Username" value="%USER%" />
      <add key="ClearTextPassword" value="%API_KEY%" />
    </stashyard>
  </packageSourceCredentials>
</configuration>
```

NuGet refuses plain http sources unless the source has `allowInsecureConnections="true"`.

Restores authenticate with HTTP basic auth (any username, an API key as the password); pushes and deletes send the
API key in `X-NuGet-ApiKey`, which Stashyard reads as a bearer token. Pushing needs the deploy permission on the
package's folder (`mylib/`) in the repository pushed to and in the virtual repository's deploy target, and is
refused with `401` before the package is read when no key is sent; deleting needs delete.

## Dependency confusion

A virtual repository that has both a local and a remote member serves a locally hosted package from local members
only: if `nuget-local` hosts `MyLib`, a `MyLib` published on nuget.org, at any version, is not offered by `nugets`.
This holds whatever the caller may read.

## Repository layout

IDs and versions are stored in lower case, and versions normalized as NuGet does (`1.0` is `1.0.0`, `1.0.0.0` is
`1.0.0`, build metadata is dropped):

| Path | Contents |
| --- | --- |
| `<id>/<version>/<id>.<version>.nupkg` | A version, with its manifest as metadata |
| `<id>/<version>/<id>.nuspec` | Its manifest |
| `<id>/_nuget/index.json` | A remote's cached version list |
| `_nuget/index.json` | A remote's cached upstream service index |

The `_nuget` folders are hidden in listings and never removed by cleanup rules. Packages carry a package URL
(`pkg:nuget/<id>@<version>`) for the [vulnerability gate](../vulnerabilities.md) and cleanup by version; the gate
blocks `.nupkg` downloads, not manifests.

A version's `.nupkg` and `.nuspec` are one unit: a push writes the `.nuspec` first and the `.nupkg` last (versions
are listed by their `.nupkg`, so an interrupted push is not listed), and cleanup keeps a selected `.nuspec` while
its `.nupkg` stays, deletes it after a selected `.nupkg`, and keeps the `.nupkg` while its `.nuspec` is on legal
hold.

## Compatibility notes

- Registrations are generated, with every version inlined in one page. Versions Stashyard stores carry their
  manifest's metadata and dependency groups; versions only an upstream has carry their ID and version, which is
  all restore needs (it reads dependencies from the `.nuspec` in the flat container). Registration leaf URLs are
  identifiers, not served.
- Search covers packages stored or cached here, matching IDs that contain every query term (`packageid:` and `id:`
  prefixes are accepted); it does not ask upstreams. Download counts are always 0.
- Delete removes the version (the API's "unlist" is a delete here); there is no relisting.
- Symbol packages (`.snupkg`), the v2 (OData) API and package signing checks are not supported.
