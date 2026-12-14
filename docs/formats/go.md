---
title: "Go modules: private GOPROXY and proxy.golang.org cache"
description: "A private Go module proxy with Stashyard: the GOPROXY protocol, a proxy.golang.org cache, checksum database pass-through, private modules and OSV checks."
---
# Go modules (GOPROXY)

A module proxy for the go command, speaking the [GOPROXY protocol](https://go.dev/ref/mod#goproxy-protocol)
(`@v/list`, `.info`, `.mod`, `.zip`, `@latest`), with a proxy of the
[checksum database](https://go.dev/ref/mod#checksum-database) so clients that reach only this server can still
verify modules. It is tested with the go command.

Each repository is a proxy at `/go/<repository>/`: `GOPROXY=https://registry.example.org/go/gomods`.

| Kind | Behaviour |
| --- | --- |
| local | Upload module zips and serve them. A version is immutable unless `local.allowOverwrite` is `true`: uploading a different zip for the same version is refused with `409`, while the same zip again succeeds. `local.maxUploadSize` caps a zip (the go command's own limit is 500 MiB). |
| remote | A cache of an upstream module proxy (`https://proxy.golang.org`, or any GOPROXY server). Version lists and `@latest` are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; `.info`, `.mod` and `.zip` files are fetched once and kept. Version queries (`@v/main.info`) pass through uncached. |
| virtual | Version lists are merged; a version's files come from the first member that has them. A module that a local member hosts is served from local members only: remote members' versions of the same path are left out (see below). |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"go-local","format":"go","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"go-proxy","format":"go","kind":"remote",
  "remote":{"url":"https://proxy.golang.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"gomods","format":"go","kind":"virtual",
  "virtual":{"members":["go-local","go-proxy"]}}'
```

A remote of a private proxy authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match module folders, which use the protocol's case encoding: an upper-case
letter is `!` and the lower-case letter (`github.com/!azure/**` for `github.com/Azure/...`).

## Use it

```sh
go env -w GOPROXY=https://registry.example.org/go/gomods
go env -w GONOSUMDB=example.org/private/*     # modules the public checksum database does not know
```

The go command reads credentials from `~/.netrc` (`machine registry.example.org login <user> password <api key>`),
or from `GOAUTH`, and sends them over `https` only. Repositories with `anonymousRead` need none.

Keep private modules in `GONOSUMDB` (or `GOPRIVATE`, which also bypasses the proxy, so prefer `GONOSUMDB` to get
them through Stashyard): sum.golang.org has never seen them and the go command would refuse them.

### The checksum database

Remote and virtual repositories answer `sumdb/sum.golang.org/...`, so the go command verifies modules through the
proxy instead of contacting sum.golang.org itself (it asks `sumdb/<db>/supported` first). A database's name is its
host, which a remote contacts directly, without the upstream's credentials: proxy.golang.org does not proxy the
database. Tiles (full or partial, which never change) are cached for good, other responses for the metadata TTL,
so verification also works while the database is unreachable, for what was verified before. A private checksum database is proxied when its name is
listed in the remote's `remote.fileHosts` (fetched with the scheme of the remote's own URL).

A remote that knows a database's key (sum.golang.org's is built in; give others in `remote.sumdbKeys`, in the go
command's `GOSUMDB` form `<name>+<hash>+<key>`) keeps one tree head for it: the largest signed tree it has verified
and proved to contain the previous head. Every lookup and `/latest` is served with that tree, after the remote has
read through its cache the tiles proving the record is in it, so a clean client verifies everything it is served
against one tree, with tiles that are cached, also while the database is unreachable. The head never moves back;
a tree note that does not verify is rejected, and a lookup the head cannot hold fails (the go command can retry).
For a database without a known key the remote passes the answers through as they come.

Checksum database responses are public and reveal nothing of a repository's contents, so any read permission in
the repository asked, even one limited to some paths, reaches them through every remote member; anonymous callers
need `anonymousRead`.

The go command checks every `.mod` and `.zip` it downloads against `go.sum` or the checksum database, which also
covers what a remote's cache serves.

## Upload modules

There is no upload command in the go toolchain: upload the module zip, built as the go command builds it (for
example with `zip.CreateFromDir` from `golang.org/x/mod/zip`), with `PUT`:

```sh
curl -f -u "$USER:$API_KEY" -T module.zip \
  https://registry.example.org/go/go-local/example.org/private/mod/@v/v1.0.0.zip
```

The zip is checked as the go command checks it: every file under `<module>@<version>/`, file names and sizes
within the limits, the version a valid release version for the path (`/v2` for v2, `+incompatible` where it
applies), and the zip's `go.mod` declaring the module path. The `.mod` file is the zip's `go.mod` (a one-line
`module` line if it has none) and the `.info` file records the upload time. Uploading needs the deploy permission
on the module's folder; `DELETE` of the same URL removes the version (with the delete permission).

## Dependency confusion

A virtual repository that has both a local and a remote member serves a locally hosted module from local members
only: if `go-local` hosts `example.org/private/mod`, versions of that path from the remote are not offered by
`gomods`. This holds whatever the caller may read.

## Repository layout

| Path | Contents |
| --- | --- |
| `<module>/@v/<version>.zip`, `.mod`, `.info` | A version |
| `<module>/@v/list`, `<module>/@latest` | A remote's cached version list and latest version |
| `_sumdb/<db>/...` | A remote's cached checksum database tiles and lookups, and its tree head (`head`) |

Paths use the protocol's case encoding. The `_sumdb` folder is hidden in listings; it and the cached lists are
never removed by cleanup rules. A version's files carry its package URL (`pkg:golang/<module>@<version>`) for
cleanup by version and the [vulnerability gate](../vulnerabilities.md), which applies to zips: the go command
reads the `.mod` of every version in a module graph, including versions it never builds, so those are never
blocked.

Cleanup treats a version's three files as one: rules see each file (a `.zip` is downloaded far less often than its
`.info`), but a selected `.info` or `.mod` stays while its `.zip` does, and a selected `.zip` takes the `.info` and
`.mod` with it, after it, unless either is on legal hold. Version lists and `@latest` of a local repository come
from its zips, so a listed version can always be downloaded; an upload writes the `.mod` and `.info` before the
`.zip`, so an interrupted upload is not listed, and the next upload of the version finishes it.
