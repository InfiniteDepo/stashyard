---
title: "RubyGems: private gem server and rubygems.org proxy"
description: "A private gem server and rubygems.org proxy with Stashyard for gem and Bundler: the compact index, gem push and yank, caching and OSV vulnerability blocking."
---
# Ruby gems (RubyGems and Bundler)

A gem server for gem and Bundler: install through the
[compact index](https://guides.rubygems.org/rubygems-org-compact-index-api/) (`versions`, `info/<gem>`, `names`) or
the legacy index (`specs.4.8.gz`, quick gemspecs), push and yank with `gem`. It is tested with gem and Bundler.

Each repository is a gem source at `/rubygems/<repository>/`: Bundler and gem install from
`https://registry.example.org/rubygems/gems/`, and `gem push --host https://registry.example.org/rubygems/gems`
pushes to it.

| Kind | Behaviour |
| --- | --- |
| local | Push, yank and install. A version is immutable unless `local.allowOverwrite` is `true`: pushing a different gem with the same name, version and platform is refused with `409`, while the same gem again succeeds, so a retried push works. `local.maxUploadSize` caps a gem. |
| remote | Install through a cache of an upstream gem server (`https://rubygems.org`, or any server with the compact index). The versions file and each gem's `info` entry are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; gems are fetched once and checked against the sha256 the upstream's compact index lists and against their own specification. |
| virtual | Install searches the members. A gem that a local member hosts is served from local members only, their versions merged; remote members' versions of the same name are left out (see below). Any other gem comes from the first remote member that has it. Pushes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"gems-local","format":"rubygems","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"rubygems-org","format":"rubygems","kind":"remote",
  "remote":{"url":"https://rubygems.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"gems","format":"rubygems","kind":"virtual",
  "virtual":{"members":["gems-local","rubygems-org"],"defaultDeploy":"gems-local"}}'
```

A remote of a private gem server authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match gem folders (`example-org-*/**`).

## Use it

Install clients authenticate with HTTP basic auth: your username and an API key (create one under **API keys** in
the portal). Repositories with `anonymousRead` serve installs without credentials.

Bundler (`Gemfile`), with the credentials in Bundler's configuration:

```ruby
source "https://registry.example.org/rubygems/gems/"
```

```sh
bundle config set --global https://registry.example.org/rubygems/gems/ "$USER:$API_KEY"
```

gem, with the credentials in the source URL:

```sh
gem sources --clear-all --add https://$USER:$API_KEY@registry.example.org/rubygems/gems/
```

Push and yank send the API key as it is, in `GEM_HOST_API_KEY` (or `~/.gem/credentials`):

```sh
export GEM_HOST_API_KEY=$API_KEY
gem push --host https://registry.example.org/rubygems/gems my_gem-1.0.0.gem
gem yank --host https://registry.example.org/rubygems/gems my_gem -v 1.0.0
```

Pushing needs the deploy permission on the gem's folder (`my_gem/`) in the repository pushed to and in the virtual
repository's deploy target; yanking needs delete. Yank removes the version, as deleting the file would.

## Dependency confusion

A virtual repository that has both a local and a remote member serves a locally hosted gem from local members
only: if `gems-local` hosts `my_gem`, a `my_gem` published on rubygems.org, at any version, is not offered by
`gems`. This holds whatever the caller may read. Gems that no local member hosts come from remote members, the
first that lists a gem serving all its versions.

## Repository layout

| Path | Contents |
| --- | --- |
| `<gem>/<gem>-<version>[-<platform>].gem` | A version, with its specification as metadata |
| `<gem>/_rubygems/info` | A remote's cached compact index entry |
| `<gem>/_rubygems/<gem>-<version>.gemspec.rz` | A remote's cached quick specification |
| `_rubygems/versions`, `_rubygems/*specs.4.8.gz` | A remote's cached indexes |

The `_rubygems` folders are hidden in listings and never removed by cleanup rules. Gems carry a package URL
(`pkg:gem/<name>@<version>`, with `?platform=` for platform gems) for the [vulnerability gate](../vulnerabilities.md)
and cleanup by version.

## Compatibility notes

- The compact index documents a local or virtual repository serves are generated, so they ignore `Range` requests:
  Bundler then replaces its copy instead of appending to it. `ETag` and `If-None-Match` still avoid transfers.
- The legacy index of a local or virtual repository lists what the versions file lists; a remote's is its
  upstream's.
- `versions`, `names` and the legacy index of a local or virtual repository are built per request from every gem's
  stored specification and each remote's versions file, which costs time and memory proportional to their size
  (tens of MiB with a rubygems.org remote). The versions file's `ETag` is its MD5, as Bundler expects; a
  revalidation with an unchanged file is answered `304` without rebuilding it.
- The dependency API (`/api/v1/dependencies`) is not served: Bundler and gem use the compact index.
