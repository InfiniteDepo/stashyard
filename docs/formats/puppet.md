---
title: "Puppet Forge server and proxy"
description: "Host Puppet modules and proxy the Puppet Forge with Stashyard: puppet module install, r10k and publishes over the Forge v3 API, local, remote and virtual repos."
---
# Puppet modules (Puppet Forge)

A Puppet repository serves the part of the Puppet Forge API (version 3) that `puppet module install` and r10k use,
so both install modules from it, and modules are published to it. It is tested with puppet 8.10 and r10k 5.0.

Each repository is a Forge at `/puppet/<repository>`. Point `puppet module install` at it with the
`module_repository` setting, and give an API key with `forge_authorization`:

```sh
puppet config set module_repository https://registry.example.org/puppet/puppets --section main
puppet config set forge_authorization 'Bearer <your API key>' --section main
puppet module install puppetlabs-stdlib
```

r10k takes the same URL as `forge.baseurl` in `r10k.yaml`, and the key as `forge.authorization_token`:

```yaml
forge:
  baseurl: 'https://registry.example.org/puppet/puppets'
  authorization_token: 'Bearer <your API key>'
```

```ruby
# Puppetfile
mod 'puppetlabs-stdlib', '9.6.0'
mod 'puppetlabs-concat', :latest
```

A key sent without `Bearer`, as r10k sends a token that is not 64 hex digits, is taken as a bearer token too.

| Kind | Behaviour |
| --- | --- |
| local | Modules you publish (`POST /v3/releases`). |
| remote | A cache of the Forge (or another server with its API). A module's releases are cached for `remote.metadataTTL` (default 10 minutes); a release's file is fetched once and kept, checked against the SHA-256 and size the upstream gives. |
| virtual | A module's releases from all members, local members first. A module that a local member has is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"puppet-local","format":"puppet","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"puppet-remote","format":"puppet","kind":"remote",
  "remote":{"url":"https://forgeapi.puppet.com"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"puppets","format":"puppet","kind":"virtual",
  "virtual":{"members":["puppet-local","puppet-remote"],"defaultDeploy":"puppet-local"}}'
```

A remote's `remote.url` is the URL the upstream's API paths (`/v3/releases`, ...) are appended to, as clients
append them: `https://forgeapi.puppet.com` for the Forge, or `https://<host>/puppet/<repository>` for another
Stashyard. Its pagination links and file URIs must be paths on it or URLs on its own host; a file is also fetched
over https from a host `remote.fileHosts` lists. The upstream's credentials go to its own host only. A release the
upstream marks deleted, or that names another module or version than asked, is left out. `remote.include` and
`remote.exclude` match `<owner>/<name>/` (`puppetlabs/**`).

## The API

| Request | Answer |
| --- | --- |
| `GET /v3/releases?module=<owner>-<name>` | A module's releases, newest version first, in pages (`limit`, at most 100, and `offset`), with the `pagination.next` link puppet follows. Other filters are not served. |
| `GET /v3/releases/<owner>-<name>-<version>` | A release: its `metadata.json`, `file_uri`, `file_sha256` and `file_md5`. |
| `GET /v3/modules/<owner>-<name>` | A module: its `current_release` (the newest), which r10k installs for `:latest`, and its releases. |
| `GET /v3/files/<owner>-<name>-<version>.tar.gz` | A release's file, through the vulnerability gate. |
| `POST /v3/releases` | Publishes a release (below). |
| `DELETE /v3/releases/<owner>-<name>-<version>` | Deletes a release from a local repository (`delete` permission). |

Every path is under the repository's URL, and the API's own links (`uri`, `file_uri`, `pagination.next`) are paths
that clients append to it. Errors are JSON, with the message clients show in `message`.

## Publish

Build a module with `pdk build` (or any tool that makes the same archive: a `.tar.gz` with one top directory that
holds `metadata.json`), then post it:

```sh
pdk build
curl -f -u "$USER:$API_KEY" -F file=@pkg/my_org-my_module-1.0.0.tar.gz \
  https://registry.example.org/puppet/puppets/v3/releases
```

The upload is a multipart `file` field, the JSON body `{"file": "<the archive, base64>"}` that the puppet_forge gem
sends, or the archive itself as the body (as the portal's Upload tab sends it). `metadata.json` gives the module's
name (`<owner>-<name>`: the owner letters and digits, the name lowercase letters, digits and underscores), version (a
semantic version) and dependencies. A release is immutable unless `local.allowOverwrite`: publishing the same file
again succeeds, another is refused with `409`. Publishing needs `deploy` on the repository and on the release's path
(`<owner>/<name>/...`); deleting needs `delete`.

`pdk release publish` posts to `/v3/releases` at the root of the host it is given, so it can publish only to a
Forge served at the root of its host, not to `/puppet/<repository>`: use the request above.

## Mixing local and remote repositories

When a virtual repository has a local member that has a module, the remote members' releases of it are never
offered, and their files are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my_org-my_module` in the place of yours (dependency
confusion).

## Vulnerabilities

OSV has no Puppet ecosystem, so the vulnerability gate holds no advisories for modules. A release's file is
an artifact like any other for cleanup, legal holds and properties.

## Storage layout

```
<owner>/<name>/<owner>-<name>-<version>.tar.gz   a release's file (published, or a remote's cached copy)
_puppet/remote/<owner>-<name>.json               a remote's cached releases of a module
```

A file's package URL is `pkg:puppet/<owner>/<name>@<version>`. Cleanup rules never delete a remote's cached
documents, and `keepLatest` keeps a module's newest releases.

## Compatibility notes

- Search (`GET /v3/modules?query=`, `puppet module search`) and user pages (`/v3/users`) are not served.
- A module's deprecation is passed on from a remote's upstream; local modules cannot be deprecated.
- Download counts, readmes, changelogs and the Forge's quality scores are not recorded.
- Module names are taken as given: `puppetlabs-stdlib` and `PuppetLabs-stdlib` are two modules.
