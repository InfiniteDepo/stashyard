---
title: "Chef Supermarket server and proxy"
description: "Host Chef cookbooks and proxy the Supermarket with Stashyard: berks install, knife supermarket and shares over the Supermarket API, local, remote and virtual."
---
# Chef cookbooks (Chef Supermarket)

A Chef repository serves the part of the Supermarket API that Berkshelf (`berks install`) and `knife supermarket`
use, so both find and install cookbooks from it, and cookbooks are shared to it. It is tested with Berkshelf 8.1
and knife 19.0.

Each repository is a Supermarket at `/chef/<repository>`. Name it as a source in the Berksfile. For a repository
that needs credentials, use an `artifactory` source: Berkshelf sends its `api_key` in the `X-JFrog-Art-Api` header,
which Stashyard reads as an API key.

```ruby
# Berksfile
source({ artifactory: "https://registry.example.org/chef/chefs" }, api_key: ENV["STASHYARD_API_KEY"])

cookbook "apt"
```

```sh
export STASHYARD_API_KEY=<your API key>
berks install
```

For a repository that anyone may read, a plain `source "https://registry.example.org/chef/chefs"` is enough.

knife sends the user and password of a Supermarket URL as basic auth, so give it the API key there:

```sh
knife supermarket search apt -m https://<user>:<your API key>@registry.example.org/chef/chefs
knife supermarket show apt -m https://<user>:<your API key>@registry.example.org/chef/chefs
```

The `X-Ops-*` headers that knife signs its requests with are not checked: Stashyard has no Chef client keys, and
the request is authorised by the API key alone.

| Kind | Behaviour |
| --- | --- |
| local | Cookbooks you share (`POST /api/v1/cookbooks`). |
| remote | A cache of the Supermarket (or another server with its API). The upstream's universe is cached for `remote.metadataTTL` (default 10 minutes); a version's tarball is fetched once and kept, after it is checked (below). |
| virtual | A cookbook's versions from all members, local members first. A cookbook that a local member has is served from local members only (see below). Shares go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"chef-local","format":"chef","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"chef-remote","format":"chef","kind":"remote",
  "remote":{"url":"https://supermarket.chef.io"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"chefs","format":"chef","kind":"virtual",
  "virtual":{"members":["chef-local","chef-remote"],"defaultDeploy":"chef-local"}}'
```

A remote's `remote.url` is the URL the upstream's API paths (`/universe`, `/api/v1/cookbooks/...`) are appended to:
`https://supermarket.chef.io` for the public Supermarket, or `https://<host>/chef/<repository>` for another
Stashyard. The `file` links of its version documents must be URLs on its own host, or https URLs on a host
`remote.fileHosts` lists; a download may redirect to file storage elsewhere, as the public Supermarket's do. The
upstream's credentials go to its own host only. `remote.include` and `remote.exclude` match `<name>/` (`apt/**`).

A remote checks a version before it serves or caches its tarball:

- the upstream's version document must name the version asked for, and its `file` must be a link on the upstream's
  host (or an https link on a `remote.fileHosts` host);
- the tarball must have the size the upstream gives (`tarball_file_size`), and the SHA-256 it gives when it gives
  one (`tarball_sha256`, which Stashyard upstreams send; the public Supermarket gives none);
- the tarball must be a cookbook whose metadata names the same cookbook and version, with no links and no entry
  whose path is absolute or has a `..` part.

A version that fails is answered with `502` and not cached. Entries of the upstream's universe with a name or
version Stashyard cannot read, or whose `location_type` is not `opscode` or `supermarket`, are left out.

## The API

| Request | Answer |
| --- | --- |
| `GET /universe`, `GET /api/v1/universe` | Every cookbook version, with its dependencies and download URL, as Berkshelf reads it. |
| `GET /api/v1/cookbooks` | Cookbooks by name, in pages (`start`, and `items`, at most 100). |
| `GET /api/v1/search?q=<query>` | Cookbooks whose name, description or maintainer contains the query, in pages. Nothing found is an empty list. |
| `GET /api/v1/cookbooks/<name>` | A cookbook: its versions, newest first, and `latest_version`. |
| `GET /api/v1/cookbooks/<name>/versions/<version>` | A version: its `file`, `tarball_file_size`, `tarball_sha256` and dependencies. `latest` names the newest. |
| `GET /api/v1/cookbooks/<name>/versions/<version>/download` | A version's tarball, through the vulnerability gate. |
| `POST /api/v1/cookbooks` | Shares a cookbook (below). |
| `DELETE /api/v1/cookbooks/<name>` | Unshares a cookbook: deletes every version from a local repository (`delete` permission; a caller without it gets the same answer whether the cookbook exists or not). |
| `DELETE /api/v1/cookbooks/<name>/versions/<version>` | Deletes a version from a local repository (`delete` permission). |

Every path is under the repository's URL. Cookbook names are read without regard to case, as the Supermarket reads
them, and are stored and served in lowercase. A version in a path is written `1.2.3` or, as Berkshelf and knife
write it, `1_2_3`; `1.2` is read as `1.2.0`. Errors are JSON, with the messages clients show in `error_messages`.

## Share

Make a tarball of the cookbook's directory, which holds `metadata.json` or `metadata.rb`, and post it:

```sh
tar -czf my_cookbook.tgz my_cookbook
curl -f -u "$USER:$API_KEY" -F tarball=@my_cookbook.tgz -F 'cookbook={"category":"Other"}' \
  https://registry.example.org/chef/chefs/api/v1/cookbooks
```

The upload is the multipart form that `knife supermarket share` sends (a `tarball` file and a `cookbook` JSON field
with the category), or the tarball itself as the body (as the portal's Upload tab sends it). The metadata gives the
cookbook's name (lowercase letters, digits, `_` and `-`), version and dependencies. `metadata.rb` is read as data,
never run: only `name`, `version`, `depends` and the other fields written as literal strings are read, and a
`metadata.rb` without a literal version is refused (run `knife cookbook metadata` to write a `metadata.json`). A
tarball that holds a link, a special file, or an entry whose path is absolute or has a `..` part, is refused. A
version is immutable unless `local.allowOverwrite`: sharing the same tarball again succeeds, another is refused with
`409`. Sharing needs `deploy` on the repository and on the version's path (`<name>/...`); deleting needs `delete`.

`knife supermarket share` itself cannot share to Stashyard: it authenticates with Chef's signed `X-Ops-*` headers
only, and sends no other credentials. Use the request above, which sends the same form.

## Mixing local and remote repositories

When a virtual repository has a local member that has a cookbook, the remote members' versions of it are never
offered, and their tarballs are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my_cookbook` in the place of yours (dependency
confusion).

## Vulnerabilities

OSV has no Chef ecosystem, so the vulnerability gate holds no advisories for cookbooks. A version's tarball is an
artifact like any other for cleanup, legal holds and properties.

## Storage layout

```
<name>/<name>-<version>.tgz   a version's tarball (shared, or a remote's cached copy)
_chef/remote/universe.json    a remote's cached universe
```

A tarball's package URL is `pkg:chef/<name>@<version>`. Cleanup rules never delete a remote's cached documents, and
`keepLatest` keeps a cookbook's newest versions.

## Compatibility notes

- `knife supermarket download` follows the download link without the site URL's credentials, so it downloads from
  a repository that anyone may read only. Berkshelf sends its key with every request.
- `knife supermarket share` cannot authenticate to Stashyard (see Share).
- Users, collaborators, deprecation, adoption and the Supermarket's quality metrics are not served.
- Download counts and readmes are not recorded.
