---
title: "Vagrant boxes: private box server and Vagrant Cloud proxy"
description: "Host Vagrant boxes and proxy Vagrant Cloud with Stashyard: the Vagrant Cloud API v2 for vagrant box add and vagrant cloud publish, with versions and providers."
---
# Vagrant boxes (Vagrant Cloud API)

A Vagrant repository serves the Vagrant Cloud API (version 2), so `vagrant box add` adds boxes from it and
`vagrant cloud publish` publishes boxes to it. It is tested with Vagrant 2.4.9.

Each repository is a Vagrant Cloud server at `/vagrant/<repository>`. Point vagrant at it with
`VAGRANT_SERVER_URL`, and give an API key as `VAGRANT_CLOUD_TOKEN`. vagrant sends the key to that host only. Box
names are case-insensitive, as Vagrant Cloud's are:

```sh
export VAGRANT_SERVER_URL=https://registry.example.org/vagrant/vagrants
export VAGRANT_CLOUD_TOKEN=<your API key>
vagrant box add generic/alpine318 --provider virtualbox
```

In a `Vagrantfile`, `config.vm.box = "generic/alpine318"` resolves the same way. Leave `HCP_CLIENT_ID` and
`HCP_CLIENT_SECRET` unset: with them, vagrant asks HashiCorp Cloud Platform for a token rather than using
`VAGRANT_CLOUD_TOKEN`.

| Kind | Behaviour |
| --- | --- |
| local | Boxes you publish with `vagrant cloud publish` (or the API it uses). |
| remote | A cache of Vagrant Cloud (or another server with its API). A box's metadata is cached for `remote.metadataTTL` (default 10 minutes); a box file is fetched once and kept, checked against the checksum the upstream gives. |
| virtual | A box's versions from all members, local members first. A box that a local member has is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"vagrant-local","format":"vagrant","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"vagrant-remote","format":"vagrant","kind":"remote",
  "remote":{"url":"https://vagrantcloud.com"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"vagrants","format":"vagrant","kind":"virtual",
  "virtual":{"members":["vagrant-local","vagrant-remote"],"defaultDeploy":"vagrant-local"}}'
```

A remote's `remote.url` is the server whose `/api/v2/vagrant/<org>/<name>` gives a box's metadata (for Vagrant
Cloud, `https://vagrantcloud.com`). Its `remote.password` is sent as a bearer token. Only released versions are
offered, and only providers whose box file is on the upstream's own host (following its redirects, as Vagrant
Cloud's go to its object store), or over https on a host `remote.fileHosts` lists, with a checksum this server can
check (`md5`, `sha1`, `sha256`, `sha384` or `sha512`). The upstream's credentials go to its own host only.
`remote.include` and `remote.exclude` match `<org>/<name>/` (`generic/**`).

Metadata names each provider's box file at this repository
(`/vagrant/<repository>/boxes/<org>/<name>/<version>/<provider>/<architecture>.box`), so vagrant downloads
through it.

## Publish

```sh
vagrant cloud publish my-org/my-box 1.0.0 virtualbox my-box.box --architecture amd64 --release --force
```

`vagrant cloud publish` creates the box, the version and the provider as needed, uploads the box file to a URL the
server gives (valid for an hour, and enough on its own: the upload carries no credentials), and releases the
version. The box file's SHA-256 becomes the provider's checksum. Creating boxes, versions and providers needs
deploy permission on `<org>/<name>/`; deleting them needs delete permission.

A version is offered only once released, and a released version's box file is immutable unless
`local.allowOverwrite`: uploading the same file again succeeds, another is refused with `409`. A provider created
with a `url` (and no upload) is offered at that URL, as Vagrant Cloud does. To revoke or delete a version:

```sh
curl -H "Authorization: Bearer $API_KEY" -X PUT \
  https://registry.example.org/vagrant/vagrant-local/api/v2/box/my-org/my-box/version/1.0.0/revoke
curl -H "Authorization: Bearer $API_KEY" -X DELETE \
  https://registry.example.org/vagrant/vagrant-local/api/v2/box/my-org/my-box/version/1.0.0
```

## Mixing local and remote repositories

When a virtual repository has a local member that has a box, the remote members' versions of it are never offered,
and their box files are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my-org/my-box` in the place of yours (dependency
confusion).

## Storage layout

```
<org>/<name>/<version>/<provider>/<architecture>.box   a box file (uploaded, or a remote's cached copy)
_vagrant/boxes/<org>/<name>.json                       a local box: its versions and providers
_vagrant/remote/<org>/<name>.json                      a remote's cached metadata of a box
```

A box file's package URL is `pkg:vagrant/<org>/<name>@<version>`. Cleanup rules never delete box documents or a
remote's cached metadata, and `keepLatest` keeps a box's newest versions for each provider and architecture
(ordered as RubyGems versions, as vagrant orders them), so a newer version for one never deletes the only box for
another. A provider whose box file cleanup deleted is no longer offered.

## Compatibility notes

- Organizations need not be created first: creating a box in one creates it. `GET /api/v2/user/<org>` lists its
  boxes the caller may read.
- Two-factor authentication, box search, download counts and `vagrant cloud auth login` (which creates a token
  from a username and password) are not served: create an API key in Stashyard instead.
- A remote's providers without a checksum are not offered.
