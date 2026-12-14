---
title: "Ansible Galaxy collections: private server and proxy"
description: "Host Ansible collections and proxy Ansible Galaxy with Stashyard: ansible-galaxy install and publish over the Galaxy v3 API, local, remote and virtual repos."
---
# Ansible collections (Ansible Galaxy)

An Ansible repository serves the Galaxy API (version 3), so `ansible-galaxy` installs collections from it and
publishes collections to it. It is tested with ansible-core 2.22.

Each repository is a Galaxy server at `/ansible/<repository>/`. Point `ansible-galaxy` at it in `ansible.cfg`, and
give an API key as the token:

```ini
[galaxy]
server_list = stashyard

[galaxy_server.stashyard]
url = https://registry.example.org/ansible/ansibles/
token = <your API key>
```

```sh
ansible-galaxy collection install community.general
ansible-galaxy collection install -r requirements.yml
```

| Kind | Behaviour |
| --- | --- |
| local | Collections you publish with `ansible-galaxy collection publish`. |
| remote | A cache of Galaxy (or another server with its API). A collection's versions and a version's details are cached for `remote.metadataTTL` (default 10 minutes); an archive is fetched once and kept, checked against the SHA-256 and size the upstream gives. |
| virtual | A collection's versions from all members, local members first. A collection that a local member has is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"ansible-local","format":"ansible","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"ansible-remote","format":"ansible","kind":"remote",
  "remote":{"url":"https://galaxy.ansible.com/api/"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"ansibles","format":"ansible","kind":"virtual",
  "virtual":{"members":["ansible-local","ansible-remote"],"defaultDeploy":"ansible-local"}}'
```

A remote's `remote.url` is the upstream's API root, the URL whose answer lists `available_versions` (for Galaxy,
`https://galaxy.ansible.com/api/`). Its `remote.password` is sent as a bearer token (Automation Hub's, for example).
An archive is fetched from the upstream's own host (following its redirects), or over https from a host
`remote.fileHosts` lists; the upstream's credentials go to its own host only. `remote.include` and `remote.exclude`
match `<namespace>/<name>/` (`community/**`).

## Publish

```sh
ansible-galaxy collection build
ansible-galaxy collection publish my_ns-my_collection-1.0.0.tar.gz
```

The archive's `MANIFEST.json` gives the collection's namespace, name, version and dependencies; a file named for
another version, or whose SHA-256 is not the one sent with it, is refused. A version is immutable unless
`local.allowOverwrite`: publishing the same archive again succeeds, another is refused with `409`. The import is
done when the publish is answered, so `ansible-galaxy` finds it completed. To delete a version:

```sh
curl -H "Authorization: Bearer $API_KEY" -X DELETE \
  https://registry.example.org/ansible/ansible-local/api/v3/collections/my_ns/my_collection/versions/1.0.0/
```

## Mixing local and remote repositories

When a virtual repository has a local member that has a collection, the remote members' versions of it are never
offered, and their archives are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my_ns.my_collection` in the place of yours (dependency
confusion).

## Storage layout

```
<namespace>/<name>/<namespace>-<name>-<version>.tar.gz   a version's archive (published, or a remote's cached copy)
_ansible/imports/<id>.json                               a publish's outcome
_ansible/remote/<namespace>/<name>/versions.json         a remote's cached versions of a collection
_ansible/remote/<namespace>/<name>/<version>.json        a remote's cached details of a version
```

An archive's package URL is `pkg:ansible/<namespace>/<name>@<version>`. Cleanup rules never delete publish records
or a remote's cached documents, and `keepLatest` keeps a collection's newest versions.

## Compatibility notes

- Roles (`ansible-galaxy role install`, the version 1 API) are not served: only collections.
- Collection signatures are not served (`signatures` is always empty), and deprecation is not recorded.
- Namespaces need not be created first: publishing to one creates it.
