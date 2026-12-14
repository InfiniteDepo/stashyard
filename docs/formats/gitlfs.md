---
title: "Git LFS server and proxy"
description: "Use Stashyard as a Git LFS server for large files of Git repos hosted on GitHub, GitLab or anywhere: uploads, downloads, file locks and a cache of upstream LFS."
---
# Git LFS

A Git LFS repository is a Git LFS server: `git lfs` uploads the large files of a Git repository to it, downloads them,
and locks them there, while the Git repository itself stays where it is (GitHub, GitLab, a bare repository on a
server). It serves the batch API with basic transfers and the locking API. It is tested with git-lfs 3.

Each repository is an LFS endpoint at `/gitlfs/<repository>`. Point a Git repository at it with `lfs.url`, in
`.lfsconfig` so every clone uses it:

```sh
git config -f .lfsconfig lfs.url https://registry.example.org/gitlfs/lfs
git add .lfsconfig
git lfs track "*.bin"
git add .gitattributes model.bin && git commit -m "add the model" && git push
```

`git lfs` asks Git's credential helper for credentials: give it an API key as the password, with any user name.

```sh
git config --global credential.helper store
printf 'protocol=https\nhost=registry.example.org\nusername=me\npassword=%s\n\n' "$API_KEY" | git credential approve
```

| Kind | Behaviour |
| --- | --- |
| local | Objects uploaded with `git push` (or `git lfs push`), and the files locked with `git lfs lock`. |
| remote | A cache of another LFS server: an object is asked of its batch API, downloaded once from where it says, and kept, checked against its SHA-256 and size. Remote repositories have no locks (`git lfs` is told they are not offered). |
| virtual | An object is served from the first member that has it. Uploads and locks go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"lfs-local","format":"gitlfs","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"lfs-remote","format":"gitlfs","kind":"remote",
  "remote":{"url":"https://github.com/example-org/example-repo.git/info/lfs","username":"bot","password":"ghp_..."}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"lfs","format":"gitlfs","kind":"virtual",
  "virtual":{"members":["lfs-local","lfs-remote"],"defaultDeploy":"lfs-local"}}'
```

A remote's `remote.url` is the upstream's LFS endpoint, the one `git lfs env` shows for its Git repository (for a
repository on GitHub or Hugging Face, its URL followed by `.git/info/lfs`). Its credentials go to the upstream's own
host only. The upstream's batch API names where to download each object; the remote fetches from:

- the upstream's own host;
- the hosts in `remote.fileHosts`, if it lists any;
- otherwise the hosts huggingface.co and github.com are known to send downloads to (`*.hf.co`,
  `*.huggingface.co`, `github-cloud.githubusercontent.com`, `github-cloud.s3.amazonaws.com` and
  `media.githubusercontent.com`).

It fetches from other hosts over https only. An object on any other host is treated as missing, and a warning
naming the host is logged, so it can be added to `remote.fileHosts`.

`remote.include` and `remote.exclude` match object paths, `objects/<aa>/<bb>/<oid>` where `<aa>` and `<bb>` are the
first two pairs of the object's SHA-256 (`objects/**/<oid>` names one object). An excluded object is never asked
of the upstream: the batch API reports it as not found, unless it is already cached.

## Transfers

The batch API answers an upload with a URL for each object the repository does not have (it has the rest, so
`git push` sends nothing twice), and a download with a URL for each object it has. Objects it does not have get a
`404` error each. `git lfs` sends to those URLs without credentials: each one grants that transfer of that object,
in that repository, for an hour, and is signed by a key derived from the server's master key (so transfers need
one). An upload must match the object's SHA-256 and size; anything else is refused with `400`. An object can also
be downloaded, or uploaded, at `/gitlfs/<repository>/objects/<oid>` with credentials. Only SHA-256 object IDs are
supported. Each object is checked against the caller's permissions on its own path (`objects/<aa>/<bb>/<oid>`): one
the caller may not read or upload gets a `403` error of its own. Through a virtual repository, objects come from
members the caller may read them in, and a download URL serves its object from the member the batch API found it in.
A remote whose upstream cannot be asked does not fail the batch: its objects that no other member has get a `502`
error each.

## Locks

```sh
git lfs lock model.bin
git lfs locks
git lfs unlock model.bin
git lfs unlock --force model.bin    # another user's lock
```

A lock is on a path, for the user who took it. A second lock on the same path is refused with the existing lock.
On push, `git lfs` gives the pushing user's locks and others' (set `lfs.locksverify true` to have it refuse to push
files others hold). Locking and unlocking need the deploy permission on the path; unlocking another user's lock needs
the delete permission as well. Locks belong to one repository and are not tied to a branch.

## Storage layout

```
objects/<aa>/<bb>/<oid>       an object (<aa> and <bb> are the first characters of its SHA-256)
_gitlfs/locks/<id>.json       a lock
```

Cleanup rules never delete locks. They may delete objects, which a Git repository may still point to: keep the
rules for objects to those you can do without (`git lfs fetch` then fails for them).

## Compatibility notes

- Only the basic transfer is offered: no tus or multipart uploads, and no SSH transfer.
- SHA-256 object IDs only (`hash_algo` other than `sha256` is refused).
