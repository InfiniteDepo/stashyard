---
title: "Hugging Face: private model and dataset hub and proxy"
description: "Cache and host Hugging Face models and datasets with Stashyard: the Hub HTTP API for huggingface_hub, the hf CLI, transformers and datasets libraries."
---
# Hugging Face models and datasets

A Hugging Face repository serves the Hub's HTTP API, so `huggingface_hub` and everything built on it (the `hf` CLI,
transformers, datasets, diffusers, sentence-transformers) download from it and upload to it. It is tested with
`huggingface_hub` 2.7.

Each repository is a Hub endpoint at `/huggingface/<repository>`. Point clients at it with `HF_ENDPOINT`, and give
an API key as the token:

```sh
export HF_ENDPOINT=https://registry.example.org/huggingface/hfs
export HF_TOKEN="$API_KEY"
hf download acme/bert-tiny
python -c 'from transformers import AutoModel; AutoModel.from_pretrained("acme/bert-tiny")'
hf download acme/reviews --repo-type dataset
```

| Kind | Behaviour |
| --- | --- |
| local | Model and dataset repositories you create and commit to (`hf upload`, `HfApi.upload_folder`, `create_commit`). Each has one branch, `main`; every commit stays readable by its ID. |
| remote | A cache of the Hub (or another server with its API). A repository's information at a branch is cached for `remote.metadataTTL` (default 10 minutes), and for good at a commit ID; a file is fetched once per commit and kept, checked against the SHA-256 (large files) or git blob ID (others) the Hub gives. A file's first download starts once the server has the whole file (a `HEAD` for it answers at once, from the repository's information). |
| virtual | The first member that has a repository answers for it. A repository that a local member has is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hf-local","format":"huggingface","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hf-remote","format":"huggingface","kind":"remote",
  "remote":{"url":"https://huggingface.co","password":"hf_..."}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"hfs","format":"huggingface","kind":"virtual",
  "virtual":{"members":["hf-local","hf-remote"],"defaultDeploy":"hf-local"}}'
```

A remote's `remote.password` is a Hub access token, sent as a bearer token; it lets the remote read gated and private
repositories the token may read. Without one, a gated repository's files are refused with `403` (`GatedRepo`), and a
repository the Hub answers `401` for (one that does not exist, or a private one) is `404` (`RepoNotFound`). A
repository the Hub has renamed is refused (`502`): its new name may not pass `remote.include` and `remote.exclude`. `remote.include` and
`remote.exclude` match `models/<namespace>/<name>/` and `datasets/<namespace>/<name>/` (`models/meta-llama/**`).
Spaces are not served.

Repository IDs are case-insensitive, as on the Hub: `ACME/Bert` and `acme/bert` are one repository, stored, matched
against `remote.include` and `remote.exclude`, and given in lower case.

## Upload

```sh
HF_HUB_DISABLE_XET=1 hf upload my-org/my-model ./my-model .
HF_HUB_DISABLE_XET=1 hf upload my-org/my-dataset ./data . --repo-type dataset
```

The first upload creates the repository (a name without a namespace is in yours, your user name). Small text files
go in the commit itself; large or binary files (10 MiB and more, or with a NUL byte in their first 512 bytes) go
through the Git LFS batch API, to a URL valid for an hour that grants that one upload. Stashyard does not offer Xet
storage, which `huggingface_hub` 2 uses for folder uploads whenever `hf_xet` is installed: set `HF_HUB_DISABLE_XET=1`
when uploading (downloads need no setting). Uploading large files needs the server's master key, which signs those
URLs. A commit whose `parent_commit` is no longer the head of `main` is refused with `412`. To delete a repository:

```python
from huggingface_hub import HfApi
HfApi().delete_repo("my-org/my-model")
```

## Mixing local and remote repositories

When a virtual repository has a local member that has a repository, the remote members' copies of it are never
offered, and their files are not fetched. This holds whatever the caller may read, and through nested virtual
repositories. It stops an upstream from serving its own `my-org/my-model` in the place of yours (dependency
confusion).

## Storage layout

```
models/<namespace>/<name>/<commit>/<path>     a model's file at a commit (uploaded, or a remote's cached copy)
datasets/<namespace>/<name>/<commit>/<path>   a dataset's
_huggingface/<kind>/<id>/refs/main            a local repository's branch
_huggingface/<kind>/<id>/commits/<commit>.json  a local commit: its files, sizes, blob IDs and SHA-256s
_huggingface/<kind>/<id>/uploads/<sha256>     a large file uploaded for a commit (removed by the commit)
_huggingface/<kind>/<id>/revisions/<rev>.json   a remote's cached repository information
```

A file unchanged by a commit is stored once, whatever the number of commits that hold it. A file's package URL is
`pkg:huggingface/<namespace>/<name>@<commit>` (with `?repository_type=dataset` for a dataset's). Cleanup rules never delete commits, branches or a remote's cached
information (a large file uploaded for a commit that never came may be deleted), and `keepLatest` keeps a
repository's newest commits.

## Compatibility notes

- Pull requests and branches other than `main` are not offered for local repositories.
- Commits that copy files (`CommitOperationCopy`) are refused.
