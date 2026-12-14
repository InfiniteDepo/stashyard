---
title: "PyPI: private Python package index and pypi.org proxy"
description: "A private PyPI index and pypi.org proxy with Stashyard for pip, uv, Poetry, pdm and twine: the simple API, the JSON API, uploads and vulnerability blocking."
---
# Python packages (PyPI)

A Python package index for pip, uv, Poetry, pdm, twine and any client of the
[simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/): install
(PEP 503 HTML and PEP 691 JSON pages, with sha256 hashes, `requires-python` and yanked files), upload with twine,
and the JSON API (`/pypi/<project>/json`). It is tested with pip, twine and uv.

Each repository is an index at `/pypi/<repository>/`: clients install from `https://registry.example.org/pypi/pypi/simple/`
and upload to `https://registry.example.org/pypi/pypi/`.

| Kind | Behaviour |
| --- | --- |
| local | Upload and install. A file is immutable unless `local.allowOverwrite` is `true`: uploading a different file under the same name is refused with `409` ("File already exists"), while the same file again succeeds, so a retried upload works. `local.maxUploadSize` caps a file. |
| remote | Install through a cache of an upstream index (`https://pypi.org`, or any index with the simple API). Project pages are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; files are fetched once and checked against the page's sha256. |
| virtual | Install searches the members: a project's files are merged, and for each file name the first member that has it wins. A project that a local member hosts is served from local members only: remote members' files of the same name are left out (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pypi-local","format":"pypi","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pypi-org","format":"pypi","kind":"remote",
  "remote":{"url":"https://pypi.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pypi","format":"pypi","kind":"virtual",
  "virtual":{"members":["pypi-local","pypi-org"],"defaultDeploy":"pypi-local"}}'
```

A remote's URL is the index root (`https://pypi.org`) or its simple API (`https://pypi.org/simple`). A remote of a
private index authenticates with `remote.username` and `remote.password` (HTTP basic auth). `remote.include` and
`remote.exclude` match project folders (`example-org-*/**`).

Indexes often serve files from another host (pypi.org links `files.pythonhosted.org`). A remote fetches files from
the upstream's own host, and from the hosts in `remote.fileHosts` (for `https://pypi.org`, `files.pythonhosted.org`
unless the list is set), so an index page cannot point the server at any other address. A file on another host
must have a sha256 in the page, is never fetched over plain `http` when the upstream is `https`, and gets none of the
upstream's credentials. Redirects from `https` to `http` are refused, and a redirect to another host drops the
credentials.

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"internal-index","format":"pypi","kind":"remote",
  "remote":{"url":"https://pypi.example.org","fileHosts":["files.example.org"]}}'
```

## Use it

Clients authenticate with HTTP basic auth: your username and an API key (create one under **API keys** in the
portal). Repositories with `anonymousRead` serve installs without credentials.

pip (`pip.conf`, or `PIP_INDEX_URL`), with the credentials in `~/.netrc` (`machine registry.example.org login
<user> password <api key>`) or in the URL:

```ini
[global]
index-url = https://registry.example.org/pypi/pypi/simple/
```

uv (`pyproject.toml` or `uv.toml`; credentials from `~/.netrc`, or `UV_INDEX_<NAME>_USERNAME` and `_PASSWORD`):

```toml
[[tool.uv.index]]
url = "https://registry.example.org/pypi/pypi/simple/"
default = true
```

Upload with twine, with `__token__` (or your username) and an API key:

```sh
twine upload --repository-url https://registry.example.org/pypi/pypi/ -u __token__ -p "$STASHYARD_API_KEY" dist/*
```

The upload checks the `sha256_digest`, `md5_digest` and `blake2_256_digest` twine sends, and that the file name
belongs to the project and version in the form; the file streams to storage as the request is read. Uploading needs
the deploy permission somewhere in the repository before the body is read, and on the project's folder once its
name is known. Versions must be PEP 440 versions and are recorded in their normal form (`1.0.0-RC1` is `1.0.0rc1`),
so the vulnerability gate matches them against advisories. Project names are normalized (PEP 503: `My_Lib` is `my-lib`), and a page asked for under another spelling redirects to the
normalized name. twine 6 offers `--skip-existing` for PyPI only; the `409` with "File already exists" lets other
tools skip existing files. The portal's **Set me up** tab shows this configuration for each repository.

### Private projects and dependency confusion

When a local member of a virtual repository hosts a project, the virtual repository serves that project from its
local members only, whatever the member order and whatever the caller may read: files of the same name on a remote
(pypi.org) are neither listed nor downloadable through it. Someone publishing `private-lib 99.0` on pypi.org
therefore cannot get it installed in place of yours. Projects no local member hosts come from the remotes as usual.

## How projects are stored

| Path | What |
| --- | --- |
| `<project>/<file>` | an uploaded or cached distribution (wheel, sdist), with its version and `requires-python` as metadata |
| `<project>/_pypi/simple.json` | a remote's cached project page |

`<project>` is the normalized name. The portal's browser shows the distributions; the `_pypi` folders stay out of
the listings. Permission targets see these paths: `example-org-*/**` grants the projects with that prefix.

## Vulnerability gate

Every distribution carries its package URL (`pkg:pypi/<project>@<version>`), and downloads are checked against
the repository's [vulnerability policy](../vulnerabilities.md): a blocked version fails the install with `403`
and the reason. A remote file records the upstream's upload time, for the minimum-age rule.

## Cleanup

[Cleanup rules](../cleanup.md) match distribution paths (`example-org-*/**`, `**/*.tar.gz`). The files of one
version count as one version for "keep the newest N". The `_pypi` pages are always kept.

## Known gaps

- Core metadata files (PEP 658/714, `<file>.metadata`) are not served, so resolvers download a wheel to read its
  dependencies.
- Files cannot be yanked from the API yet; yanked files of a remote are shown as yanked.
- The project list (`/simple/`) of a remote shows only the projects it has cached.
