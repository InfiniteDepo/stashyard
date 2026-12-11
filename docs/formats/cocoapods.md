# Swift and Objective-C pods (CocoaPods)

A CocoaPods repository is a spec repository in the CDN layout CocoaPods 1.7.2 and later read (the trunk's own
layout), together with the pods' source archives: `pod install`, `pod update` and `pod outdated` work against it.
It is tested with CocoaPods 1.17.

Each repository is a Podfile source at `/cocoapods/<repository>/`:

```ruby
source 'https://registry.example.org/cocoapods/pods/'

target 'App' do
  pod 'Alamofire', '~> 5.9'
end
```

CocoaPods reads credentials from `~/.netrc`, both for the spec repository and for source archives:

```sh
printf 'machine registry.example.org login %s password %s\n' "$USER" "$API_KEY" >> ~/.netrc
chmod 600 ~/.netrc
```

| Kind | Behaviour |
| --- | --- |
| local | Upload, delete and download of pod versions. A version is one source archive (`.tar.gz`, `.tgz` or `.zip`) carrying its `<Name>.podspec.json`; it is immutable unless `local.allowOverwrite` is `true`: uploading a different archive for the same version is refused with `409`, while the same archive again succeeds. `local.maxUploadSize` caps an archive. |
| remote | A cache of an upstream CDN spec repository (the trunk at `https://cdn.cocoapods.org`, or another). Shard version lists, `all_pods.txt` and `deprecated_podspecs.txt` are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; a version's podspec never changes, so it is fetched once and kept. A pod whose source is a GitHub repository at a tag or commit is served from a GitHub tarball the server fetches once and keeps (see below). |
| virtual | Merges the members' pods and versions. A pod that a local member hosts is served from local members only (see below). Uploads go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pods-local","format":"cocoapods","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"trunk","format":"cocoapods","kind":"remote",
  "remote":{"url":"https://cdn.cocoapods.org"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pods","format":"cocoapods","kind":"virtual",
  "virtual":{"members":["pods-local","trunk"],"defaultDeploy":"pods-local"}}'
```

`remote.include` and `remote.exclude` match pod names (`Firebase*`). A private upstream authenticates with
`remote.username` and `remote.password`.

## Upload

Pack the pod's files with its podspec in JSON form (`pod ipc spec MyPod.podspec > MyPod.podspec.json`) at the top
of the archive, or in its single top-level directory, and upload it:

```sh
tar -czf MyPod-1.0.0.tar.gz MyPod.podspec.json Sources LICENSE
curl -f -u "$USER:$API_KEY" -T MyPod-1.0.0.tar.gz \
  https://registry.example.org/cocoapods/pods/pods/MyPod/1.0.0/MyPod-1.0.0.tar.gz
```

The podspec must name the pod and version of the path. Its `source` can be anything: the server serves the podspec
with its source pointing at the uploaded archive, with the archive's SHA-256, so CocoaPods downloads the pod from
the server and checks it. Pod names are case-sensitive, as in CocoaPods. `DELETE` on the archive's URL removes the
version.

## Sources of remote pods

Trunk podspecs mostly point at a git repository. When it is on `github.com` at a tag or a commit, without
submodules, the served podspec points at the server instead, which fetches GitHub's tarball of that tag or commit
once (over https, without the remote's credentials) and keeps it, so later installs never reach GitHub. Other
sources (another git host, a branch, submodules, an http archive) are left as the podspec gives them, and CocoaPods
fetches them itself. Tarballs are fetched only from hosts in `remote.fileHosts`; for the trunk it defaults to
`cdn.jsdelivr.net`, `github.com` and `codeload.github.com`.

## Mixing local and remote pods

When a virtual repository has a local member that hosts a pod name (any version), the remote members' versions and
podspecs of that name are left out, and their sources are not fetched. This holds whatever the caller may read, and
through nested virtual repositories. It stops an upstream from serving a newer version in the place of a private pod
(dependency confusion).

## Storage layout

```
<Name>/<version>/<file>      a version's source archive (uploaded, or a remote's cached GitHub tarball)
_cocoapods/...                a remote's cached spec repository files and podspecs
```

Each archive's package URL is `pkg:cocoapods/<Name>@<version>`. Cleanup rules never delete a remote's cached
spec files. `keepLatest` keeps a pod's most recently stored versions (CocoaPods versions are not ranked by version
order).

## Compatibility notes

- Only the CDN layout is served; the git-based `Specs` repository layout (`pod repo add` with a git URL) is not.
- `pod trunk push` is not supported; upload archives with `curl` as above.
