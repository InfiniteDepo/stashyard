---
title: "Pub: private Dart and Flutter package repository and pub.dev proxy"
description: "Host Dart and Flutter packages and proxy pub.dev with Stashyard: the hosted Pub repository API v2 for dart pub and flutter pub get, upgrade and publish."
---
# Dart and Flutter packages (Pub)

A Pub repository speaks the hosted Pub repository API (version 2): `dart pub get`, `dart pub upgrade`,
`dart pub outdated`, `dart pub publish` and the same `flutter pub` commands work against it. It is tested with
Dart 3.14.

Each repository is a hosted Pub repository at `/pub/<repository>`. Give dart pub an API key for it, then resolve
every hosted package through it:

```sh
echo "$API_KEY" | dart pub token add https://registry.example.org/pub/pubs
export PUB_HOSTED_URL=https://registry.example.org/pub/pubs   # in place of pub.dev
dart pub get
```

A single dependency can name the repository instead:

```yaml
dependencies:
  my_package:
    hosted: https://registry.example.org/pub/pubs
    version: ^1.0.0
```

| Kind | Behaviour |
| --- | --- |
| local | Publish, delete and download of package versions. A version is immutable unless `local.allowOverwrite` is `true`: publishing a different archive for the same version is refused with `409`, while the same archive again succeeds, so a retried publish works. `local.maxUploadSize` caps an archive. |
| remote | A cache of an upstream Pub repository (`https://pub.dev`, or another hosted repository). Package listings are cached for `remote.metadataTTL` (default 10 minutes) and served from cache if the upstream is down; a listing that does not parse, lists another package or has no usable version never replaces the cached copy. A version's archive is fetched once, checked against the listing's SHA-256 and kept. |
| virtual | Merges the members' versions of a package. A package that a local member hosts is served from local members only (see below). Publishes go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pub-local","format":"pub","kind":"local"}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pubdev","format":"pub","kind":"remote",
  "remote":{"url":"https://pub.dev"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"pubs","format":"pub","kind":"virtual",
  "virtual":{"members":["pub-local","pubdev"],"defaultDeploy":"pub-local"}}'
```

A remote's URL is the upstream's hosted URL. A private upstream authenticates with `remote.password` alone (sent as
a bearer token, as dart pub sends one) or with `remote.username` and `remote.password` (basic auth).
`remote.include` and `remote.exclude` match `<name>/` (`internal_*/`). Archives are fetched from the upstream's host
(with its credentials) or, over https and without them, from a host in `remote.fileHosts`; for pub.dev it defaults to
`storage.googleapis.com` and `pub.dartlang.org`.

## Authentication

Repositories are private unless `anonymousRead` is set. dart pub sends the token it was given for a hosted URL
(`dart pub token add`) as a bearer token to every URL under it, the archives included; give it an API key. Without
one, the server answers `401` with a bearer challenge, and dart pub asks for a token.

## Publish

Name the repository in the package's `pubspec.yaml` and publish:

```yaml
publish_to: https://registry.example.org/pub/pubs
```

```sh
dart pub publish
```

The archive must have one `pubspec.yaml` at its root, naming the package (a lowercase identifier, not a Dart
reserved word) and a semantic version, and be at most 256 MiB unpacked. The listing serves the pubspec as JSON, with the archive's SHA-256. Publishing needs the deploy permission
on the repository and its default deploy target. To remove a version:

```sh
curl -u "$USER:$API_KEY" -X DELETE https://registry.example.org/pub/pubs/packages/my_package/versions/1.0.0.tar.gz
```

## Security advisories

When the vulnerability gate holds advisories for a package (OSV's `Pub` ecosystem), its listing carries
`advisoriesUpdated`, and `/api/packages/<name>/advisories` lists them with the affected versions spelled out, as
pub.dev does: dart pub then warns about affected dependencies on `dart pub get`.

## Mixing local and remote packages

When a virtual repository has a local member that hosts a package name (any version), the remote members' versions
of that name are left out, and their archives are not fetched. This holds whatever the caller may read, and through
nested virtual repositories. It stops an upstream from serving a newer version in the place of a private package
(dependency confusion).

## Storage layout

```
<name>/<version>.tar.gz    a version's archive (published, or a remote's cached copy)
_pub/packages/<name>.json  a remote's cached listing
```

Each archive's package URL is `pkg:pub/<name>@<version>`, which the vulnerability gate checks against OSV's Pub
advisories. Cleanup rules never delete a remote's cached listings, and `keepLatest` keeps a package's newest
versions in semantic version order.

## Compatibility notes

- Retracting a version (a pub.dev feature) is not supported for local repositories; a remote passes on the
  upstream's retractions, and `isDiscontinued` and `replacedBy`.
- Package name completion and the pub.dev search API are not served.
