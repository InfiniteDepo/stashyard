<!-- SPDX-License-Identifier: Apache-2.0 -->

# Overwrite and immutability rules

A local repository decides for every upload to a path that already holds something whether the upload may replace
it. `local.allowOverwrite` (default `false`) decides for the whole repository; **overwrite rules** decide for the
paths or tags they match, so one repository can hold movable and immutable artifacts side by side:

- a Docker `latest` tag that moves with every build, while `v*` release tags never change;
- Maven SNAPSHOT versions that are redeployed, while releases are immutable;
- a generic `nightly/**` folder that is overwritten every night, next to immutable release files.

## How rules are applied

`local.overwriteRules` is an ordered list of `{pattern, allow}`:

1. The rules are tried in order, and **the first rule whose pattern matches the path decides**: `allow: true` lets
   the upload replace what is stored, `allow: false` refuses it with `409 Conflict`.
2. A path no rule matches follows `local.allowOverwrite`.

Without rules, nothing changes: `allowOverwrite` decides as before. Put the narrow rules first: in
`[{pattern: "nightly/**", allow: true}, {pattern: "nightly/keep/**", allow: false}]` the second rule never decides,
because the first already matches everything under `nightly/`.

**The same content again is never an overwrite.** Uploading exactly what is stored (a retried upload or deploy, a
tag pushed again with the manifest it already names) succeeds whatever the rules say, so retries after a dropped
connection or a failover always work. Rules only decide whether *different* content may replace a file.

## Patterns

Patterns are the same path patterns as [cleanup rules](../cleanup.md) and remote include/exclude rules:

| Pattern | Matches |
| --- | --- |
| `*` | any characters within one path segment (not `/`) |
| `**` | any number of whole segments, including none: `nightly/**` matches `nightly/a.zip` and `nightly/a/b.zip`; `**/latest` matches `latest` and `team/app/latest` |
| `?` | one character other than `/` |
| anything else | itself |

`**` must be a whole segment (`**/*.jar`, not `**.jar`), and a pattern must be non-empty and relative (no leading
`/`). The API, configuration as code and the portal refuse other patterns with `400 Bad Request` naming the rule,
e.g. `local.overwriteRules[0]: pattern "**.jar": ** must be a whole path segment (write "**/*.jar", not "**.jar")`.

What a pattern is matched against depends on the format:

| Format | A rule sees | Example patterns |
| --- | --- | --- |
| Docker/OCI | each tag as `<image>/<tag>`, image names acting as folders (as in cleanup rules) | `**/latest`, `**/v*`, `team/app/dev-*` |
| Maven | the file's path in the repository layout | `**/*-SNAPSHOT/**`, `com/example/**` |
| Generic | the file's path | `nightly/**`, `releases/**` |
| npm | the version's tarball, `<name>/-/<name>-<version>.tgz` (`@scope/name/-/name-<version>.tgz`) | `@example-org/**` |
| every other format | the path the package file is stored at, as the portal's browser shows it (Helm `<chart>/<chart>-<version>.tgz`, Cargo `<crate>/<version>/<crate>-<version>.crate`, PyPI `<project>/<file>`) | `<chart>/*-rc*.tgz` |

## Rules that overwrite rules cannot change

Some behaviour is part of a client protocol, or protects data, and holds whatever the rules say:

- **Always replaceable:**
    - npm dist-tags (`npm dist-tag add`, the tags of `npm publish --tag`) always move; rules apply to the version
      tarballs, not to dist-tags.
    - Maven's non-unique snapshot files (`lib-1.0-SNAPSHOT.jar`) are replaced by design, as Maven clients expect,
      and so is an uploaded group `maven-metadata.xml`. Timestamped snapshot builds
      (`lib-1.0-20261201.101500-3.jar`) are ordinary files and follow the rules.
    - Content-addressed files (Docker manifests and layers by digest) and files the server writes itself (indexes,
      generated metadata, Go `.mod` and `.info` files, NuGet `.nuspec` files) are not uploads a rule can refuse.
    - A Vagrant box file of a version that is not yet released may be replaced.
- **Never replaceable:** an artifact under a [legal hold](../cleanup.md#always-protected) or in a virtual repository
  [release](../cleanup.md#virtual-repository-releases) is refused with `409` even where a rule allows overwrites.
- **Checked first:** a Maven repository's `local.versionPolicy` refuses releases or snapshots it does not accept
  (`400`) before any rule is consulted.
- **Decided by the main file:** a Helm chart's provenance file is replaced with its chart, by the chart's rule. A
  CocoaPods upload that replaces a version's archive with one of another type (`.zip` for `.tar.gz`), and a new
  file added to a completed Conan revision, are decided by the rule for the uploaded file's path.

## Examples

Docker: `latest` moves, release tags are immutable, anything else follows `allowOverwrite` (`false`):

```yaml
repositories:
  - name: containers
    format: docker
    kind: local
    local:
      allowOverwrite: false
      overwriteRules:
        - {pattern: "**/latest", allow: true}
        - {pattern: "**/v*", allow: false}
```

Maven: snapshots can be redeployed, everything else (releases) is immutable even though the repository allows
overwrites by default:

```yaml
repositories:
  - name: maven-local
    format: maven
    kind: local
    local:
      allowOverwrite: true
      overwriteRules:
        - {pattern: "**/*-SNAPSHOT/**", allow: true}
        - {pattern: "**", allow: false}
```

Generic: a nightly folder that is overwritten, immutable everywhere else:

```sh
curl -H "Authorization: Bearer $TOKEN" -X PUT https://registry.example.org/api/v1/repositories/files \
  -d '{"local":{"allowOverwrite":false,"overwriteRules":[{"pattern":"nightly/**","allow":true}]}}'
```

An update replaces the repository's whole configuration, so send the other `local` settings you want to keep with
it (the portal does this for you).

## In the portal

A local repository's **Settings** tab has an **Overwrite rules** list under **Uploads**: add a rule, set its
pattern and whether matching uploads **May overwrite** or are **Immutable**, move rules up and down to change which
one decides first, and remove rules. The **Allow overwriting an existing artifact** box is the default for paths no
rule matches.
