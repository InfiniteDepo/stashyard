---
title: "Maven and Gradle: private repository and Maven Central proxy"
description: "A private Maven repository and Maven Central proxy with Stashyard for Maven, Gradle and sbt: releases, snapshots, plugins, checksums and vulnerability gates."
---
# Maven and Gradle

A Maven repository for Maven, Gradle, sbt and any other client of the Maven repository layout: resolve
dependencies and plugins, deploy releases and snapshots (`mvn deploy`, `gradle publish`) and proxy Maven Central,
the Gradle Plugin Portal or any other Maven repository. It is tested with the Maven and Gradle CLIs.

Each repository is at `/maven/<repository>/`: `https://registry.example.org/maven/maven/`.

| Kind | Behaviour |
| --- | --- |
| local | Deploy and resolve. Released files are immutable unless `local.allowOverwrite` is `true`: deploying different content again is refused with `409`, while the same content succeeds, so a retried deploy works. A timestamped snapshot build (`lib-1.0-20261201.101500-3.jar`) is immutable too; only the non-unique snapshot name (`lib-1.0-SNAPSHOT.jar`) may always be replaced. `local.overwriteRules` decides per path before `allowOverwrite`: `[{"pattern":"**/*-SNAPSHOT/**","allow":true},{"pattern":"**","allow":false}]` lets snapshot builds be redeployed while releases stay immutable ([Overwrite and immutability rules](../how-to/overwrite-rules.md)). `local.versionPolicy` restricts the repository to `releases` or `snapshots` (empty: both). `local.maxUploadSize` caps a file. |
| remote | Resolve through a cache of an upstream repository. Released files and timestamped snapshot builds are fetched once and then checked against the upstream's `.sha256`, or its `.sha1` when it has no `.sha256` (a checksum file the upstream does not have costs one request). A checksum file that holds no digest (such as an error page served as `200`) or fails is a `502` (a `503` with `Retry-After` when the upstream rate limits it; see [upstream rate limits](../configuration.md#upstream-rate-limits)) and nothing is cached; only when the upstream has neither (`404` or `410`, or `401`/`403`, which object stores without list permission answer for a missing object) is the file cached unverified, which is logged and counted in `stashyard_upstream_unverified_total`. A signature (`.asc`) is checked for its PGP armour instead, at no extra request; `maven-metadata.xml` and non-unique snapshot files (`lib-1.0-SNAPSHOT.jar`) are fetched again after `remote.metadataTTL` (default 10 minutes), and served from cache if the upstream is down. |
| virtual | Resolve searches the members, and the first member that has a file wins. An artifact's `maven-metadata.xml` lists the versions of every member. An artifact that a local member hosts is served from local members only: remote members' versions of the same `groupId:artifactId` are left out (see below). Deploys go to the default deploy target. |

## Create repositories

```sh
TOKEN=...   # an admin API key, or the bootstrap token
API=https://registry.example.org/api/v1/repositories
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"maven-releases","format":"maven","kind":"local",
  "local":{"versionPolicy":"releases"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"maven-snapshots","format":"maven","kind":"local",
  "local":{"versionPolicy":"snapshots"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"maven-central","format":"maven","kind":"remote",
  "remote":{"url":"https://repo.maven.apache.org/maven2"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"gradle-plugins","format":"maven","kind":"remote",
  "remote":{"url":"https://plugins.gradle.org/m2"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"google-maven","format":"maven","kind":"remote",
  "remote":{"url":"https://maven.google.com"}}'
curl -H "Authorization: Bearer $TOKEN" -X POST $API -d '{"name":"maven","format":"maven","kind":"virtual",
  "virtual":{"members":["maven-releases","maven-snapshots","maven-central","google-maven"],"defaultDeploy":"maven-releases"}}'
```

Google Maven (AndroidX, the Android Gradle plugin, Firebase) redirects every file from `maven.google.com` to
`dl.google.com`; the remote follows, so it works like any other remote. Gradle's `google()` repository is the same
content at `https://dl.google.com/dl/android/maven2`, which also works as the URL.

A remote of a private repository authenticates with `remote.username` and `remote.password` (HTTP basic auth).
`remote.include` and `remote.exclude` match repository paths (`com/example-org/**`).

## Use it with Maven

Clients authenticate with HTTP basic auth: your username and an API key (create one under **API keys** in the
portal). Repositories with `anonymousRead` serve downloads without credentials. In `~/.m2/settings.xml`, add the
credentials, and send every download through the virtual repository with a mirror:

```xml
<settings>
  <servers>
    <server>
      <id>stashyard</id>
      <username>${env.STASHYARD_USER}</username>
      <password>${env.STASHYARD_API_KEY}</password>
    </server>
  </servers>
  <mirrors>
    <mirror>
      <id>stashyard</id>
      <mirrorOf>*</mirrorOf>
      <url>https://registry.example.org/maven/maven/</url>
    </mirror>
  </mirrors>
  <!-- Maven's built-in central repository never asks for snapshots; enable them to resolve your own. -->
  <profiles>
    <profile>
      <id>snapshots</id>
      <repositories>
        <repository>
          <id>central</id>
          <url>https://central</url>
          <snapshots><enabled>true</enabled></snapshots>
        </repository>
      </repositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>snapshots</activeProfile>
  </activeProfiles>
</settings>
```

To deploy, name the repositories in the project's `pom.xml` (the `id` picks the credentials), then run
`mvn deploy`:

```xml
<distributionManagement>
  <repository>
    <id>stashyard</id>
    <url>https://registry.example.org/maven/maven-releases/</url>
  </repository>
  <snapshotRepository>
    <id>stashyard</id>
    <url>https://registry.example.org/maven/maven-snapshots/</url>
  </snapshotRepository>
</distributionManagement>
```

## Use it with Gradle

In `settings.gradle.kts`, resolve dependencies and plugins through the virtual repository (add the Gradle Plugin
Portal remote to its members for plugins):

```kotlin
pluginManagement {
    repositories {
        maven {
            url = uri("https://registry.example.org/maven/maven/")
            credentials {
                username = providers.environmentVariable("STASHYARD_USER").get()
                password = providers.environmentVariable("STASHYARD_API_KEY").get()
            }
        }
    }
}
dependencyResolutionManagement {
    repositories {
        maven {
            url = uri("https://registry.example.org/maven/maven/")
            credentials {
                username = providers.environmentVariable("STASHYARD_USER").get()
                password = providers.environmentVariable("STASHYARD_API_KEY").get()
            }
        }
    }
}
```

and publish with the `maven-publish` plugin in `build.gradle.kts`, then `gradle publish`:

```kotlin
plugins { `maven-publish` }

publishing {
    publications { create<MavenPublication>("lib") { from(components["java"]) } }
    repositories {
        maven {
            url = uri("https://registry.example.org/maven/maven/")
            credentials {
                username = providers.environmentVariable("STASHYARD_USER").get()
                password = providers.environmentVariable("STASHYARD_API_KEY").get()
            }
        }
    }
}
```

Publishing to a virtual repository puts the files in its default deploy target. The portal's **Set me up** tab
shows this configuration for each repository.

### Private artifacts and dependency confusion

When a local member of a virtual repository hosts an artifact (a `groupId:artifactId` with at least one version),
the virtual repository serves that artifact from its local members only, whatever the member order and whatever the caller may read: versions of it
on a remote (Maven Central) are neither listed in `maven-metadata.xml` nor downloadable through it. Someone
publishing `com.example-org:private-lib:99.0` on a public repository therefore cannot get it resolved in place of
yours. Artifacts no local member hosts come from the remotes as usual. Use a `groupId` under a domain you own.

## Metadata and checksums

`maven-metadata.xml` of an artifact (`<group path>/<artifactId>/maven-metadata.xml`) and of a snapshot version
(`.../<version>-SNAPSHOT/maven-metadata.xml`) is generated from the files stored, so concurrent deploys never lose a
version, deleting a version removes it from the metadata, and `latest` and `release` follow Maven's version order.
It lists only the versions the caller may read, for permission targets limited to some paths. Uploaded artifact and
snapshot metadata is accepted and dropped; only a group's metadata (its plugin prefixes) is kept as uploaded. Checksum files (`.md5`, `.sha1`, `.sha256`, `.sha512`) are computed from the content they describe,
for every file and for the generated metadata; uploaded checksums are compared with the stored file, and a mismatch
fails the deploy with `400`. A deploy may also send `X-Checksum-Sha1`, `X-Checksum-Md5` or `X-Checksum-Sha256`
headers, which are verified before the file is stored.

Maven 3.10 and later fetch a repository's prefix file (`.meta/prefixes.txt`) and ask that repository only for paths
under the prefixes it lists. A remote serves its upstream's (Maven Central publishes one). A virtual repository
answers `404` for it and its checksums, so clients ask it for every path: a member's list covers that member only, and
serving one would make clients refuse what the other members hold (an androidx artifact behind a virtual repository
of Maven Central and Google Maven).

## Vulnerability gate

Every file of a version carries its package URL (`pkg:maven/<groupId>/<artifactId>@<version>`; a snapshot build
has its own, such as `1.0-20261201.101500-3`), and downloads are checked against the repository's
[vulnerability policy](../vulnerabilities.md): a blocked version fails the build with `403`. Maven and Gradle
print only the status (`status code: 403, reason phrase: Forbidden`), not the response body with the findings and
the link to request an exception: open the URL with `curl -u ...` to see them, or find the download under
**Security** in the portal. Build tools' own plugins depend on libraries with known vulnerabilities, so a strict
policy can block a build's plugins too; grant exceptions for them, or use a separate repository with a
`report-only` policy for build tooling.

## Cleanup

[Cleanup rules](../cleanup.md) match repository paths (`com/example-org/**`, `**/*-SNAPSHOT/**`). Files of one
version count as one version for "keep the newest N", and each snapshot build is a version, so a rule can keep the
newest builds of a snapshot. A build orders as its snapshot, before the release (`1.0-20261201.101500-3` is older
than `1.0`), so rules keep releases over the builds that led to them. `maven-metadata.xml` files are always kept.

## Known gaps

- Maven and Gradle do not show the reason for a blocked download (see above).
- Group-level metadata for plugin prefixes is served as uploaded, not generated, and a virtual repository merges
  the plugin lists of its members.
- Generating an artifact's metadata reads the files of its versions (`<version>/<file>`, never deeper folders);
  artifacts with very many versions and files cost a little more per metadata request.
