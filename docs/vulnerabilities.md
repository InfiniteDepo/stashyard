---
title: "Vulnerability gate"
description: "How Stashyard blocks vulnerable and malicious packages: OSV and Trivy advisories, block or report-only policies, license and age rules, exceptions and SBOMs."
---
# Vulnerability gate

Stashyard is a free, Apache-2.0, self-hosted universal artifact repository whose vulnerability gate is part of the
open source build: OSV advisories for language and OS packages, Trivy scans for container images, and blocking of
known malicious packages, with no extra product to buy.

Stashyard checks every download against vulnerability advisories and a policy. A download that breaks the policy
is refused (or only reported, in report-only mode), on every node at once, as soon as an advisory arrives.

## How it works

- **Advisories** come from [OSV](https://osv.dev): each configured ecosystem's `all.zip` export is downloaded,
  imported into PostgreSQL and refreshed every hour (only when the export changed). The default feeds are the
  ecosystems of the package formats, which each format registers, refreshed in this order: npm, PyPI, Maven, Go,
  crates.io, NuGet, RubyGems, Packagist, Pub, SwiftURL, CRAN, ConanCenter, Hex, Debian, Ubuntu, Alpine, AlmaLinux and
  Rocky Linux. The same
  registration gives each ecosystem its version ordering, which range matching uses. Optionally, the
  [Trivy DB](#trivy-db) adds Red Hat Enterprise Linux, Amazon Linux and SUSE packages, which OSV has no feed for
  here.
- **Packages** are identified by a [package URL](https://github.com/package-url/purl-spec) stored with the
  artifact, such as `pkg:npm/lodash@4.17.20` or `pkg:deb/debian/openssl@3.0.11-1?distro=debian-12`. Package formats
  record it automatically (apt, apk and rpm repositories need their `distribution` set: see
  [Distribution packages](#distribution-packages-apt-apk-rpm)); for generic files, send it with the upload (see
  below).
- **Matching** follows OSV range semantics with each ecosystem's own version ordering (semver, npm, PEP 440, Maven,
  RubyGems, Debian, Alpine, RPM). A version the ecosystem's ordering cannot parse fails closed: it counts as
  affected by every range of an advisory for its package, with no fix to suggest. Advisories describing the same issue (a GHSA and its CVE) are merged into one
  finding, named by the CVE when there is one.
- **Severity** is the advisory's own rating, otherwise computed from its CVSS v3 or v4 vector, otherwise the
  distribution's priority; findings with no rating are `unknown`. For distribution packages the distribution
  vendor's rating wins over others (see [Severity](#severity)). Advisories scored only with CVSS v2 count as
  `unknown` too. Many Debian and Alpine advisories carry no severity, so the default policy
  (`[critical, high]`) lets them pass: add `unknown` to `severities` to block them.

Blocking is checked live at download time, so a version that becomes vulnerable is blocked as soon as the advisory
is imported. A background job also re-evaluates stored artifacts after each change, for the reports.

## Policy

The global policy is in the [configuration](configuration.md), and admins can change it at run time in the
portal, the API or config as code ([settings changed at run time](configuration.md#settings-changed-at-run-time)); each repository can override any part of it with
its `vulnerabilities` field (API or [config as code](config-as-code.md)):

```yaml
repositories:
  - name: npm-remote
    format: npm
    kind: remote
    vulnerabilities:
      mode: block                  # block, report-only or off
      severities: [critical, high] # severities that fail the policy: critical, high, medium, low, unknown
      fixedOnly: true              # count only vulnerabilities that have a fixed version
      licenses:                    # SPDX ids, case-insensitive
        deny: [AGPL-3.0-only]
        allow: []                  # when set, any other license fails
      minAge: 72h                  # refuse versions published less than this long ago
```

| Setting | Default |
| --- | --- |
| `mode` | `block` |
| `severities` | `[critical, high]` |
| `fixedOnly` | `true` for remote repositories, `false` otherwise |
| `licenses` | none |
| `minAge` | none |

With `fixedOnly` (the default for remote repositories), a vulnerability with no fixed version does not count. That
includes advisories that list affected versions one by one, without a range that names a fix.

A virtual repository applies its own policy to what it serves, whichever member holds the artifact. When the gate
cannot reach the advisory database, downloads fail with `503` rather than being let through.

### What clients see

A blocked download gets `403 Forbidden` with the `X-Stashyard-Blocked: vulnerability-policy` header, the start of
the reason in `X-Stashyard-Blocked-Reason` (for clients that print headers but not bodies), and a message
package managers print, naming the package, the advisories, a link to the details and a link to a pre-filled
[exception request](#requesting-an-exception) (both links need `server.publicURL`):

```json
{"error": "lodash@4.17.20 is blocked by the vulnerability policy of repository npm-remote: CVE-2021-23337 (high, fixed in 4.17.21). Details: https://registry.example.org/ui/repositories/npm-remote/artifact?path=.... Use a fixed version, or request an exception: https://registry.example.org/ui/security/requests?repository=npm-remote&package=...; someone with the scan-exception permission on npm-remote approves it.",
 "vulnerabilities": {"...": "the full decision: findings, violations and exceptions applied"}}
```

## Known malicious packages

OSV's ecosystem exports also carry the reports of the [OpenSSF malicious packages](https://github.com/ossf/malicious-packages)
project: packages published to attack whoever installs them (typosquats, dependency confusion, credential stealers),
with ids that start with `MAL-` (`MAL-2024-1234`). The feeds import them with the other advisories, so nothing needs
setting up, and air-gapped installs get them from the same exports. They cover the ecosystems the project
reports on, chiefly npm, PyPI, crates.io, RubyGems, NuGet, Go and Maven.

A version named by such a report (or by an advisory that is an alias of one, such as a GitHub malware advisory) is a
**known malicious package**, and the gate treats it apart from vulnerabilities:

- it fails the policy **whatever the policy's `severities` and `fixedOnly`**, even a policy that counts no severity
  (`severities: []`) or only `critical`. These reports usually carry no severity, so they would otherwise count as
  `unknown` and pass the default policy. The policy's `mode` still applies: `block` refuses the download,
  `report-only` serves and records it, `off` checks nothing (only administrators change a repository's policy);
- an ordinary exception never accepts it, not even one for every advisory (`*`). Only an exception that waives
  the `malicious` rule **and** names the `MAL-` id (every one, when a finding carries several) does, and only an **administrator** may create one or approve a
  request for one, whatever their permissions on the repository. A user with the `scan-exception` permission can
  revoke one (that only blocks more). Creating, approving and revoking are in the audit log with who, the reason and
  the expiry (the entry's `malicious` detail is `true`):

```sh
stashyard admin vuln exceptions create -repository npm-remote -package pkg:npm/evil-pkg -versions 1.0.0 \
  -advisories MAL-2026-1234 -rules malicious -reason "false positive confirmed by the security team" -expires 7d
```

- the 403 message names it by its `MAL-` id (even when it was merged under a GHSA or CVE), says the version is
  reported as malware, and links to a pre-filled exception request, naming those ids and the rule, that only an
  administrator can approve:

```json
{"error": "evil-pkg@1.0.0 is blocked by the vulnerability policy of repository npm-remote: MAL-2026-1234 (known malicious package). Details: https://registry.example.org/ui/repositories/npm-remote/artifact?path=.... This version is reported as malware: remove it, and check any machine that installed it. Only an administrator can approve an exception: https://registry.example.org/ui/security/requests?repository=npm-remote&package=...&rules=malicious."}
```

- the API marks it with `"malicious": true` on findings (blocked responses, the check, package and report
  endpoints) and on advisories, and lists it before every other finding; blocked and reported downloads of it are
  recorded as events with the rule `malicious`. The portal shows a `malicious` label with the `MAL-` ids next to
  the severity. A content scan of a package archive that names a report for an advisory already found adds its id. See
  [Reports and SBOMs](#reports-and-sboms) for the CSV report and SBOMs.

## Distribution packages (apt, apk, rpm)

OSV publishes advisories for Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux packages per release, and the
[Trivy DB](#trivy-db) for Red Hat Enterprise Linux, Amazon Linux and SUSE packages
(`Debian:12`, `Alpine:v3.18`), so the gate can only check a `.deb`, `.apk` or `.rpm` when it knows which release
the package is for. Set it with the `distribution` field of the local or remote repository that holds the
packages:

| Format | `distribution` | Package URL |
| --- | --- | --- |
| apt | `debian:<release>` (`12` or `bookworm`), `ubuntu:<release>` (`22.04`) | `pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl` |
| apk | `alpine:<release>` (`v3.18`) | `pkg:apk/alpine/libcrypto3@3.1.4-r0?arch=x86_64&distro=alpine-3.18&upstream=openssl` |
| rpm | `rocky:<major>` (`9`), `almalinux:<major>` (`9`) | `pkg:rpm/rocky-linux/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-linux-9&epoch=1&upstream=openssl` |
| rpm, [Trivy DB](#trivy-db) | `rhel:<major>` (`9`), `amzn:<release>` (`2`, `2023`), `sles:<release>` (`15.6`), `opensuse-leap:<release>` (`15.6`) | `pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=redhat-9&epoch=1&upstream=openssl` |

```yaml
repositories:
  - name: debian-cache
    format: apt
    kind: remote
    remote: {url: https://deb.debian.org/debian, distribution: "debian:12"}
  - name: rocky-local
    format: rpm
    kind: local
    local: {distribution: "rocky:9"}
```

- A repository holds one release: proxy or host each release in its own repository (a virtual repository may group
  them; each package keeps the release of the member that holds it).
- apk packages need no setting when they are under a release branch (`v3.18/main/x86_64/...`, or a remote whose URL
  ends in the branch): the gate takes the release from the path. `edge` is not a release; set the distribution
  for it if you want its packages checked against a release's advisories.
- Debian, Ubuntu and Alpine advisories name **source packages**, so a binary package is matched by its source: the
  `Source` field of its control file (apt) or its `origin` (apk), recorded as the package URL's `upstream`
  qualifier, and compared with the source's version when that differs from the binary's
  (`Source: gcc-defaults (1.203)` for `gcc 4:12.2.0-3` gives `upstream=gcc-defaults@1.203`). Rocky Linux and
  AlmaLinux advisories name binary packages (older Rocky Linux records only the source package), so an RPM matches
  on both its name and, when they share a version and release, its source RPM's.
- The package URL is recorded when the package is stored, and derived again from the package itself (its control
  file, `.PKGINFO` or header) when it is served and no longer fits: stored before the repository's distribution
  was set or changed, or fetched from a remote without an index listing it (whose file name lacks the epoch). If
  that fails in a repository with a distribution, the download is refused where the gate blocks (with the gate off
  or in report-only mode, the package is served). Packages stored before the distribution was set are not
  updated in the background: they show as unplaced in reports until they are first downloaded.
- A download of a distribution package the gate cannot place is served, counted in
  `stashyard_vuln_gate_unplaced_total` and logged (see [Observability](observability.md#vulnerability-gate)), so
  a repository missing its distribution shows up.

## Severity

A finding merges every advisory of the same vulnerability (by id and alias), from OSV and the Trivy DB. Its
severity is chosen in this order:

1. For a distribution package, the **distribution vendor's own rating**: Red Hat's for RHEL, Amazon's for Amazon
   Linux, SUSE's for SUSE, and the distribution's own advisories in OSV (Rocky Linux, AlmaLinux, Ubuntu, Debian and
   Alpine publish theirs there). When several vendor ratings apply, the highest.
2. Without one, the **highest** of every other rating: NVD's, GitHub's and the other sources the Trivy DB carries,
   and OSV's (an advisory's own rating, or its CVSS score). Among equal ratings, NVD's is named.

So Red Hat rating a CVE `moderate` that NVD rates `critical` makes the finding `medium` on RHEL, as Red Hat's own
tools report it, and a policy of `[critical, high]` lets the package through. The finding's `severitySource` says
whose rating it is: `osv`, or the Trivy DB source (`redhat`, `amazon`, `suse-cvrf`, `rocky`, `alma`, `nvd`, `ghsa`
and others); the portal shows it under the severity.

## Trivy DB

[Trivy's vulnerability database](https://github.com/aquasecurity/trivy-db) is a second advisory source, for the
RPM distributions OSV has no feed for here. It is off by default; turn it on with `vulnerabilities.trivyDB.enabled`
(see [configuration](configuration.md)):

```yaml
vulnerabilities:
  trivyDB:
    enabled: true
    distributions: [redhat, amazon, sles, opensuse-leap]   # the default; rocky and alma are opt-in
```

- **Where it comes from.** Each install downloads the database itself, from its OCI artifact
  `ghcr.io/aquasecurity/trivy-db:2` (rebuilt by Aqua Security every six hours), a mirror of it, or a file.
  Stashyard never ships or redistributes a copy. It is checked at every advisory refresh
  (`vulnerabilities.osv.refreshInterval`, hourly): the manifest is read each time, and the database (about 150 MB
  compressed, 1 GB extracted, in `vulnerabilities.trivyDB.tempDir`) downloaded only when it changed, so about four
  times a day. Its layer digest is checked before it is used (and, for a repository pinned by digest,
  `...@sha256:<digest>`, the manifest's), and only schema version 2 is read. Changing `distributions` imports the
  database again at the next refresh.
- **What is imported.** The packages of the configured distributions, as advisories of the ecosystems
  `Red Hat:<major>`, `Amazon Linux:<release>`, `SUSE Linux Enterprise:<release>`, `openSUSE Leap:<release>`,
  `Rocky Linux:<major>` and `AlmaLinux:<major>`, each with the fixed version (or none, for a vulnerability not
  fixed yet). Rocky Linux and AlmaLinux publish a fix per architecture: a package whose package URL has an `arch`
  qualifier is checked against the fixes for its architecture, one without against all of them. Entries saying a package is not affected are skipped. Language packages are not imported from the
  Trivy DB: OSV covers them.
- **Merging.** A Trivy DB record and an OSV record of the same vulnerability (Rocky Linux's `RLSA-...` listing the
  CVE, say, with `rocky` enabled) are one finding, with both [sources](#advisory-sources-and-their-terms) listed.
  A version counts as affected if either source says so; the fixed versions of both are listed. Records with the
  same id in both (OSV's Alpine advisories are named by CVE) are kept apart: `GET
  /api/v1/vulnerabilities/advisories/{id}` returns OSV's, and its `source` says which.
- **Red Hat.** Red Hat's data is per product stream (CPE). The gate checks a package against the main streams of
  its major release (`cpe:/o:redhat:enterprise_linux:9::baseos`, AppStream and the like); fixes published only for
  extended support streams (EUS, AUS, E4S) are not applied, and packages of module streams (`nodejs:18`) are not
  checked against the Trivy DB.
- **Fedora** has no data in the Trivy DB (only RapidFort's rebuilds of Fedora images, which are not Fedora's own
  advisories), so Fedora packages are not checked.
- **Importing** reads the database and stages its advisories in PostgreSQL without holding the advisory feeds'
  lock, then swaps them in, in one transaction holding it, so OSV refreshes wait only for the swap
  (`stashyard_vuln_trivydb_import_duration_seconds`, see [Observability](observability.md#vulnerability-gate)).
  Gate checks never wait: they see the old advisories or the new ones. Every node drops its cached matches when the
  swap commits.
- **Status.** `stashyard admin vuln status` lists the feed `Trivy` with its advisory count, last import and last
  error; `stashyard admin vuln refresh` checks it now.
- **Upgrading.** The Trivy DB needs no schema change: its records are stored as `trivy:<id>`, with the id as an
  alias, so nodes of the previous release keep working beside nodes of this one during a rolling upgrade, and
  merge those records with OSV's into one finding. Until every node runs this release, the older nodes are
  stricter in two ways: they rate a finding by its highest rating, not the vendor's (a Rocky Linux finding that
  this release rates low, as Rocky Linux does, is critical there, as NVD rates it), and they check a package
  against every architecture's fix. They also do not skip OSV records whose id starts with `trivy:`, as this
  release does (OSV publishes none). Turn on `rocky` and `alma`, whose findings OSV and the Trivy DB both rate,
  after every node runs this release.
- **Turning it off.** With `enabled: false`, the next advisory refresh (or `stashyard admin vuln refresh`)
  removes the Trivy DB's advisories and the feed, in one transaction (turn it off on every node: a node that still
  has it on imports it again).

### Mirroring the Trivy DB

`vulnerabilities.trivyDB.repository` takes any OCI registry, with `username`, `password` and `plainHTTP` for a
mirror inside the network. A Stashyard docker remote of `https://ghcr.io` works: set the repository to
`registry.example.org/ghcr-remote/aquasecurity/trivy-db:2` (with the host and path your docker repositories are
served under). The gate never blocks the database itself: its manifests are OCI artifacts, with an empty config
(or, in older ones, the config type `application/vnd.aquasec.trivy.config.v1+json`) and nothing but
`application/vnd.aquasec.trivy.db.layer.v1.tar+gzip` layers, which are not content-scanned, so the mirror
repository needs no policy of its own. A manifest's `artifactType` alone exempts nothing: an image that claims the
Trivy DB's is scanned like any other.

### Air-gapped Trivy DB

Download `db.tar.gz` on a connected machine (`oras pull ghcr.io/aquasecurity/trivy-db:2`, or `trivy image
--download-db-only` and take `<cacheDir>/db`), then either copy it to every node and set
`vulnerabilities.trivyDB.url: file:///var/lib/stashyard/trivy-db/db.tar.gz` (a directory holding `trivy.db` and
`metadata.json` works too, such as the image scanner's own cache, `<vulnerabilities.trivy.cacheDir>/db`), or
upload it:

```sh
stashyard admin vuln import -feed Trivy -f db.tar.gz
```

An upload imports the configured distributions, like a refresh, and is refused while `enabled` is false. To take
the database only from uploads, set `repository: ""` and no `url`: refreshes then leave it as uploaded.

## Advisory sources and their terms

Stashyard downloads advisory data at run time, on each install, and stores it in that install's database; it
never bundles or redistributes it. The data keeps its publishers' terms. Each finding and advisory in the API names
its publishers with a link (`sources` on findings, `attributions` on advisories), and the portal shows them next to
each advisory.

| Data | Publisher | Terms |
| --- | --- | --- |
| [OSV](https://osv.dev) exports | Google and the OSV contributors; each record comes from its database (GitHub, PyPA, RustSec, Go, distributions, ...) | Per source database: see [OSV's data sources](https://google.github.io/osv.dev/data/) and each database's licence |
| [Trivy DB](https://github.com/aquasecurity/trivy-db) | Aqua Security, built from the sources below | The trivy-db code is Apache-2.0; the data keeps each source's terms |
| [Red Hat OVAL/CSAF data](https://access.redhat.com/security/data) | Red Hat | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): credit Red Hat and link to the source, as Stashyard's links to `access.redhat.com/security/cve/...` do |
| [Amazon Linux Security Center](https://alas.aws.amazon.com/) | Amazon Web Services | The site's terms ([AWS Site Terms](https://aws.amazon.com/terms/)) |
| [SUSE CVRF](https://ftp.suse.com/pub/projects/security/cvrf/) | SUSE | No licence is stated with the data; see [SUSE's security pages](https://www.suse.com/support/security/) |
| [Rocky Linux](https://errata.rockylinux.org/) and [AlmaLinux](https://errata.almalinux.org/) errata (opt-in) | The Rocky Enterprise Software Foundation; the AlmaLinux OS Foundation | See each project's site |
| [NVD](https://nvd.nist.gov/) ratings (CVSS) in the Trivy DB | NIST | See [NVD's terms of use](https://nvd.nist.gov/developers/terms-of-use); Stashyard is not endorsed or certified by NVD |
| GitHub Advisory Database ratings in the Trivy DB | GitHub | [CC BY 4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md) |

Check these terms against your use. Showing advisories to your users inside your network, as Stashyard does, is
the use they were published for; republishing the data is not something Stashyard does for you.

## Container images

Every single-platform container image is scanned with [Trivy](https://trivy.dev) before its manifest is first
served, and the findings go through the same policy and exceptions (an exception names the image by its manifest
`digest`). Indexes (multi-architecture images) are not scanned themselves: each platform's manifest is, when a
client pulls it. A scan is kept by digest, shared by every repository holding the image, and redone in the
background on a pull after `vulnerabilities.trivy.rescanAfter` (default 24h), so an image becomes blocked when
Trivy learns of a new vulnerability; until the rescan finishes, the previous scan applies, and a failed rescan is
retried an hour later. One node scans an image at a time; pulls of it elsewhere wait for that scan. Each node runs
at most four scans at once. If an image was
never scanned and the scan fails, the pull fails with `503` (fail closed). `docker pull` prints the gate's message:

```text
Error response from daemon: error from registry: containers/team/app:1.0 is blocked by the vulnerability policy of
repository containers: CVE-2019-14697 (critical, fixed in musl 1.1.22-r3); ... Use a fixed version, or request an
exception: https://registry.example.org/ui/security/requests?...
```

The container image bundles Trivy and scans out of the box: each node downloads Trivy's vulnerability database at
start, into `vulnerabilities.trivy.cacheDir`, with the Java index, and refreshes both every 12 hours, never while a
scan reads them (scans run in parallel and never download). Set `vulnerabilities.trivy.server` to use a
[Trivy server](https://trivy.dev/latest/docs/references/modes/client-server/) that holds the database for every
node instead. When running the binary yourself, install Trivy and set `vulnerabilities.trivy.path`; without it,
images are served unscanned and each node logs a warning at startup. The image's Trivy is built from source, from
Trivy's main branch when the image is built; `trivy --version` and `/usr/local/share/trivy/COMMIT` name the commit.

## Package archives

Optionally, package archives are content-scanned too, for vulnerable code they vendor or binaries they bundle,
which the package's own coordinates do not reveal: a fat jar's libraries, an npm package's bundled dependencies, a
wheel's or gem's compiled extensions. Turn it on with `vulnerabilities.trivy.archives.enabled` (it needs Trivy, as
for images). Files with package coordinates whose names end in `.tgz`, `.tar.gz`, `.tar`, `.gem`, `.crate`, `.jar`,
`.war`, `.ear`, `.aar`, `.whl`, `.egg`, `.zip` or `.nupkg` are scanned before they are first served, then kept,
shared and rescanned by digest exactly like images (one scan per archive across the cluster). Their findings are
added to those of the package's coordinates and go through the same policy and exceptions.

Each archive is copied to a temporary directory and extracted there safely, then scanned with `trivy rootfs`:

- zip archives (jars, wheels, NuGet packages), tar archives and gzipped tars (npm, Cargo, gems, sdists) are
  extracted; tars inside them, such as a gem's `data.tar.gz`, are extracted too, two levels deep. Jars inside a jar
  are left whole: Trivy reads them itself. The file name decides how an archive is read (a `.jar` as a zip, a
  `.tgz` as a gzipped tar), never its content, so a file that is valid as both is read the way its clients read it.
- An entry whose path would land outside the directory (`../`, an absolute path) makes the archive unsafe. Links,
  devices and pipes are not extracted; a tar entry of a type that is none of these, a file or a directory makes
  the archive unscannable.
- The archive may be at most `maxSize` (default 512MiB), may hold at most `maxFiles` entries (default 100,000), and
  its files may add up to at most `maxExtractedSize` (default 2GiB), counted as bytes are written whatever the
  archive's headers claim, so zip and gzip bombs stop early.

The temporary directory is `vulnerabilities.trivy.archives.tempDir`, or the system's (`$TMPDIR`, usually `/tmp`)
when it is empty; each scan removes its files when it ends. A node runs at most 4 image and archive scans at once,
so at worst that directory holds 4 × (`maxSize` + `maxExtractedSize`), 10GiB with the defaults: give it the space,
or lower the limits. A full disk or other local failure fails the scan, which is retried, rather than marking the
archive unscannable.

Archives are scanned when they are first downloaded, so the vulnerability report and the SBOM show an archive that
was never downloaded as not yet content-scanned, with only its coordinates' findings.

An archive that cannot be scanned (over a limit, unsafe, or not a readable archive) is never served as if it were
clean: it fails the `content-scan` rule, so `block` mode refuses it with the reason, and `report-only` records it.
An exception can waive the rule for a package or digest once someone has checked the file. If the scan itself
fails (Trivy errors or times out), a download of an archive never scanned is refused with `503` in `block` mode
(fail closed) and served in `report-only` mode, with a warning in the log.

## Exceptions

An exception accepts a known risk for a while. It names:

- a repository, or `*` for all (admins only);
- a package URL without a version (`pkg:npm/lodash`) with an optional version constraint
  (`<4.17.21`, `>=1.2, <1.3`, `=1.2.3`), or an artifact digest (`sha256:...`);
- the advisories it accepts (ids or aliases, or `*`) and/or the policy rules it waives (`license`, `min-age`,
  `content-scan`, and `malicious`, for administrators only: see [Known malicious packages](#known-malicious-packages)). When a
  finding carries several CVE ids, every one of them must be listed: accepting one never waives another;
- a reason, and an expiry no more than `vulnerabilities.exceptionMaxLifetime` ahead (365 days by default).

Exceptions apply to downloads through the repository they name: for content served through a virtual repository,
create the exception on the virtual repository (or `*`). Creating or deleting one needs the `scan-exception`
permission on the repository. Every change is in the audit log
with the approver.

```sh
stashyard admin vuln exceptions create -repository npm-remote -package pkg:npm/lodash -versions "<4.17.21" \
  -advisories CVE-2021-23337 -reason "template() is not used with untrusted input" -expires 30d
```

### Requesting an exception

Anyone who can read a repository may request an exception for it, with the same fields as an exception (one
repository, not `*`) and the expiry they ask for. The link in a blocked download's message opens the portal form
pre-filled with the package, version and advisories (Security, Exception requests). Requests are pending until
someone with the `scan-exception` permission on the repository approves or rejects them, with an optional note;
nobody decides their own request. Approving creates the exception, recorded with the approver, and may shorten or
renew the expiry. A request that waives the `malicious` rule is approved or rejected by an administrator only.
Submitting, approving and rejecting are in the audit log. See
`/api/v1/vulnerabilities/exception-requests` in the [API](api.md).

## Uploading generic files with package coordinates

```sh
curl -u admin:$TOKEN -T lodash-4.17.20.tgz \
  -H "X-Stashyard-Package: pkg:npm/lodash@4.17.20" \
  -H "X-Stashyard-Package-Licenses: MIT" \
  -H "X-Stashyard-Package-Published: 2020-08-13T00:00:00Z" \
  http://localhost:8080/generic/files/lodash-4.17.20.tgz
```

Files without coordinates are not checked. The coordinates are trusted as given: anyone who can deploy to the
repository decides what package a file is, so a wrong or missing package URL hides a vulnerable file from the gate.
Uploads with package URLs the gate cannot check (an unsupported type, a missing version or distro) are refused
with `400`.

## Reports and SBOMs

```sh
stashyard admin vuln check npm-remote lodash/-/lodash-4.17.20.tgz   # one artifact, with the policy decision
stashyard admin vuln package pkg:npm/lodash@4.17.20                 # any package version, stored or not
stashyard admin vuln report npm-remote -failed -format csv          # every artifact failing the policy
stashyard admin vuln sbom npm-remote -format cyclonedx              # CycloneDX 1.6 (or spdx: SPDX 2.3)
stashyard admin vuln sbom npm-remote -package pkg:npm/lodash          # every stored version of one package
stashyard admin vuln sbom npm-remote -package pkg:npm/lodash@4.17.21  # one version (any qualifiers, e.g. classifiers)
stashyard admin vuln sbom npm-remote -path lodash/-/lodash-4.17.21.tgz  # one artifact
```

Known malicious packages are marked in each:

- the CSV report has a last column, `malicious`, that is `true` for a known malicious package's finding;
- a CycloneDX SBOM gives such a vulnerability the weakness `"cwes": [506]` (CWE-506, Embedded Malicious Code), the
  standard field for what it is, and the property `stashyard:malicious` set to `true`, for tools that filter on it.
  Its `ratings` keep the report's own severity (usually `unknown`);
- an SPDX 2.3 document has no vulnerability section, so the package gets a `SECURITY` external reference of type
  `advisory` to each report (`https://osv.dev/vulnerability/MAL-...`) and an annotation of type `OTHER` whose
  comment starts with `stashyard:malicious:` and names the reports.

The SBOM endpoint takes the same filters (`?package=` and `?path=`), and the portal's artifact page links to the
SBOM of the artifact's version and of every version of its package. A package is matched by its whole name, and a
filter that matches nothing returns 404. `vuln report -package` narrows the report the same way. A user whose read
permission covers only some paths of the repository gets reports and SBOMs of those paths only, and 403 for
`?path=` outside them. Virtual repositories have no artifact SBOM links, since their SBOM covers only what they
store themselves; open the artifact in its member.

The same data is in the REST API under `/api/v1/vulnerabilities` and `/api/v1/repositories/{name}/vulnerabilities`
([OpenAPI](api.md)). The CSV report and SBOMs cover every artifact, however many: the server streams them as it
reads the artifacts, a page at a time, so their memory does not grow with the repository (a large CycloneDX SBOM
keeps the components each vulnerability affects in a temporary file under `TMPDIR` until it writes the
vulnerabilities, which come after all components). A failure before the download starts is an ordinary error
response; one after it has started cannot change the `200` status, so the server aborts the connection (HTTP/1.1)
or resets the stream (HTTP/2), and clients report an incomplete transfer rather than a short file that looks
complete: curl fails with exit code 18 over HTTP/1.1 or 92 over HTTP/2, and `stashyard admin vuln report` and
`vuln sbom` fail with `unexpected EOF` or a stream error.

A download written in full ends with the HTTP trailer `X-Report-Complete: true` (announced in the `Trailer`
header); an aborted one never has it. Clients that read trailers can treat it as proof of a complete file. Not
every proxy passes trailers on (nginx drops them), so a missing trailer alone does not mean a failed download.
What matters behind a reverse proxy is that the proxy speaks HTTP/1.1 to Stashyard: over HTTP/1.0 the response is
not chunked, the proxy cannot tell an aborted download from a complete one, and its client gets a short file
that looks complete. nginx uses HTTP/1.0 by default, so set `proxy_http_version 1.1;` as the
[example configurations](install/vm.md) do; nginx then aborts its own response when Stashyard's breaks off.

Blocked and reported downloads (not `HEAD` requests) are recorded as events (`/api/v1/vulnerabilities/events`, with
hourly or daily counts at `/events/summary`) and kept for 90 days. Readers of a repository see its events without
the user and IP address; admins and the repository's managers see those too. Deleting a repository deletes its
exceptions. A virtual repository's report
and SBOM cover the artifacts it stores itself (cached remote content), not its members'.

## Air-gapped installs

Copy the OSV exports (`<ecosystem>/all.zip`) to a directory on every node and set
`vulnerabilities.osv.url: file:///var/lib/stashyard/osv`, or set the URL to empty and upload exports through the API
(the exports include the [known malicious packages](#known-malicious-packages); there is nothing else to copy):

```sh
stashyard admin vuln import -feed npm -f npm-all.zip
stashyard admin vuln status    # feeds, advisory counts, last refresh and errors
```

A mirror of the OSV bucket over HTTPS works too: set `vulnerabilities.osv.url` to its base URL.

For the Trivy DB as an advisory source, see [Trivy DB, air-gapped installs](#air-gapped-trivy-db).

For image scans, download Trivy's database on a connected machine (`trivy image --download-db-only --cache-dir
./trivy-cache`), copy the cache directory to `vulnerabilities.trivy.cacheDir` on every node and set
`vulnerabilities.trivy.offline: true`, or run a Trivy server inside the network.
