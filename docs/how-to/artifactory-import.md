---
title: "Import from Artifactory"
description: "Copy the repositories, users, groups and permission targets of a JFrog Artifactory instance into Stashyard in one step, with a dry run and an unmapped report."
---
# Import from Artifactory

`stashyard admin artifactory-import` reads the configuration of a JFrog Artifactory instance through its REST API and
creates the matching objects in Stashyard: local, remote and virtual repositories, users, groups with their members,
and permission targets. It copies configuration only, not artifacts; see
[Migrating from Artifactory](../compare/artifactory.md#migrating-from-artifactory) for moving the artifacts.

Each run first makes a plan: for every object, whether it is created, updated, unchanged, or cannot be mapped, and
every setting that is not carried over. A dry run prints the plan and stops. Without `-dry-run` the plan is applied
and printed again with the results. Running the import again is safe: it finds what it created and writes nothing
that is already in place.

## Before you start

- **An Artifactory admin token.** The importer reads `api/repositories`, `api/security/users`, `api/security/groups`
  and `api/v2/security/permissions`, which need an admin. Create an access token for an admin user in Artifactory
  and save it in a file readable only by you. The importer reads the token from that file only: it is never a
  command line argument, never printed, and sent only to the Artifactory URL you give. An access or reference
  token is sent as `Authorization: Bearer`; a legacy API key (starting `AKCp`) as `X-JFrog-Art-Api`.
- **A Stashyard admin.** The importer works through Stashyard's REST API, as the other `stashyard admin` commands
  do. Sign in with `stashyard login` first, or pass `-stashyard-url` and `-stashyard-token` (or set
  `STASHYARD_URL` and `STASHYARD_TOKEN`). The Stashyard flags have their own names because `-url` is
  Artifactory's here.

```sh
umask 077
printf '%s\n' "<the Artifactory access token>" > ~/artifactory-token   # or paste it with an editor
stashyard login -url https://registry.example.org
```

## Plan, then import

```sh
stashyard admin artifactory-import -url https://artifactory.example.com/artifactory \
    -token-file ~/artifactory-token -dry-run
```

The `-url` is Artifactory's base URL, the one its REST API lives under (on JFrog Cloud and most installs it ends in
`/artifactory`). The plan looks like this:

```text
Plan for importing https://artifactory.example.com/artifactory into https://registry.example.org (dry run):

create     user        dana: local user without a password
unchanged  user        admin
create     group       developers: 2 members
create     repository  libs-release-local: maven local
create     repository  maven-central: maven remote
create     repository  libs-release: maven virtual
unmapped   repository  fed-libs: federated repositories have no Stashyard equivalent
create     permission  dev-deploy: 2 repositories, 0 builds, 2 grants

Settings not imported:
  repository maven-central: username/password: remote credentials are not imported (value not shown); set remote.username and remote.password in Stashyard
  repository libs-release-local: checksumPolicyType: no Stashyard equivalent (Artifactory: "server-generated-checksums")
  permission dev-deploy: repo.exclude-patterns: permission targets have no exclude patterns in Stashyard (Artifactory: ["**/internal/**"])

5 to create, 0 to update, 1 unchanged, 1 unmapped; 3 settings not imported. Dry run: nothing was changed.
```

When the plan looks right, run the same command without `-dry-run`. The objects are created in dependency order:
users, then groups with their members, then local and remote repositories, virtual repositories after their members,
and permission targets last. If one object fails (Stashyard refuses it, say), it is marked `failed` with the reason
and the rest go on; the command then exits with status 1. Fix the cause and run it again.

The import never deletes anything, and an object that exists already is changed only where it differs from
Artifactory, in the fields the import manages (below); settings made in Stashyard alone, such as cleanup policies,
vulnerability policies, quotas, anonymous read and remote credentials, stay as they are.

## What maps to what

### Repositories

| Artifactory | Stashyard |
| --- | --- |
| `key` | `name`, in lower case (Stashyard names are lower case) |
| `rclass` local, remote, virtual | `kind` local, remote, virtual |
| `rclass` federated, distribution, release bundles | not imported, reported |
| `packageType` | `format`: maven and gradle → maven, gems → rubygems, debian → apt, alpine → apk, yum and rpm → rpm, docker and oci → docker, huggingfaceml → huggingface, and the others by the same name (npm, pypi, go, nuget, cargo, helm, conda, composer, terraform, conan, cocoapods, pub, swift, cran, gitlfs, ansible, vagrant, hex, puppet, chef, bazel, generic). Other types (bower, ivy, sbt, opkg, p2, vcs and so on) are reported |
| `description` | `description` |
| Maven local `handleReleases`, `handleSnapshots` | `local.versionPolicy` (`releases`, `snapshots`, or both) |
| remote `url` | `remote.url`, without any credentials in it (those are reported) |
| remote `offline` | `remote.offline` |
| remote `socketTimeoutMillis` | `remote.timeout` |
| remote `retrievalCachePeriodSecs` | `remote.metadataTTL` |
| remote `includesPattern`, `excludesPattern` | `remote.include`, `remote.exclude` |
| remote `username`, `password` | **not imported**: set `remote.username` and `remote.password` in Stashyard. The plan lists every remote that had them |
| virtual `repositories` | `virtual.members`, keeping the order; members that are not imported or have another format are left out and reported |
| virtual `defaultDeploymentRepo` | `virtual.defaultDeploy`, if it is an imported local member |

Every other setting that is not at Artifactory's default is reported with its name, and its value unless the setting
may hold a secret: checksum policies, snapshot limits, Docker tag limits, proxies, custom layouts, include and
exclude patterns on local and virtual repositories, and so on.

A repository Stashyard already has with another format or kind, or that is a [replica](../replication.md), is left
alone and reported.

### Users and groups

- **Users** are created as local users **without a password**: they sign in through single sign-on, or after an
  admin sets a password (`stashyard admin reset-password`, or the portal). Their email and admin flag are copied; a
  user Artifactory has disabled is disabled. The import never removes admin rights and never enables a user.
  Artifactory's `anonymous` user is not imported (Stashyard gives anonymous access with a repository's
  `anonymousRead`), nor are names that are not valid Stashyard usernames. Users of Artifactory's LDAP, SAML or
  other realms are reported, so you can check that they sign in through the matching identity provider.
- **Groups** keep their description, and get the members Artifactory lists (from the group and from each user's
  groups). Names are made lower case, with spaces and other characters replaced by `-` (`Release Managers` becomes
  `release-managers`). Members added in Stashyard stay. `autoJoin`, `adminPrivileges` and external realms have no
  Stashyard equivalent and are reported.

### Permission targets

| Artifactory | Stashyard |
| --- | --- |
| `name` | `name`, made lower case as group names are |
| `repo.repositories` | `repositories`; `ANY` becomes `*`, and `ANY LOCAL` and `ANY REMOTE` become the imported local or remote repositories (reported: repositories created later are not covered) |
| `repo.include-patterns` | `paths` (`**` means no limit) |
| `build.include-patterns` | `builds` (`app/**` becomes `app`, `**` stays) |
| actions `read`, `write`, `annotate`, `delete`, `manage` | `read`, `deploy`, `annotate`, `delete`, `manage` |

When a target's build grants differ from its repository grants, the build part becomes a second target named
`<name>-builds`. Exclude patterns, release bundle sections, the `managedXrayMeta` and `distribute` actions, grants to
`anonymous`, and grants to users or groups that are not imported are reported.

## Safety

- The token is read from the file, sent only to the Artifactory URL's scheme, host and port, and never printed. A
  redirect to another host or scheme is refused rather than followed with the token. A plain `http://` URL other
  than localhost gets a warning.
- Responses are bounded: 64 MiB for a list (or each page of a paged list), 4 MiB for each object, 100,000 entries
  and 1,000 pages for a list. A page cursor that repeats stops the import.
- Passwords Artifactory returns (masked or encrypted) are never read into the plan, sent to Stashyard or printed.
- A refused token (401 or 403), a wrong URL (404) and a response that is not JSON stop the import before anything
  is changed.

## Afterwards

1. Set the credentials of the remotes the plan listed: `stashyard admin repos update <name> -f creds.yaml` with
   `remote: {username: ..., password: ...}`, or in the portal.
2. Connect your [identity provider](../configuration.md#single-sign-on) so the imported users can sign in, or set
   passwords for local ones.
3. Move the artifacts and the clients, as [Migrating from Artifactory](../compare/artifactory.md#migrating-from-artifactory)
   describes. Copying artifacts with the importer is planned.
